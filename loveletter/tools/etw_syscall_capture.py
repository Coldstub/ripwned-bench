#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
# -*- coding: utf-8 -*-
"""
etw_syscall_capture.py — kernel-side syscall witness for the loveletter bench.

Purpose
    Capture `SysCallEnter` events from the Windows Kernel Trace ETW provider
    together with the kernel-emitted stack walk for every syscall, filter them
    to one target PID, and enrich every frame (syscall name from the ntoskrnl
    PDB, user frames against the target's live module map, kernel frames
    against ntoskrnl publics). This is the sensor the lab's EdrSim toy cannot
    be: it lives in the kernel, so it sees every syscall regardless of userland
    ntdll hooks, and it shows the stack shape that a callstack sensor keys on.

    Derived from EVENSTAR `ETWSyscallConsumer` v1.1 (winterknife, GPL-3.0,
    commit 46eff8c2) — same ETW session shape (SystemSyscallProviderGuid +
    TraceStackTracingInfo on classic event 51), re-engineered for bench use:
    streaming JSONL instead of an in-memory buffer, bounded event pairing,
    duration / process-exit stop conditions, `--spawn` so the session is up
    before the target's first syscall, and module-map enrichment for frames
    outside ntdll (upstream leaves those as raw addresses).

Usage
    python etw_syscall_capture.py --spawn "C:\\tools\\loveletter\\LoveLetter.exe --no --bypass=indirect --quiet-payload --no-c2 --duration=12" \
        --out C:\\lab\\indirect.jsonl --duration 20
    python etw_syscall_capture.py --pid 4242 --out C:\\lab\\pid.jsonl --duration 30
    python etw_syscall_capture.py --selftest

Inputs
    --pid N            target process id (ignored when --spawn is given)
    --spawn "cmdline"  start the target after the session is live
    --duration S       stop after S seconds (default 30; 0 = until target exit)
    --out PATH         JSONL event stream (one syscall per line)
    --summary PATH     summary JSON (default: <out>.summary.json)
    --symbols DIR      PDB cache (default %LOCALAPPDATA%\\etw-syscall-capture\\symbols)
    --no-symbols       skip PDB download/enrichment (raw KVAs only)
    --session NAME     ETW session name (default loveletter-syscall)

Outputs
    JSONL: {"ts","qpc","cpu","pid","tid","syscall","syscall_kva","user_stack",
            "kernel_stack","leaf","ntdll_frames","unbacked_frames"}
    Summary JSON: capture counters, ETW loss counters, syscall histogram,
            leaf-module histogram, non-ntdll-leaf count, unbacked addresses.

Exit codes
    0 ok · 1 bad input · 2 analysis error · 3 validation failure

Case / bench
    labs/loveletter (chain page: wiki/techniques/loveletter-chain.md,
    sensor rung: wiki/techniques/loveletter-antidetection-architecture.md).

Tool versions
    Python 3.12+ (developed/tested on 3.14.9), pywintrace 0.3.0 (pure python,
    from the fireeye release wheel), pefile 2024.8.26. Requires an elevated
    shell: the session is a system-logger session and stack tracing is enabled
    through TraceSetInformation.
"""

from __future__ import annotations

import argparse
import bisect
import ctypes
import json
import logging
import os
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.request import urlopen

LOG = logging.getLogger("etw-syscall-capture")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SYSTEM_SYSCALL_PROVIDER = "{434286f7-6f1b-45bb-b37e-95f623046c7c}"
# Provider GUIDs as they appear in EVENT_HEADER.ProviderId (mixed-endian, the
# on-disk GUID layout). Derived from the string form so a typo cannot survive.
PERFINFO_GUID_BYTES = uuid.UUID("{ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}").bytes_le  # PerfInfo_V2 / SysCallEnter
STACKWALK_GUID_BYTES = uuid.UUID("{def2fe46-7bd6-4b80-bd94-f57fe20d0ce3}").bytes_le  # StackWalk_Event

OPCODE_SYSCALL_ENTER = 51  # SysCallEnter, PerfInfo_V2 (payload: SysCallAddress)
OPCODE_STACKWALK_EVENT = 32  # StackWalk_Event (payload: EventTimeStamp, StackProcess, StackThread, Stack[])

TRACE_STACK_TRACING_INFO = 3
MM_HIGHEST_USER_ADDRESS = 0x7FFFFFFEFFFF

SYSTEM_SYSCALL_KW_GENERAL = 0x1

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
S_PUB32 = 0x110E
MIN_PUBLIC_SYMBOLS = 100

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
LIST_MODULES_ALL = 0x03
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0x00000000
SE_DEBUG_PRIVILEGE = 20


# ---------------------------------------------------------------------------
# MSF / PDB public-symbol reader
# ---------------------------------------------------------------------------


class PdbError(RuntimeError):
    """Raised when a PDB cannot be parsed or does not match the binary."""


class MsfFile:
    """Minimal MSF 7.0 container reader (superblock + stream directory)."""

    def __init__(self, data: bytes) -> None:
        if data[:32] != MSF_MAGIC:
            raise PdbError("not an MSF 7.0 file (bad magic)")
        (
            self.block_size,
            self.free_block_map_block,
            self.num_blocks,
            self.num_directory_bytes,
            _unknown,
            self.block_map_addr,
        ) = struct.unpack_from("<IIIIII", data, 32)
        if self.block_size not in (512, 1024, 2048, 4096, 8192):
            raise PdbError(f"unexpected block size {self.block_size}")
        self._data = data
        self._directory = self._read_directory()
        self._sizes = self._parse_stream_sizes()
        self._indices = self._parse_stream_indices()

    def _read_block(self, index: int) -> bytes:
        start = index * self.block_size
        return self._data[start : start + self.block_size]

    def _read_directory(self) -> bytes:
        dir_blocks = -(-self.num_directory_bytes // self.block_size)
        map_off = self.block_map_addr * self.block_size
        block_ids = struct.unpack_from(f"<{dir_blocks}I", self._data, map_off)
        raw = b"".join(self._read_block(b) for b in block_ids)
        return raw[: self.num_directory_bytes]

    def _parse_stream_sizes(self) -> List[int]:
        (num_streams,) = struct.unpack_from("<I", self._directory, 0)
        sizes = list(struct.unpack_from(f"<{num_streams}I", self._directory, 4))
        self._num_streams = num_streams
        return sizes

    def _parse_stream_indices(self) -> List[List[int]]:
        offset = 4 + 4 * self._num_streams
        indices: List[List[int]] = []
        for size in self._sizes:
            if size in (0, 0xFFFFFFFF):
                indices.append([])
                continue
            count = -(-size // self.block_size)
            indices.append(list(struct.unpack_from(f"<{count}I", self._directory, offset)))
            offset += 4 * count
        return indices

    @property
    def num_streams(self) -> int:
        return self._num_streams

    def stream_size(self, index: int) -> int:
        if index >= self._num_streams:
            return 0
        size = self._sizes[index]
        return 0 if size in (0, 0xFFFFFFFF) else size

    def stream_head(self, index: int, size: int) -> bytes:
        """First `size` bytes of a stream without materialising the whole
        stream — the DBI scan touches every stream in the file."""
        total = self.stream_size(index)
        if total == 0:
            return b""
        need = min(size, total)
        blocks = -(-need // self.block_size)
        raw = b"".join(self._read_block(b) for b in self._indices[index][:blocks])
        return raw[:need]

    def stream(self, index: int) -> bytes:
        if index >= self._num_streams:
            raise PdbError(f"stream {index} out of range")
        size = self._sizes[index]
        if size in (0, 0xFFFFFFFF):
            return b""
        raw = b"".join(self._read_block(b) for b in self._indices[index])
        return raw[:size]


@dataclass
class PdbPublics:
    guid: uuid.UUID
    age: int
    publics: Dict[Tuple[int, int], str]  # (segment, offset) -> symbol name

    @classmethod
    def load(cls, path: Path) -> "PdbPublics":
        msf = MsfFile(path.read_bytes())

        info = msf.stream(1)
        if len(info) < 28:
            raise PdbError("PDB info stream too small")
        age = struct.unpack_from("<I", info, 8)[0]
        guid = uuid.UUID(bytes_le=info[12:28])

        dbi = cls._find_dbi_stream(msf)
        head = msf.stream_head(dbi, 64)
        if len(head) < 64:
            raise PdbError("DBI header too small")
        publics_index = struct.unpack_from("<H", head, 16)[0]
        symbol_record_index = struct.unpack_from("<H", head, 20)[0]

        candidates: List[Tuple[bytes, int, bool, int]] = []
        if 0 < symbol_record_index < msf.num_streams:
            stream = msf.stream(symbol_record_index)
            # Modern PDBs: CodeView records in the symbol-record stream, framed
            # by a uint16 length that excludes itself.
            candidates.append((stream, 2, False, 0))
            candidates.append((stream, 4, True, 0))
            candidates.append((stream, 4, False, 0))
        if 0 < publics_index < msf.num_streams:
            stream = msf.stream(publics_index)
            # Legacy layout: header (28 or 32 bytes) then 4-byte-framed records.
            candidates.append((stream, 4, True, 28))
            candidates.append((stream, 4, False, 28))
            candidates.append((stream, 4, True, 32))
            candidates.append((stream, 4, False, 32))

        best: Dict[Tuple[int, int], str] = {}
        for data, width, includes_field, skip in candidates:
            parsed = cls._walk_records(data[skip:], width, includes_field)
            if len(parsed) > len(best):
                best = parsed
        if len(best) < MIN_PUBLIC_SYMBOLS:
            raise PdbError(f"{path.name}: only {len(best)} public symbols parsed")
        return cls(guid=guid, age=age, publics=best)

    @staticmethod
    def _find_dbi_stream(msf: MsfFile) -> int:
        """The DBI stream starts with VersionSignature == -1."""
        for index in range(msf.num_streams):
            if msf.stream_size(index) < 64:
                continue
            head = msf.stream_head(index, 64)
            if len(head) < 64:
                continue
            (signature,) = struct.unpack_from("<i", head, 0)
            if signature == -1:
                return index
        raise PdbError("DBI stream not found")

    @staticmethod
    def _walk_records(data: bytes, width: int, includes_field: bool) -> Dict[Tuple[int, int], str]:
        """Walk CodeView symbol records and keep the S_PUB32 ones. Unknown
        record types are skipped, not fatal: the symbol-record stream also
        carries globals, constants and UDT records."""
        publics: Dict[Tuple[int, int], str] = {}
        pos = 0
        while pos + width <= len(data):
            if width == 2:
                (length,) = struct.unpack_from("<H", data, pos)
            else:
                (length,) = struct.unpack_from("<I", data, pos)
            start = pos + width
            end = start + (length - width if includes_field else length)
            if length <= width or end <= start or end > len(data):
                break
            record = data[start:end]
            pos = end
            if len(record) < 12:
                continue
            (rectyp,) = struct.unpack_from("<H", record, 0)
            if rectyp != S_PUB32:
                continue
            off = struct.unpack_from("<I", record, 6)[0]
            seg = struct.unpack_from("<H", record, 10)[0]
            raw_name = record[12:].split(b"\x00", 1)[0]
            if not raw_name or seg == 0:
                continue
            try:
                name = raw_name.decode("ascii")
            except UnicodeDecodeError:
                continue
            if not name.isprintable():
                continue
            publics[(seg, off)] = name
        return publics


# ---------------------------------------------------------------------------
# PE helpers (pefile)
# ---------------------------------------------------------------------------


@dataclass
class PeFacts:
    path: Path
    size_of_image: int
    sections: List[Tuple[int, int]]  # (virtual_address, virtual_size) indexed by segment-1
    pdb_name: Optional[str]
    pdb_guid: Optional[uuid.UUID]
    pdb_age: Optional[int]
    exports: Dict[int, str]

    @classmethod
    def load(cls, path: Path) -> "PeFacts":
        import pefile  # imported lazily so --no-symbols runs without the dependency

        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ]
        )
        raw = pe.__data__

        pdb_name = pdb_guid = pdb_age = None
        for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            if entry.struct.Type != pefile.DEBUG_TYPE["IMAGE_DEBUG_TYPE_CODEVIEW"]:
                continue
            blob = raw[entry.struct.PointerToRawData : entry.struct.PointerToRawData + entry.struct.SizeOfData]
            if blob[:4] != b"RSDS" or len(blob) < 24:
                continue
            pdb_guid = uuid.UUID(bytes_le=blob[4:20])
            pdb_age = struct.unpack_from("<I", blob, 20)[0]
            pdb_name = blob[24:].split(b"\x00", 1)[0].decode("utf-8", "replace")
            break

        exports: Dict[int, str] = {}
        for symbol in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []:
            if symbol.name and symbol.address:
                exports[symbol.address] = symbol.name.decode("utf-8", "replace")

        sections = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
        return cls(
            path=path,
            size_of_image=pe.OPTIONAL_HEADER.SizeOfImage,
            sections=sections,
            pdb_name=pdb_name,
            pdb_guid=pdb_guid,
            pdb_age=pdb_age,
            exports=exports,
        )

    def segment_rva(self, seg: int, off: int) -> Optional[int]:
        if not 1 <= seg <= len(self.sections):
            return None
        va, size = self.sections[seg - 1]
        if off >= size:
            return None
        return va + off


# ---------------------------------------------------------------------------
# Symbol resolution
# ---------------------------------------------------------------------------


class SymbolSet:
    """RVA -> nearest public symbol, with a fixed module prefix."""

    def __init__(self, prefix: str, publics: Dict[int, str], image_size: int) -> None:
        self.prefix = prefix
        self.image_size = image_size
        self.rvas = sorted(publics)
        self.names = publics

    def resolve(self, rva: int) -> Optional[str]:
        if not 0 <= rva < self.image_size:
            return None
        index = bisect.bisect_right(self.rvas, rva) - 1
        if index < 0:
            return None
        symbol_rva = self.rvas[index]
        return f"{self.prefix}!{self.names[symbol_rva]}+0x{rva - symbol_rva:x}"


def download_pdb(facts: PeFacts, cache_dir: Path) -> Path:
    if not facts.pdb_name or not facts.pdb_guid or facts.pdb_age is None:
        raise PdbError(f"{facts.path.name}: no RSDS CodeView record")
    key = facts.pdb_guid.hex.upper() + f"{facts.pdb_age:x}"
    target = cache_dir / f"{Path(facts.pdb_name).stem}-{key}.pdb"
    if target.is_file() and target.stat().st_size > 0:
        return target
    cache_dir.mkdir(parents=True, exist_ok=True)
    url = f"https://msdl.microsoft.com/download/symbols/{facts.pdb_name}/{key}/{facts.pdb_name}"
    LOG.info("downloading %s", url)
    with urlopen(url, timeout=60) as response:
        payload = response.read()
    if len(payload) < 4096:
        raise PdbError(f"symbol server returned {len(payload)} bytes for {facts.pdb_name}")
    target.write_bytes(payload)
    return target


def build_symbol_set(prefix: str, facts: PeFacts, cache_dir: Path, rename_zw: bool) -> SymbolSet:
    pdb_path = download_pdb(facts, cache_dir)
    pdb = PdbPublics.load(pdb_path)
    if pdb.guid != facts.pdb_guid or pdb.age < (facts.pdb_age or 0):
        raise PdbError(f"{pdb_path.name}: GUID/age mismatch against {facts.path.name}")

    publics: Dict[int, str] = {}
    for (seg, off), name in pdb.publics.items():
        rva = facts.segment_rva(seg, off)
        if rva is None:
            continue
        if rename_zw and name.startswith("Zw"):
            name = "Nt" + name[2:]
        publics.setdefault(rva, name)
    if not publics:
        raise PdbError(f"{pdb_path.name}: no public symbol mapped into {facts.path.name}")
    return SymbolSet(prefix, publics, facts.size_of_image)


def validate_against_exports(facts: PeFacts, symbols: SymbolSet, sample: int = 40) -> Tuple[int, int]:
    """Anchor check: exported RVAs must resolve to a public symbol whose name
    starts with the export name. Returns (matched, checked)."""
    checked = matched = 0
    for rva, name in sorted(facts.exports.items()):
        if checked >= sample:
            break
        resolved = symbols.resolve(rva)
        checked += 1
        if resolved and resolved.split("!", 1)[1].split("+", 1)[0] == name:
            matched += 1
    return matched, checked


# ---------------------------------------------------------------------------
# Win32 helpers: privileges, module maps, kernel base
# ---------------------------------------------------------------------------

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

HANDLE = ctypes.c_void_p


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", ctypes.c_uint32),
        ("EntryPoint", ctypes.c_void_p),
    ]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", ctypes.c_uint32), ("HighPart", ctypes.c_int32)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", ctypes.c_uint32)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", ctypes.c_uint32), ("Privileges", LUID_AND_ATTRIBUTES * 1)]


# ctypes defaults to 32-bit int arguments; every handle and module base here is
# 64-bit, so the prototypes are declared before first use.
kernel32.GetCurrentProcess.restype = HANDLE
kernel32.GetCurrentProcess.argtypes = []
kernel32.OpenProcess.restype = HANDLE
kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
kernel32.CloseHandle.restype = ctypes.c_bool
kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.WaitForSingleObject.restype = ctypes.c_uint32
kernel32.WaitForSingleObject.argtypes = [HANDLE, ctypes.c_uint32]
kernel32.QueryPerformanceFrequency.restype = ctypes.c_bool
kernel32.QueryPerformanceFrequency.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
kernel32.QueryPerformanceCounter.restype = ctypes.c_bool
kernel32.QueryPerformanceCounter.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
kernel32.K32EnumProcessModulesEx.restype = ctypes.c_bool
kernel32.K32EnumProcessModulesEx.argtypes = [
    HANDLE,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_uint32,
]
kernel32.K32GetModuleInformation.restype = ctypes.c_bool
kernel32.K32GetModuleInformation.argtypes = [
    HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MODULEINFO),
    ctypes.c_uint32,
]
kernel32.K32GetModuleBaseNameW.restype = ctypes.c_uint32
kernel32.K32GetModuleBaseNameW.argtypes = [
    HANDLE,
    ctypes.c_void_p,
    ctypes.c_wchar_p,
    ctypes.c_uint32,
]
kernel32.K32EnumDeviceDrivers.restype = ctypes.c_bool
kernel32.K32EnumDeviceDrivers.argtypes = [
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32),
]
advapi32.OpenProcessToken.restype = ctypes.c_bool
advapi32.OpenProcessToken.argtypes = [HANDLE, ctypes.c_uint32, ctypes.POINTER(HANDLE)]
advapi32.LookupPrivilegeValueW.restype = ctypes.c_bool
advapi32.LookupPrivilegeValueW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(LUID)]
advapi32.AdjustTokenPrivileges.restype = ctypes.c_bool
advapi32.AdjustTokenPrivileges.argtypes = [
    HANDLE,
    ctypes.c_bool,
    ctypes.POINTER(TOKEN_PRIVILEGES),
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_void_p,
]


def enable_debug_privilege() -> bool:
    token = HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(token)
    ):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            return False
        privileges = TOKEN_PRIVILEGES()
        privileges.PrivilegeCount = 1
        privileges.Privileges[0].Luid = luid
        privileges.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
        return bool(
            advapi32.AdjustTokenPrivileges(
                token, False, ctypes.byref(privileges), 0, None, None
            )
        )
    finally:
        kernel32.CloseHandle(token)


def kernel_image_base() -> int:
    """ntoskrnl.exe base (first entry of the driver list)."""
    count = ctypes.c_uint32(0)
    kernel32.K32EnumDeviceDrivers(None, 0, ctypes.byref(count))
    if count.value == 0:
        raise RuntimeError("EnumDeviceDrivers returned no modules (elevated shell required)")
    array = (ctypes.c_void_p * (count.value // ctypes.sizeof(ctypes.c_void_p)))()
    if not kernel32.K32EnumDeviceDrivers(array, ctypes.sizeof(array), ctypes.byref(count)):
        raise ctypes.WinError(ctypes.get_last_error())
    return int(array[0])


@dataclass
class Module:
    base: int
    size: int
    name: str


def open_process(pid: int, access: int = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) -> HANDLE:
    handle = kernel32.OpenProcess(access, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def process_alive(handle: HANDLE) -> bool:
    return kernel32.WaitForSingleObject(handle, 0) == WAIT_OBJECT_0


def module_map(handle: HANDLE) -> List[Module]:
    count = ctypes.c_uint32(0)
    kernel32.K32EnumProcessModulesEx(handle, None, 0, ctypes.byref(count), LIST_MODULES_ALL)
    if count.value == 0:
        return []
    array = (ctypes.c_void_p * (count.value // ctypes.sizeof(ctypes.c_void_p)))()
    if not kernel32.K32EnumProcessModulesEx(
        handle, array, ctypes.sizeof(array), ctypes.byref(count), LIST_MODULES_ALL
    ):
        return []
    modules: List[Module] = []
    buffer = ctypes.create_unicode_buffer(260)
    info = MODULEINFO()
    for index in range(len(array)):
        base = int(array[index])
        if not kernel32.K32GetModuleInformation(handle, base, ctypes.byref(info), ctypes.sizeof(info)):
            continue
        if not kernel32.K32GetModuleBaseNameW(handle, base, buffer, len(buffer)):
            continue
        modules.append(Module(base=base, size=int(info.SizeOfImage), name=buffer.value))
    return modules


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------


class CLASSIC_EVENT_ID(ctypes.Structure):
    _fields_ = [
        ("EventGuid", ctypes.c_ubyte * 16),
        ("Type", ctypes.c_ubyte),
        ("Reserved", ctypes.c_ubyte * 7),
        ("Size", ctypes.c_uint32),
    ]


class Capture:
    """Streaming ETW capture with deferred enrichment.

    Capture writes raw records (QPC timestamp, CPU, PID/TID, syscall KVA, raw
    frame addresses) to `<out>.raw.jsonl` as they arrive, so a crash or a kill
    never loses the trace. Enrichment — symbol lookup and module classification
    — runs at stop time against a timeline of module-map snapshots, because the
    first syscalls of a freshly spawned target are captured before its module
    list can be read.
    """

    def __init__(
        self,
        target_pid: int,
        out_path: Path,
        symbols: Dict[str, SymbolSet],
        ntoskrnl_base: int,
        ring_buffer_kb: int,
        min_buffers: int,
        max_buffers: int,
        session_name: str,
        module_refresh_s: float,
    ) -> None:
        self.target_pid = target_pid
        self.symbols = symbols
        self.ntoskrnl_base = ntoskrnl_base
        self.session_name = session_name
        self.out_path = out_path
        self.raw_path = out_path.parent / (out_path.name + ".raw.jsonl")
        self.module_refresh_s = module_refresh_s

        self._pending: Dict[Tuple[int, int], List[int]] = {}
        self._pending_order: deque = deque()
        self._pending_cap = 200_000
        self._pending_ttl = 5.0

        self._module_snapshots: List[Tuple[float, List[Module]]] = []
        self._module_lock = threading.Lock()
        self._process_handle: Optional[HANDLE] = None
        self._debug_frames = 3

        self._raw_events: List[Dict[str, object]] = []
        self._raw_out = open(self.raw_path, "w", encoding="utf-8")
        self._written = 0
        self._flush_every = 128

        self.counters: Counter = Counter()

        self._qpc_frequency = ctypes.c_longlong()
        self._qpc_anchor = ctypes.c_longlong()
        kernel32.QueryPerformanceFrequency(ctypes.byref(self._qpc_frequency))
        kernel32.QueryPerformanceCounter(ctypes.byref(self._qpc_anchor))
        self._utc_anchor = datetime.now(timezone.utc)
        self._monotonic_anchor = time.monotonic()

        self._job = self._build_session(ring_buffer_kb, min_buffers, max_buffers)

    # -- session ---------------------------------------------------------
    def _build_session(self, ring_buffer_kb: int, min_buffers: int, max_buffers: int):
        import etw
        from etw.common import RETURN_RAW_UNFORMATTED_DATA

        providers = [
            etw.ProviderInfo(
                "SystemSyscallProviderGuid",
                etw.GUID(SYSTEM_SYSCALL_PROVIDER),
                level=etw.evntrace.TRACE_LEVEL_INFORMATION,
                any_keywords=SYSTEM_SYSCALL_KW_GENERAL,
                all_keywords=None,
            )
        ]
        job = etw.ETW(
            session_name=self.session_name,
            ring_buf_size=ring_buffer_kb,
            min_buffers=min_buffers,
            max_buffers=max_buffers,
            providers=providers,
            event_callback=self._on_event,
            ignore_exists_error=False,
            pid_whitelist=[],
            callback_data_flag=RETURN_RAW_UNFORMATTED_DATA,
        )
        job.properties.get().contents.LogFileMode |= etw.evntrace.EVENT_TRACE_SYSTEM_LOGGER_MODE
        job.properties.get().contents.Wnode.ClientContext = 1  # QPC timestamps

        job.trace_logfile = etw.evntrace.EVENT_TRACE_LOGFILE()
        job.trace_logfile.LoggerName = self.session_name
        job.trace_logfile.ProcessTraceMode = (
            etw.evntcons.PROCESS_TRACE_MODE_REAL_TIME
            | etw.evntcons.PROCESS_TRACE_MODE_EVENT_RECORD
            | etw.evntcons.PROCESS_TRACE_MODE_RAW_TIMESTAMP
        )
        return job

    def start(self) -> None:
        self._job.start()
        self._enable_stack_tracing()

    def _enable_stack_tracing(self) -> None:
        import etw

        trace_set_information = advapi32.TraceSetInformation
        trace_set_information.argtypes = [
            etw.evntrace.TRACEHANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
        ]
        trace_set_information.restype = ctypes.c_ulong

        event_id = CLASSIC_EVENT_ID()
        ctypes.memmove(event_id.EventGuid, PERFINFO_GUID_BYTES, len(PERFINFO_GUID_BYTES))
        event_id.Type = OPCODE_SYSCALL_ENTER
        event_id.Size = 0

        # The kernel accepts the 24-byte prefix (GUID + Type + Reserved) that
        # upstream passes; the full CLASSIC_EVENT_ID is 28 bytes. Try both.
        for size in (ctypes.sizeof(CLASSIC_EVENT_ID) - 4, ctypes.sizeof(CLASSIC_EVENT_ID)):
            status = trace_set_information(
                self._job.provider.session_handle,
                TRACE_STACK_TRACING_INFO,
                ctypes.byref(event_id),
                size,
            )
            if status == 0:
                LOG.info("stack tracing enabled (CLASSIC_EVENT_ID size=%d)", size)
                return
            LOG.warning("TraceSetInformation(size=%d) -> 0x%08X", size, status & 0xFFFFFFFF)
        raise RuntimeError("TraceSetInformation(TraceStackTracingInfo) failed")

    def stop(self) -> Dict[str, int]:
        stats = self._job.query()
        self._job.stop()
        self._raw_out.flush()
        self._raw_out.close()
        return {
            "buffers_written": int(stats.BuffersWritten),
            "events_lost": int(stats.EventsLost),
            "real_time_buffers_lost": int(stats.RealTimeBuffersLost),
        }

    # -- module map ------------------------------------------------------
    def attach_process(self, pid: int) -> None:
        self.target_pid = pid
        self._process_handle = open_process(pid)
        self.refresh_modules()

    def refresh_modules(self) -> None:
        if not self._process_handle:
            return
        modules = module_map(self._process_handle)
        if not modules:
            return
        with self._module_lock:
            self._module_snapshots.append((time.monotonic(), modules))
            if len(self._module_snapshots) > 512:
                self._module_snapshots.pop(0)
        LOG.debug("module map: %d modules", len(modules))

    def _modules_at(self, when: float) -> List[Module]:
        with self._module_lock:
            snapshots = list(self._module_snapshots)
        if not snapshots:
            return []
        chosen = snapshots[0][1]
        for stamp, modules in snapshots:
            if stamp <= when:
                chosen = modules
            else:
                break
        return chosen

    # -- event path ------------------------------------------------------
    def _on_event(self, event_tufo) -> None:
        try:
            record = event_tufo[1].contents
            opcode = record.EventHeader.EventDescriptor.Opcode
            if opcode not in (OPCODE_SYSCALL_ENTER, OPCODE_STACKWALK_EVENT):
                return
            provider = bytes(record.EventHeader.ProviderId)
            if opcode == OPCODE_SYSCALL_ENTER and provider == PERFINFO_GUID_BYTES:
                self._on_syscall_enter(record)
            elif opcode == OPCODE_STACKWALK_EVENT and provider == STACKWALK_GUID_BYTES:
                self._on_stackwalk(record)
            else:
                self.counters["foreign_events"] += 1
        except Exception as exc:  # the consumer thread must never die on us
            self.counters["callback_errors"] += 1
            LOG.debug("callback error: %s", exc, exc_info=True)

    def _on_syscall_enter(self, record) -> None:
        length = record.UserDataLength
        if length != 8:
            self.counters["bad_syscall_payload"] += 1
            return
        data = ctypes.string_at(record.UserData, length)
        kva = int.from_bytes(data, "little")
        key = (int(record.EventHeader.TimeStamp), int(record.BufferContext.ProcessorNumber))
        self._pending.setdefault(key, []).append(kva)
        self._pending_order.append((time.monotonic(), key))
        self.counters["syscall_events"] += 1
        self._evict_pending()

    def _evict_pending(self) -> None:
        now = time.monotonic()
        while self._pending_order and (
            now - self._pending_order[0][0] > self._pending_ttl
            or len(self._pending) > self._pending_cap
        ):
            _, key = self._pending_order.popleft()
            if self._pending.pop(key, None) is not None:
                # only a pair that never found its stack event counts as lost;
                # keys already consumed by a stack event still age out of the queue
                self.counters["evicted_pending"] += 1

    def _on_stackwalk(self, record) -> None:
        length = record.UserDataLength
        if length < 16 or (length - 16) % 8:
            self.counters["bad_stack_payload"] += 1
            return
        data = ctypes.string_at(record.UserData, length)
        timestamp = int.from_bytes(data[:8], "little")
        key = (timestamp, int(record.BufferContext.ProcessorNumber))
        matches = self._pending.get(key)
        if not matches:
            self.counters["unmatched_stack"] += 1
            return
        # Pop before the PID filter: every process on the box produces these
        # pairs, and holding the non-target ones would grow the map unbounded.
        kva = matches.pop(0)
        if not matches:
            self._pending.pop(key, None)
        else:
            self.counters["ambiguous_pairs"] += 1
        pid = int.from_bytes(data[8:12], "little")
        if pid != self.target_pid:
            self.counters["filtered_out"] += 1
            return
        tid = int.from_bytes(data[12:16], "little")

        user_raw: List[int] = []
        kernel_raw: List[int] = []
        for offset in range(16, length, 8):
            retaddr = int.from_bytes(data[offset : offset + 8], "little")
            if retaddr == 0:
                continue
            if retaddr > MM_HIGHEST_USER_ADDRESS:
                kernel_raw.append(retaddr)
            else:
                user_raw.append(retaddr)

        raw = {
            "qpc": timestamp,
            "cpu": int(record.BufferContext.ProcessorNumber),
            "pid": pid,
            "tid": tid,
            "syscall_kva": kva,
            "user_raw": user_raw,
            "kernel_raw": kernel_raw,
        }
        self._raw_events.append(raw)
        self._raw_out.write(json.dumps(raw) + "\n")
        self._written += 1
        if self._written % self._flush_every == 0:
            self._raw_out.flush()
        self.counters["captured"] += 1

    # -- enrichment ------------------------------------------------------
    def _enrich(self, raw: Dict[str, object]) -> Dict[str, object]:
        qpc = int(raw["qpc"])  # type: ignore[arg-type]
        event_mono = self._monotonic_anchor + (qpc - self._qpc_anchor.value) / self._qpc_frequency.value
        modules = self._modules_at(event_mono)

        nt_symbols = self.symbols.get("nt")
        ntdll_symbols = self.symbols.get("ntdll")
        kva = int(raw["syscall_kva"])  # type: ignore[arg-type]

        syscall_name = nt_symbols.resolve(kva - self.ntoskrnl_base) if nt_symbols else None

        user_stack: List[str] = []
        ntdll_frames = 0
        unbacked_frames = 0
        leaf = "none"
        for index, address in enumerate(raw["user_raw"]):  # type: ignore[arg-type]
            module = next(
                (m for m in modules if m.base <= address < m.base + m.size),
                None,
            )
            if module is None:
                unbacked_frames += 1
                rendered = f"unbacked:0x{address:x}"
                kind = "unbacked"
                if self._debug_frames > 0:
                    self._debug_frames -= 1
                    LOG.info(
                        "unbacked frame 0x%x; modules: %s",
                        address,
                        ", ".join(f"{m.name}[0x{m.base:x}+0x{m.size:x}]" for m in modules[:16]),
                    )
            else:
                rva = address - module.base
                if module.name.lower() == "ntdll.dll" and ntdll_symbols is not None:
                    symbol = ntdll_symbols.resolve(rva)
                    if symbol:
                        rendered = symbol
                        ntdll_frames += 1
                    else:
                        rendered = f"{module.name}+0x{rva:x}"
                else:
                    rendered = f"{module.name}+0x{rva:x}"
                kind = module.name.lower()
            if index == 0:
                leaf = kind
            user_stack.append(rendered)

        kernel_stack: List[str] = []
        for address in raw["kernel_raw"]:  # type: ignore[arg-type]
            symbol = nt_symbols.resolve(address - self.ntoskrnl_base) if nt_symbols else None
            kernel_stack.append(symbol or f"kernel:0x{address:x}")

        elapsed_us = (qpc - self._qpc_anchor.value) * 1_000_000 // self._qpc_frequency.value
        iso = (self._utc_anchor + timedelta(microseconds=elapsed_us)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        return {
            "ts": iso,
            "qpc": qpc,
            "cpu": raw["cpu"],
            "pid": raw["pid"],
            "tid": raw["tid"],
            "syscall": syscall_name.split("!", 1)[1].split("+", 1)[0] if syscall_name else None,
            "syscall_kva": f"0x{kva:x}",
            "user_stack": user_stack,
            "kernel_stack": kernel_stack,
            "leaf": leaf,
            "ntdll_frames": ntdll_frames,
            "unbacked_frames": unbacked_frames,
        }

    def finalize(self, etw_stats: Dict[str, int], extra: Dict[str, object]) -> Dict[str, object]:
        syscall_hist: Counter = Counter()
        leaf_hist: Counter = Counter()
        unbacked_addrs: Counter = Counter()
        per_tid: Counter = Counter()

        with open(self.out_path, "w", encoding="utf-8") as handle:
            for raw in self._raw_events:
                record = self._enrich(raw)
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                syscall_hist[record["syscall"] or record["syscall_kva"]] += 1
                leaf_hist[record["leaf"]] += 1
                per_tid[str(record["tid"])] += 1
                for frame in record["user_stack"]:
                    if frame.startswith("unbacked:"):
                        unbacked_addrs[int(frame.split(":", 1)[1], 16)] += 1

        with self._module_lock:
            module_names = [module.name for _, modules in self._module_snapshots[-1:] for module in modules]

        non_ntdll_leaf = sum(
            count for leaf, count in leaf_hist.items() if leaf not in ("ntdll.dll", "none")
        )
        return {
            "target_pid": self.target_pid,
            "modules_mapped": len(module_names),
            "module_names": module_names[:64],
            "module_snapshots": len(self._module_snapshots),
            "session": self.session_name,
            "output": str(self.out_path),
            "raw_output": str(self.raw_path),
            "events_written": len(self._raw_events),
            "counters": dict(self.counters),
            "etw": etw_stats,
            "syscall_histogram": dict(syscall_hist.most_common(64)),
            "leaf_module_histogram": dict(leaf_hist.most_common(32)),
            "non_ntdll_leaf_events": non_ntdll_leaf,
            "unbacked_addresses": [
                {"address": f"0x{address:x}", "hits": hits}
                for address, hits in unbacked_addrs.most_common(32)
            ],
            "per_tid": dict(per_tid.most_common(32)),
            **extra,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ETW SysCallEnter + stack capture for one PID")
    parser.add_argument("--pid", type=int, default=0)
    parser.add_argument("--spawn", type=str, default=None)
    parser.add_argument("--duration", type=float, default=30.0)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--summary", type=Path, default=None)
    parser.add_argument("--symbols", type=Path, default=None)
    parser.add_argument("--no-symbols", action="store_true")
    parser.add_argument("--session", type=str, default="loveletter-syscall")
    parser.add_argument("--ring-buffer-kb", type=int, default=1024)
    parser.add_argument("--min-buffers", type=int, default=64)
    parser.add_argument("--max-buffers", type=int, default=256)
    parser.add_argument("--module-refresh", type=float, default=1.0)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def run_selftest(cache_dir: Path) -> int:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    facts = PeFacts.load(system_root / "System32" / "ntdll.dll")
    symbols = build_symbol_set("ntdll", facts, cache_dir, rename_zw=True)
    matched, checked = validate_against_exports(facts, symbols)
    LOG.info("ntdll publics: %d symbols, export anchors %d/%d", len(symbols.rvas), matched, checked)
    if checked == 0 or matched < checked * 0.9:
        LOG.error("export anchor validation failed (%d/%d)", matched, checked)
        return 3
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    if os.name != "nt":
        LOG.error("Windows only")
        return 1

    cache_dir = args.symbols or Path(os.environ.get("LOCALAPPDATA", ".")) / "etw-syscall-capture" / "symbols"

    if args.selftest:
        return run_selftest(cache_dir)

    if not args.spawn and not args.pid:
        LOG.error("one of --pid or --spawn is required")
        return 1
    if args.out is None:
        LOG.error("--out is required")
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    summary_path = args.summary or args.out.with_suffix(args.out.suffix + ".summary.json")

    try:
        if not enable_debug_privilege():
            LOG.warning("SeDebugPrivilege not enabled; module maps may be incomplete")
        ntoskrnl_base = kernel_image_base()
        LOG.info("ntoskrnl.exe base 0x%016X", ntoskrnl_base)
    except Exception as exc:
        LOG.error("kernel base lookup failed: %s", exc)
        return 2

    symbols: Dict[str, SymbolSet] = {}
    if not args.no_symbols:
        try:
            system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
            nt_facts = PeFacts.load(system_root / "System32" / "ntoskrnl.exe")
            ntdll_facts = PeFacts.load(system_root / "System32" / "ntdll.dll")
            symbols["nt"] = build_symbol_set("nt", nt_facts, cache_dir, rename_zw=False)
            symbols["ntdll"] = build_symbol_set("ntdll", ntdll_facts, cache_dir, rename_zw=True)
            matched, checked = validate_against_exports(ntdll_facts, symbols["ntdll"])
            LOG.info("symbols ready (ntdll export anchors %d/%d)", matched, checked)
        except Exception as exc:
            LOG.warning("symbol enrichment unavailable (%s); continuing with raw addresses", exc)
            symbols = {}

    capture = Capture(
        target_pid=args.pid,
        out_path=args.out,
        symbols=symbols,
        ntoskrnl_base=ntoskrnl_base,
        ring_buffer_kb=args.ring_buffer_kb,
        min_buffers=args.min_buffers,
        max_buffers=args.max_buffers,
        session_name=args.session,
        module_refresh_s=args.module_refresh,
    )

    child: Optional[subprocess.Popen] = None
    try:
        capture.start()
    except Exception as exc:
        LOG.error("session start failed: %s", exc)
        LOG.error("if the session already exists: logman stop %s -ets", args.session)
        return 2

    try:
        if args.spawn:
            LOG.info("spawning: %s", args.spawn)
            child = subprocess.Popen(args.spawn)
            capture.attach_process(child.pid)
        else:
            capture.attach_process(args.pid)
        LOG.info("capturing pid %d", capture.target_pid)

        deadline = time.monotonic() + args.duration if args.duration > 0 else None
        next_refresh = time.monotonic() + args.module_refresh
        while True:
            time.sleep(0.1)
            if time.monotonic() >= next_refresh:
                try:
                    capture.refresh_modules()
                except Exception as exc:  # a transient module-map failure must not end the run
                    LOG.debug("module refresh failed: %s", exc)
                next_refresh = time.monotonic() + args.module_refresh
            if child is not None and child.poll() is not None:
                LOG.info("target exited with code %s", child.returncode)
                break
            if child is None and capture._process_handle and not process_alive(capture._process_handle):  # noqa: SLF001
                LOG.info("target process exited")
                break
            if deadline is not None and time.monotonic() >= deadline:
                LOG.info("duration reached")
                break
    except KeyboardInterrupt:
        LOG.info("interrupted")
    finally:
        etw_stats = capture.stop()
        if child is not None and child.poll() is None:
            child.terminate()

    summary = capture.finalize(
        etw_stats,
        {
            "spawn": args.spawn,
            "duration_s": args.duration,
            "symbols": bool(symbols),
        },
    )
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    LOG.info(
        "captured %d events -> %s (summary %s)",
        summary["events_written"],
        args.out,
        summary_path,
    )
    return 0 if summary["events_written"] else 3


if __name__ == "__main__":
    sys.exit(main())
