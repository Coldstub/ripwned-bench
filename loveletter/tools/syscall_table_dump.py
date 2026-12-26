#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""syscall_table_dump.py - static x64 syscall-number table dumper for a Windows ntdll image.

Purpose
    Parses the PE export directory of an ntdll image, walks every Nt* / Zw* export and
    reads the syscall number out of the stub bytes. Each number is cross-checked against
    the stub's address order - the property the sorted-export-table resolvers rely on -
    and every Zw* twin against its Nt* counterpart. Emits the table as CSV or JSON and
    compares two tables (this image against a previous dump, or against a published one).

Usage
    python syscall_table_dump.py ntdll.dll                       CSV on stdout
    python syscall_table_dump.py ntdll.dll -o table.csv
    python syscall_table_dump.py ntdll.dll --json -o table.json
    python syscall_table_dump.py ntdll.dll --all                 include the Zw* twins
    python syscall_table_dump.py ntdll.dll --compare other.csv   diff against a CSV of this tool
    python syscall_table_dump.py ntdll.dll --ntcsv nt.csv --column "Windows 11 and Server (11 24H2)"
    python syscall_table_dump.py --self-test

Inputs
    A Windows ntdll.dll (PE32+, AMD64) of any Windows 10 / 11 build, on disk.

Outputs
    CSV: '#'-prefixed header (image hash, file version, runner build, counts, self-check
    result), then one row per export: Name,SSN,SSNHex,RVA,Source,Stub.
    Source is 'stub' (read from bytes), 'shared' (a stub that is a jmp to a KUSER_SHARED_DATA
    read inside the image, so it never transitions - e.g. NtQuerySystemTime; the number comes
    from address order so a direct caller still has it), 'order' (inferred from address
    order because the stub did not decode - an inline hook or an unusual build), 'function'
    (an Nt*/Zw* export that is not a syscall stub, e.g. NtCurrentTeb) or 'forwarder'.
    JSON: the same as an object under 'meta', 'nt', 'zw', 'self_check'.
    Exit codes: 0 ok, 1 bad input, 2 analysis error, 3 validation failure.

Method
    stub    : the x64 syscall stub is 4c 8b d1 (mov r10,rcx) b8 <imm32> (mov eax,ssn)
              followed either by the SharedUserData test (f6 04 25 08 03 fe 7f 01) or by a
              ret; unimplemented calls are b8 <imm32> c3. The imm32 is the number.
    order   : sorted by address, the Nt* stubs run in number order with no gaps - every
              number has a stub, implemented or not - so the position in that run equals
              the number. This is the fact behind the Halo's Gate style neighbours.
    twins   : each Zw* stub carries the same number as its Nt* twin.
    self    : position != number, a twin that disagrees, or a run that does not start at 0
              is a validation failure (exit 3); the table is still printed.

Case
    LAB-LOVELETTER-C2 (lab tooling). Written 2026-12-25. Python 3.11+, stdlib only.
"""
import argparse
import copy
import csv
import datetime
import hashlib
import json
import logging
import os
import platform
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

TOOL_VERSION = "1.0.1"

EXIT_OK = 0
EXIT_INPUT = 1
EXIT_ANALYSIS = 2
EXIT_VALIDATION = 3

MAGIC_MZ = 0x5A4D
MAGIC_PE = 0x00004550
PE32PLUS_MAGIC = 0x20B
MACHINE_AMD64 = 0x8664
DIR_EXPORT = 0
OPT_DATA_DIR = 112                 # PE32+ optional header: DataDirectory offset
OPT_TO_COFF = -16                  # optional header offset -> COFF TimeDateStamp field
STUB_LOOKAHEAD = 24                # bytes read at each export: prologue + opcode + imm32 + tail

STUB_PROLOGUE = b"\x4c\x8b\xd1"    # mov r10, rcx (3 bytes)
OPC_MOV_EAX = 0xB8                 # mov eax, imm32
OPC_JMP = 0xE9                    # jmp rel32
OPC_RET = 0xC3
STUB_TEST_TAIL = b"\xf6\x04\x25\x08\x03\xfe\x7f\x01"   # test byte ptr [SharedUserData+0x308], 1

SOURCE_STUB = "stub"
SOURCE_ORDER = "order"
SOURCE_SHARED = "shared"
SOURCE_FUNCTION = "function"
SOURCE_FORWARDER = "forwarder"

SHARED_THUNK = b"\x48\x8b\x04\x25"    # mov rax, [SharedUserData+offset]
SHARED_USER_BASE = 0x7FFE0000

CSV_FIELDS = ["Name", "SSN", "SSNHex", "RVA", "Source", "Stub"]

LOG = logging.getLogger("syscall_table_dump")


class InputError(Exception):
    """The file is not an image this tool can read (exit 1)."""


class AnalysisError(Exception):
    """The image is valid but the export directory could not be walked (exit 2)."""


@dataclass
class Section:
    va: int
    vsize: int
    raw: int
    rawsize: int


@dataclass
class Export:
    name: str
    rva: int
    ssn: Optional[int]
    source: str
    stub: str


@dataclass
class Table:
    nt: list = field(default_factory=list)
    zw: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    failures: list = field(default_factory=list)


def sha256_hex(data: bytes) -> str:
    """SHA-256 of the image bytes, hex, lowercase."""
    return hashlib.sha256(data).hexdigest()


def read_cstring(data: bytes, off: int) -> str:
    """NUL-terminated ASCII string at a file offset."""
    end = data.find(b"\x00", off)
    if end < 0:
        raise AnalysisError(f"unterminated string at file offset 0x{off:x}")
    return data[off:end].decode("ascii", errors="replace")


def rva_to_offset(rva: int, sections: list, data: bytes, lookahead: int = 0) -> int:
    """File offset of an RVA; AnalysisError when it falls outside every section or the file."""
    for s in sections:
        span = max(s.vsize, s.rawsize)
        if s.va <= rva < s.va + span:
            off = rva - s.va + s.raw
            if off < 0 or off + lookahead > len(data):
                raise AnalysisError(f"RVA 0x{rva:x} maps outside the file")
            return off
    raise AnalysisError(f"RVA 0x{rva:x} is not inside any section")


def parse_sections(data: bytes) -> tuple:
    """Section table of a PE32+ AMD64 image; also returns the optional header offset."""
    if len(data) < 0x40 or struct.unpack_from("<H", data, 0)[0] != MAGIC_MZ:
        raise InputError("not an MZ image")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 0x108 > len(data) or struct.unpack_from("<I", data, pe_off)[0] != MAGIC_PE:
        raise InputError("PE signature not found")
    machine, num_sections = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if machine != MACHINE_AMD64:
        raise InputError(f"not an AMD64 image (machine=0x{machine:x}); x64 ntdll only")
    if magic != PE32PLUS_MAGIC:
        raise InputError(f"not a PE32+ image (magic=0x{magic:x}); x64 ntdll only")
    table = opt + opt_size
    sections = []
    for i in range(num_sections):
        off = table + i * 40
        vsize, va, rawsize, raw = struct.unpack_from("<IIII", data, off + 8)
        sections.append(Section(va, vsize, raw, rawsize))
    return sections, opt


def parse_exports(data: bytes, sections: list, opt: int) -> tuple:
    """(name, function RVA) for every named export, plus the export directory's RVA span."""
    exp_rva, exp_size = struct.unpack_from("<II", data, opt + OPT_DATA_DIR + DIR_EXPORT * 8)
    if exp_rva == 0 or exp_size == 0:
        raise AnalysisError("the image has no export directory")
    base = rva_to_offset(exp_rva, sections, data)
    n_funcs, n_names, addr_funcs, addr_names, addr_ords = struct.unpack_from("<IIIII", data, base + 20)
    if n_names == 0:
        raise AnalysisError("the export directory names nothing")
    funcs = rva_to_offset(addr_funcs, sections, data)
    names = rva_to_offset(addr_names, sections, data)
    ords = rva_to_offset(addr_ords, sections, data)
    exports = []
    for i in range(n_names):
        name_rva = struct.unpack_from("<I", data, names + 4 * i)[0]
        ordinal = struct.unpack_from("<H", data, ords + 2 * i)[0]
        if ordinal >= n_funcs:
            raise AnalysisError(f"export ordinal {ordinal} out of range")
        func_rva = struct.unpack_from("<I", data, funcs + 4 * ordinal)[0]
        exports.append((read_cstring(data, rva_to_offset(name_rva, sections, data)), func_rva))
    return exports, exp_rva, exp_size


def decode_stub(stub: bytes) -> tuple:
    """(ssn, True) when the bytes are an x64 syscall stub; (None, False) otherwise."""
    if len(stub) >= 8 and stub[:3] == STUB_PROLOGUE and stub[3] == OPC_MOV_EAX:
        tail = stub[8:]
        if tail[:len(STUB_TEST_TAIL)] == STUB_TEST_TAIL or (tail and tail[0] == OPC_RET):
            return struct.unpack_from("<I", stub, 4)[0], True
    if len(stub) >= 6 and stub[0] == OPC_MOV_EAX and stub[5] == OPC_RET:
        return struct.unpack_from("<I", stub, 1)[0], True
    return None, False


def is_shared_thunk(stub: bytes) -> bool:
    """True for code that answers from KUSER_SHARED_DATA instead of transitioning."""
    return (len(stub) >= 8 and stub[:4] == SHARED_THUNK
            and struct.unpack_from("<I", stub, 4)[0] & 0xFFFF0000 == SHARED_USER_BASE)


def jump_target(rva: int, stub: bytes) -> Optional[int]:
    """RVA a rel32 jmp at the stub start lands on, when there is one."""
    if len(stub) < 5 or stub[0] != OPC_JMP:
        return None
    return rva + 5 + struct.unpack_from("<i", stub, 1)[0]


def build_table(data: bytes, exports: list, sections: list, exp_rva: int, exp_size: int) -> Table:
    """Classify every Nt* / Zw* export; number from stub bytes, address order as the fallback."""
    table = Table()
    pending = []

    def bytes_at(rva: int) -> bytes:
        """STUB_LOOKAHEAD bytes at an RVA inside the image, empty when it falls outside."""
        try:
            off = rva_to_offset(rva, sections, data, STUB_LOOKAHEAD)
        except AnalysisError:
            return b""
        return data[off:off + STUB_LOOKAHEAD]

    for name, rva in exports:
        if not name.startswith(("Nt", "Zw")):
            continue
        if exp_rva <= rva < exp_rva + exp_size:
            pending.append(Export(name, rva, None, SOURCE_FORWARDER, ""))
            continue
        stub = bytes_at(rva)
        ssn, is_stub = decode_stub(stub)
        if is_stub:
            source = SOURCE_STUB
        else:
            # NtQuerySystemTime and friends are a jmp to a SharedUserData read inside
            # the image; a jmp anywhere else stays 'order' (hook or unusual build)
            target = jump_target(rva, stub)
            if is_shared_thunk(stub) or (target is not None and is_shared_thunk(bytes_at(target))):
                source = SOURCE_SHARED
            else:
                source = SOURCE_ORDER
        pending.append(Export(name, rva, ssn, source, stub.hex()))

    # the stub block is the address span of everything that decoded. An export that did
    # not decode and sits outside it is an Nt*/Zw* function, not a syscall (NtCurrentTeb).
    decoded = [e.rva for e in pending if e.source == SOURCE_STUB]
    lo, hi = (min(decoded), max(decoded)) if decoded else (0, -1)
    for e in pending:
        if e.source in (SOURCE_ORDER, SOURCE_SHARED) and not (lo <= e.rva <= hi):
            e.source = SOURCE_FUNCTION
        (table.nt if e.name.startswith("Nt") else table.zw).append(e)
    table.nt.sort(key=lambda e: e.rva)
    table.zw.sort(key=lambda e: e.rva)

    # address order: the position in the block equals the number
    for group in (table.nt, table.zw):
        position = 0
        for e in group:
            if e.source in (SOURCE_ORDER, SOURCE_SHARED):
                e.ssn = position
            if e.source != SOURCE_FUNCTION:
                position += 1

    table.meta["counts"] = {
        "nt": len(table.nt),
        "zw": len(table.zw),
        "stub": sum(1 for e in table.nt + table.zw if e.source == SOURCE_STUB),
        "shared": sum(1 for e in table.nt + table.zw if e.source == SOURCE_SHARED),
        "order": sum(1 for e in table.nt + table.zw if e.source == SOURCE_ORDER),
        "function": sum(1 for e in table.nt + table.zw if e.source == SOURCE_FUNCTION),
        "forwarder": sum(1 for e in table.nt + table.zw if e.source == SOURCE_FORWARDER),
    }
    return table


def self_check(table: Table) -> list:
    """Validation gates: address order equals the number, the twins agree, the run starts at 0."""
    failures = []
    position = 0
    for e in table.nt:
        if e.source == SOURCE_FUNCTION:
            continue
        if e.source == SOURCE_STUB and e.ssn != position:
            failures.append(f"order mismatch: {e.name} ssn=0x{e.ssn:x} position=0x{position:x}")
        position += 1
    twins = {e.name[2:]: e for e in table.zw if e.source != SOURCE_FUNCTION}
    for e in table.nt:
        twin = twins.get(e.name[2:])
        if twin is None or e.ssn is None or twin.ssn is None:
            continue
        if twin.ssn != e.ssn:
            failures.append(f"twin mismatch: {e.name}=0x{e.ssn:x} {twin.name}=0x{twin.ssn:x}")
    first = next((e for e in table.nt if e.source != SOURCE_FUNCTION), None)
    if first is None or first.ssn != 0:
        failures.append("the Nt* run does not start at 0")
    return failures


def image_file_version(path: Path) -> str:
    """File version from the VS_VERSIONINFO resource (Windows); empty elsewhere."""
    if os.name != "nt":
        return ""
    try:
        import ctypes
        ver = ctypes.WinDLL("version", use_last_error=True)
        ver.GetFileVersionInfoSizeW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        ver.GetFileVersionInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        ver.VerQueryValueW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p),
                                       ctypes.POINTER(ctypes.c_uint32)]
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if size == 0:
            return ""
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return ""
        ptr = ctypes.c_void_p()
        length = ctypes.c_uint32()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)) or not ptr.value:
            return ""
        words = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_uint32))
        ms, ls = words[2], words[3]
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except OSError:
        return ""


def host_build() -> str:
    """Version of the system running the tool (context only; the image version is the table's)."""
    if os.name != "nt":
        return platform.platform()
    v = sys.getwindowsversion()
    return f"{v.major}.{v.minor}.{v.build}"


def make_meta(path: Path, data: bytes, table: Table, opt: int, failures: list) -> dict:
    """Header facts: what was read, by what, with what result."""
    ts = struct.unpack_from("<I", data, opt + OPT_TO_COFF)[0]
    return {
        "image": path.name,
        "size": str(len(data)),
        "sha256": sha256_hex(data),
        "pe_timestamp_utc": datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat(timespec="seconds"),
        "file_version": image_file_version(path) or "unknown",
        "host_build": host_build(),
        "tool": f"syscall_table_dump.py {TOOL_VERSION}",
        "python": platform.python_version(),
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "counts": ", ".join(f"{k}={v}" for k, v in table.meta["counts"].items()),
        "self_check": "ok" if not failures else "FAIL",
    }


def render_csv(table: Table, meta: dict, include_zw: bool) -> str:
    """CSV text: '#' header, then one row per export."""
    lines = [f"# {k}: {v}" for k, v in meta.items()]
    rows = table.nt + (table.zw if include_zw else [])
    lines.append(",".join(CSV_FIELDS))
    for e in rows:
        ssn = "" if e.ssn is None else str(e.ssn)
        ssn_hex = "" if e.ssn is None else f"0x{e.ssn:04x}"
        lines.append(f"{e.name},{ssn},{ssn_hex},0x{e.rva:x},{e.source},{e.stub}")
    return "\n".join(lines) + "\n"


def render_json(table: Table, meta: dict) -> str:
    """JSON text of the whole table."""
    def row(e: Export) -> dict:
        return {"Name": e.name, "SSN": e.ssn, "RVA": f"0x{e.rva:x}", "Source": e.source, "Stub": e.stub}

    return json.dumps({"meta": meta, "nt": [row(e) for e in table.nt], "zw": [row(e) for e in table.zw],
                       "self_check": table.failures}, indent=2) + "\n"


def load_compare(path: Path) -> dict:
    """Name -> SSN from a CSV written by this tool ('#' lines skipped)."""
    result = {}
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader((line for line in fh if not line.startswith("#")))
        if reader.fieldnames is None or "Name" not in reader.fieldnames or "SSN" not in reader.fieldnames:
            raise InputError(f"{path.name}: not a table written by this tool (Name,SSN columns expected)")
        for row in reader:
            if row["Name"] and row["SSN"] not in (None, ""):
                result[row["Name"]] = int(row["SSN"])
    return result


def load_ntcsv(path: Path, column: str) -> dict:
    """Name -> SSN from one column of a published per-release table (j00ru/windows-syscalls layout)."""
    result = {}
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader, None)
        if header is None or column not in header:
            raise InputError(f"{path.name}: column {column!r} not found")
        idx = header.index(column)
        for row in reader:
            if len(row) <= idx or not row[0]:
                continue
            match = re.match(r"0x([0-9a-fA-F]+)", row[idx].strip())
            if match:
                result[row[0]] = int(match.group(1), 16)
    return result


def compare_tables(left: dict, right: dict) -> dict:
    """Set difference and number changes between two name -> SSN tables."""
    changed = {name: (left[name], right[name]) for name in left.keys() & right.keys() if left[name] != right[name]}
    return {"only_left": sorted(left.keys() - right.keys()),
            "only_right": sorted(right.keys() - left.keys()),
            "changed": changed}


def cap_names(names: list, limit: int = 12) -> str:
    """First names of a list as text, the remainder counted."""
    head = ", ".join(names[:limit])
    return head if len(names) <= limit else f"{head}, ... (+{len(names) - limit})"


def report_compare(label: str, other: Path, ours: dict, theirs: dict) -> int:
    """Print a comparison; exit code 3 when a shared name carries different numbers."""
    diff = compare_tables(ours, theirs)
    print(f"compare: {label} vs {other.name} ({len(ours)} / {len(theirs)} names)")
    print(f"  only in {label}: {len(diff['only_left'])} {cap_names(diff['only_left'])}")
    print(f"  only in {other.name}: {len(diff['only_right'])} {cap_names(diff['only_right'])}")
    print(f"  changed: {len(diff['changed'])}")
    for name, (a, b) in sorted(diff["changed"].items())[:20]:
        print(f"    {name}: 0x{a:x} -> 0x{b:x}")
    return EXIT_VALIDATION if diff["changed"] else EXIT_OK


def self_test() -> int:
    """Unit checks on known stub bytes and a synthetic image; 0 when every check passes."""
    stub_cases = [
        ("syscall stub, SharedUserData tail", "4c8bd1b845000000f604250803fe7f01", (0x45, True)),
        ("syscall stub, ret tail", "4c8bd1b801000000c3", (1, True)),
        ("unimplemented stub", "b801000000c3", (1, True)),
        ("jmp hook", "e91122334490909090909090", (None, False)),
        ("NtCurrentTeb", "65488b042430c3cccccccc", (None, False)),
    ]

    blob = bytearray(0x3000)

    def place(rva: int, hx: str) -> None:
        raw = bytes.fromhex(hx)
        blob[rva - 0x1000:rva - 0x1000 + len(raw)] = raw

    place(0x1000, "4c8bd1b800000000" + "f604250803fe7f01")   # NtA = 0
    place(0x1020, "4c8bd1b800000000" + "f604250803fe7f01")   # ZwA
    place(0x1040, "e911223344" + "90" * 12)                   # NtB: hooked, number from order
    place(0x1060, "b801000000c3")                             # ZwB: unimplemented form, 1
    place(0x1080, "4c8bd1b802000000" + "f604250803fe7f01")   # NtC = 2
    place(0x10A0, "4c8bd1b802000000" + "c3")                  # ZwC
    place(0x10C0, "e93b100000" + "cc" * 19)                      # NtD: jmp to the SharedUserData thunk
    place(0x10E0, "4c8bd1b803000000" + "f604250803fe7f01")   # ZwD = 3
    place(0x2000, "65488b042430c3")                           # NtCurrentTeb: not a syscall
    place(0x2100, "488b04251400fe7f48890133c0c3")             # the thunk NtD jumps to
    sections = [Section(0x1000, 0x2000, 0, 0x3000)]
    exports = [("ZwC", 0x10A0), ("NtCurrentTeb", 0x2000), ("NtB", 0x1040), ("NtA", 0x1000),
               ("ZwA", 0x1020), ("NtC", 0x1080), ("ZwB", 0x1060), ("NtD", 0x10C0), ("ZwD", 0x10E0),
               ("RtlExitUserThread", 0x1200)]
    table = build_table(bytes(blob), exports, sections, 0x3000, 0x100)
    bad_order = copy.deepcopy(table)
    bad_order.nt[2].ssn = 3
    bad_twin = copy.deepcopy(table)
    bad_twin.nt[0].ssn = 7

    checks = [(f"stub: {name}", decode_stub(bytes.fromhex(hx)) == want) for name, hx, want in stub_cases]
    checks += [
        ("stub: SharedUserData thunk", is_shared_thunk(bytes.fromhex("488b04251400fe7f48890133c0c3"))),
        ("table: Nt* sorted by address",
         [e.name for e in table.nt] == ["NtA", "NtB", "NtC", "NtD", "NtCurrentTeb"]),
        ("table: hooked stub numbered from order", table.nt[1].ssn == 1 and table.nt[1].source == SOURCE_ORDER),
        ("table: shared-data stub keeps its slot", table.nt[3].ssn == 3 and table.nt[3].source == SOURCE_SHARED),
        ("table: NtCurrentTeb is a function, not a syscall",
         table.nt[4].source == SOURCE_FUNCTION and table.nt[4].ssn is None),
        ("table: counts", table.meta["counts"] == {"nt": 5, "zw": 4, "stub": 6, "shared": 1, "order": 1,
                                                   "function": 1, "forwarder": 0}),
        ("check: clean table passes", self_check(table) == []),
        ("check: order mismatch is caught", len(self_check(bad_order)) == 2),
        ("check: twin mismatch is caught", any("twin" in f for f in self_check(bad_twin))),
    ]
    failed = [name for name, ok in checks if not ok]
    for name in failed:
        LOG.error("self-test: %s", name)
    print(f"self-test: {len(checks) - len(failed)}/{len(checks)} passed")
    return EXIT_VALIDATION if failed else EXIT_OK


class CliParser(argparse.ArgumentParser):
    """argparse that reports a wrong command line as bad input (exit 1), not as its own exit 2."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(EXIT_INPUT)


def parse_args(argv: Optional[list[str]]) -> argparse.Namespace:
    """Command line."""
    parser = CliParser(
        prog="syscall_table_dump.py",
        description="Static x64 syscall-number table dumper for a Windows ntdll image.")
    parser.add_argument("image", nargs="?", type=Path, help="ntdll.dll (PE32+, AMD64)")
    parser.add_argument("-o", "--output", type=Path, help="write here instead of stdout")
    parser.add_argument("--json", action="store_true", help="JSON instead of CSV")
    parser.add_argument("--all", action="store_true", help="include the Zw* twins")
    parser.add_argument("--compare", type=Path, help="CSV written by this tool to diff against")
    parser.add_argument("--ntcsv", type=Path, help="published per-release table (j00ru/windows-syscalls layout)")
    parser.add_argument("--column", help="column of --ntcsv to read, e.g. \"Windows 11 and Server (11 24H2)\"")
    parser.add_argument("--self-test", action="store_true", help="run the unit checks and exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="diagnostics on stderr")
    args = parser.parse_args(argv)
    if not args.self_test and args.image is None:
        parser.error("an image is required (or --self-test)")
    if args.ntcsv and not args.column:
        parser.error("--ntcsv needs --column")
    return args


def main(argv: Optional[list[str]] = None) -> int:
    """Entry point."""
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(message)s", stream=sys.stderr)
    if args.self_test:
        return self_test()

    try:
        data = args.image.read_bytes()
    except OSError as exc:
        LOG.error("%s: %s", args.image, exc)
        return EXIT_INPUT
    digest = sha256_hex(data)
    LOG.info("%s: %d bytes, sha256 %s", args.image.name, len(data), digest)

    try:
        sections, opt = parse_sections(data)
        exports, exp_rva, exp_size = parse_exports(data, sections, opt)
        table = build_table(data, exports, sections, exp_rva, exp_size)
    except InputError as exc:
        LOG.error("%s: %s", args.image.name, exc)
        return EXIT_INPUT
    except AnalysisError as exc:
        LOG.error("%s: %s", args.image.name, exc)
        return EXIT_ANALYSIS

    table.failures = self_check(table)
    for failure in table.failures:
        LOG.error("self-check: %s", failure)
    meta = make_meta(args.image, data, table, opt, table.failures)

    text = render_json(table, meta) if args.json else render_csv(table, meta, args.all)
    if args.output:
        try:
            args.output.write_text(text, encoding="utf-8", newline="\n")
        except OSError as exc:
            LOG.error("%s: %s", args.output, exc)
            return EXIT_INPUT
    else:
        sys.stdout.write(text)

    rc = EXIT_VALIDATION if table.failures else EXIT_OK
    ours = {e.name: e.ssn for e in table.nt if e.ssn is not None}
    try:
        if args.compare:
            rc = max(rc, report_compare(args.image.name, args.compare, ours, load_compare(args.compare)))
        if args.ntcsv:
            rc = max(rc, report_compare(args.image.name, args.ntcsv, ours, load_ntcsv(args.ntcsv, args.column)))
    except (InputError, OSError) as exc:
        LOG.error("%s", exc)
        return EXIT_INPUT
    return rc


if __name__ == "__main__":
    sys.exit(main())
