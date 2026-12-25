#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""loveletter wire witness — JA3 / JA4 / JA4S computation for the v3 channel.

Purpose : turn a captured TLS ClientHello/ServerHello (raw bytes, or a pcap /
          pcapng) into the fingerprints a network sensor would publish, so the
          Suricata rules in labs/loveletter/rules/ can be written against
          measured values instead of a literature JA4. Implements the FoxIO
          JA4 specification (https://github.com/FoxIO-LLC/ja4, technical_details/
          JA4.md) and the Salesforce JA3 specification (version,ciphers,
          extensions,curves,point-formats -> md5).

Usage   : python tools/ja4_calc.py --self-test
          python tools/ja4_calc.py --pcap <file.pcap|pcapng>
          python tools/ja4_calc.py --hex <file> [--role client|server]
          python tools/ja4_calc.py --hex <file> --assume-sni <domain>
Inputs  : a pcap/pcapng file, or a hex/binary dump of one TLS handshake
          message (record header optional). sha256 of every input is printed
          before processing.
Outputs : JSON per handshake: ja4, ja4_r, ja4_o, ja3 string + md5, ja4s, plus
          the component lists (ciphers, extensions, sig algs, ALPN, SNI).
Case ID : LAB-LOVELETTER-WIRE
Tools   : Python 3.11+ (stdlib only). Self-test vectors are the published
          FoxIO examples (JA4 canonical string, JA4_b/JA4_c hashes) and the
          JA4S values FoxIO's wireshark test suite asserts on their own pcaps.

Exit codes: 0 ok, 1 bad input, 2 analysis error, 3 validation failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

LOG = logging.getLogger("ja4_calc")

GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

EXT_SNI = 0x0000
EXT_ALPN = 0x0010
EXT_SIG_ALGS = 0x000D
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SUPPORTED_VERSIONS = 0x002B

VERSION_MAP = {
    0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
    0x0300: "s3", 0x0002: "s2",
}

TLS_HANDSHAKE_RECORD = 0x16
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02


def is_grease(value: int) -> bool:
    """True for the 16 GREASE code points (RFC 8701)."""
    return value in GREASE


def _hex4(value: int) -> str:
    return f"{value:04x}"


def _sha256_12(text: str) -> str:
    if not text:
        return "000000000000"
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def _alpn_pair(value: bytes) -> str:
    """First+last character of the first ALPN value, per the JA4 spec.

    Falls back to the hex representation of the first and last byte when
    either edge is not an ASCII alphanumeric character (FoxIO wireshark
    plugin: hex[first >> 4] + hex[last & 0x0f]).
    """
    if not value:
        return "00"
    first, last = value[0], value[-1]
    if _is_alnum(first) and _is_alnum(last):
        return chr(first) + chr(last)
    hexdigits = "0123456789abcdef"
    return hexdigits[first >> 4] + hexdigits[last & 0x0F]


def _is_alnum(byte: int) -> bool:
    return (0x30 <= byte <= 0x39) or (0x41 <= byte <= 0x5A) or (0x61 <= byte <= 0x7A)


@dataclass
class ClientHello:
    """Parsed TLS ClientHello, only the fields JA3/JA4 need."""

    legacy_version: int = 0
    random: bytes = b""
    session_id: bytes = b""
    ciphers: List[int] = field(default_factory=list)
    compression: List[int] = field(default_factory=list)
    ext_types: List[int] = field(default_factory=list)
    ext_data: Dict[int, bytes] = field(default_factory=dict)
    sni: Optional[str] = None
    alpn: List[str] = field(default_factory=list)
    sig_algs: List[int] = field(default_factory=list)
    supported_versions: List[int] = field(default_factory=list)
    groups: List[int] = field(default_factory=list)
    point_formats: List[int] = field(default_factory=list)

    # -- JA4 ---------------------------------------------------------------
    def version_token(self) -> str:
        """Highest non-GREASE supported_versions, else the handshake version."""
        versions = [v for v in self.supported_versions if not is_grease(v)]
        if versions:
            return VERSION_MAP.get(max(versions), "00")
        return VERSION_MAP.get(self.legacy_version, "00")

    def cipher_count(self) -> int:
        return len([c for c in self.ciphers if not is_grease(c)])

    def extension_count(self) -> int:
        return len([e for e in self.ext_types if not is_grease(e)])

    def cipher_list_hex(self) -> str:
        ciphers = sorted(_hex4(c) for c in self.ciphers if not is_grease(c))
        return ",".join(ciphers)

    def extension_list_hex(self, exclude: Sequence[int] = ()) -> str:
        excluded = set(exclude)
        exts = sorted(
            _hex4(e) for e in self.ext_types
            if not is_grease(e) and e not in excluded
        )
        return ",".join(exts)

    def sig_alg_list_hex(self) -> str:
        return ",".join(_hex4(s) for s in self.sig_algs if not is_grease(s))

    def ja4_a(self) -> str:
        proto = "t"
        sni_flag = "d" if self.sni is not None else "i"
        alpn = _alpn_pair(self.alpn[0].encode("utf-8", "replace")) if self.alpn else "00"
        return (
            f"{proto}{self.version_token()}{sni_flag}"
            f"{min(self.cipher_count(), 99):02d}"
            f"{min(self.extension_count(), 99):02d}"
            f"{alpn}"
        )

    def ja4(self) -> Dict[str, str]:
        cipher_hash = _sha256_12(self.cipher_list_hex())
        ext_text = self.extension_list_hex(exclude=(EXT_SNI, EXT_ALPN))
        sig_text = self.sig_alg_list_hex()
        c_input = f"{ext_text}_{sig_text}" if sig_text else ext_text
        ext_hash = _sha256_12(c_input)
        a = self.ja4_a()
        ja4 = f"{a}_{cipher_hash}_{ext_hash}"
        ja4_r = f"{a}_{self.cipher_list_hex()}_{c_input}"
        ja4_o = f"{a}_{cipher_hash}_{self.extension_list_hex()}_{sig_text}"
        return {"ja4": ja4, "ja4_r": ja4_r, "ja4_o": ja4_o,
                "ja4_a": a, "ja4_b": cipher_hash, "ja4_c": ext_hash}

    # -- JA3 ---------------------------------------------------------------
    def ja3_string(self) -> str:
        ciphers = "-".join(str(c) for c in self.ciphers if not is_grease(c))
        exts = "-".join(str(e) for e in self.ext_types if not is_grease(e))
        curves = "-".join(str(g) for g in self.groups if not is_grease(g))
        formats = "-".join(str(f) for f in self.point_formats if not is_grease(f))
        return f"{self.legacy_version},{ciphers},{exts},{curves},{formats}"

    def ja3(self) -> Dict[str, str]:
        seg = self.ja3_string()
        return {"ja3": seg,
                "ja3_md5": hashlib.md5(seg.encode("ascii")).hexdigest()}


@dataclass
class ServerHello:
    """Parsed TLS ServerHello — the JA4S inputs."""

    legacy_version: int = 0
    cipher: int = 0
    compression: int = 0
    ext_types: List[int] = field(default_factory=list)
    ext_data: Dict[int, bytes] = field(default_factory=dict)
    alpn: Optional[str] = None

    def version_token(self) -> str:
        return VERSION_MAP.get(self.legacy_version, "00")

    def ja4s(self) -> Dict[str, str]:
        proto = "t"
        alpn = _alpn_pair(self.alpn.encode("utf-8", "replace")) if self.alpn else "00"
        ext_text = ",".join(_hex4(e) for e in self.ext_types if not is_grease(e))
        a = f"{proto}{self.version_token()}{min(len(self.ext_types), 99):02d}{alpn}"
        b = _hex4(self.cipher)
        c = _sha256_12(ext_text)
        return {"ja4s": f"{a}_{b}_{c}", "ja4s_r": f"{a}_{b}_{ext_text}",
                "ja4s_a": a, "ja4s_b": b, "ja4s_c": c}


# ---------------------------------------------------------------------------
# TLS parsing
# ---------------------------------------------------------------------------

def _read_u16(buf: bytes, off: int) -> Tuple[int, int]:
    return struct.unpack_from("!H", buf, off)[0], off + 2


def _read_vec8(buf: bytes, off: int) -> Tuple[bytes, int]:
    length = buf[off]
    return buf[off + 1: off + 1 + length], off + 1 + length


def _read_vec16(buf: bytes, off: int) -> Tuple[bytes, int]:
    length = struct.unpack_from("!H", buf, off)[0]
    return buf[off + 2: off + 2 + length], off + 2 + length


def _read_vec24(buf: bytes, off: int) -> Tuple[bytes, int]:
    length = int.from_bytes(buf[off: off + 3], "big")
    return buf[off + 3: off + 3 + length], off + 3 + length


def parse_client_hello(body: bytes) -> ClientHello:
    """Parse a ClientHello handshake body (type byte already stripped)."""
    if len(body) < 34:
        raise ValueError("ClientHello too short")
    off = 0
    ch = ClientHello()
    ch.legacy_version = struct.unpack_from("!H", body, off)[0]
    off += 2
    ch.random = body[off: off + 32]
    off += 32
    ch.session_id, off = _read_vec8(body, off)
    ciphers, off = _read_vec16(body, off)
    ch.ciphers = [struct.unpack_from("!H", ciphers, i)[0] for i in range(0, len(ciphers), 2)]
    compression, off = _read_vec8(body, off)
    ch.compression = list(compression)
    if off + 2 > len(body):
        return ch
    exts, off = _read_vec16(body, off)
    ext_off = 0
    while ext_off + 4 <= len(exts):
        etype = struct.unpack_from("!H", exts, ext_off)[0]
        elen = struct.unpack_from("!H", exts, ext_off + 2)[0]
        edata = exts[ext_off + 4: ext_off + 4 + elen]
        ch.ext_types.append(etype)
        ch.ext_data[etype] = edata
        ext_off += 4 + elen
    _parse_client_extensions(ch)
    return ch


def _parse_client_extensions(ch: ClientHello) -> None:
    if EXT_SNI in ch.ext_data:
        data = ch.ext_data[EXT_SNI]
        try:
            names, _ = _read_vec16(data, 0)
            off = 0
            while off + 3 <= len(names):
                ntype = names[off]
                nlen = struct.unpack_from("!H", names, off + 1)[0]
                if ntype == 0:
                    ch.sni = names[off + 3: off + 3 + nlen].decode("utf-8", "replace")
                    break
                off += 3 + nlen
        except (struct.error, IndexError):
            ch.sni = None
    if EXT_ALPN in ch.ext_data:
        data = ch.ext_data[EXT_ALPN]
        try:
            protos, _ = _read_vec16(data, 0)
            off = 0
            while off < len(protos):
                plen = protos[off]
                ch.alpn.append(protos[off + 1: off + 1 + plen].decode("utf-8", "replace"))
                off += 1 + plen
        except (struct.error, IndexError):
            pass
    if EXT_SIG_ALGS in ch.ext_data:
        data = ch.ext_data[EXT_SIG_ALGS]
        algs, _ = _read_vec16(data, 0)
        ch.sig_algs = [struct.unpack_from("!H", algs, i)[0] for i in range(0, len(algs), 2)]
    if EXT_SUPPORTED_VERSIONS in ch.ext_data:
        data = ch.ext_data[EXT_SUPPORTED_VERSIONS]
        versions, _ = _read_vec8(data, 0)
        ch.supported_versions = [struct.unpack_from("!H", versions, i)[0]
                                for i in range(0, len(versions), 2)]
    if EXT_SUPPORTED_GROUPS in ch.ext_data:
        data = ch.ext_data[EXT_SUPPORTED_GROUPS]
        groups, _ = _read_vec16(data, 0)
        ch.groups = [struct.unpack_from("!H", groups, i)[0] for i in range(0, len(groups), 2)]
    if EXT_EC_POINT_FORMATS in ch.ext_data:
        data = ch.ext_data[EXT_EC_POINT_FORMATS]
        formats, _ = _read_vec8(data, 0)
        ch.point_formats = list(formats)


def parse_server_hello(body: bytes) -> ServerHello:
    """Parse a ServerHello handshake body (type byte already stripped)."""
    if len(body) < 38:
        raise ValueError("ServerHello too short")
    off = 0
    sh = ServerHello()
    sh.legacy_version = struct.unpack_from("!H", body, off)[0]
    off += 2
    off += 32  # random
    _, off = _read_vec8(body, off)   # session id echo
    sh.cipher = struct.unpack_from("!H", body, off)[0]
    off += 2
    sh.compression = body[off]
    off += 1
    if off + 2 > len(body):
        return sh
    exts, _ = _read_vec16(body, off)
    ext_off = 0
    while ext_off + 4 <= len(exts):
        etype = struct.unpack_from("!H", exts, ext_off)[0]
        elen = struct.unpack_from("!H", exts, ext_off + 2)[0]
        edata = exts[ext_off + 4: ext_off + 4 + elen]
        sh.ext_types.append(etype)
        sh.ext_data[etype] = edata
        ext_off += 4 + elen
    if EXT_ALPN in sh.ext_data:
        data = sh.ext_data[EXT_ALPN]
        try:
            protos, _ = _read_vec16(data, 0)
            if protos:
                sh.alpn = protos[1: 1 + protos[0]].decode("utf-8", "replace")
        except (struct.error, IndexError):
            sh.alpn = None
    return sh


def strip_record(blob: bytes) -> bytes:
    """Accept a raw TLS record or a bare handshake message; return the body."""
    if len(blob) >= 5 and blob[0] == TLS_HANDSHAKE_RECORD:
        length = struct.unpack_from("!H", blob, 3)[0]
        return blob[5: 5 + length]
    if len(blob) >= 4 and blob[0] == HS_CLIENT_HELLO and blob[1] == 0x00:
        body, _ = _read_vec24(blob, 1)
        return body
    if len(blob) >= 4 and blob[0] == HS_SERVER_HELLO and blob[1] == 0x00:
        body, _ = _read_vec24(blob, 1)
        return body
    raise ValueError("not a TLS handshake record or handshake message")


# ---------------------------------------------------------------------------
# pcap / pcapng readers (stdlib only)
# ---------------------------------------------------------------------------

def _iter_pcap(path: Path) -> Iterator[Tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, packet) from a classic pcap file."""
    with path.open("rb") as fh:
        header = fh.read(24)
        if len(header) < 24:
            raise ValueError("pcap header truncated")
        magic = header[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            raise ValueError(f"not a classic pcap (magic {magic.hex()})")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack_from(endian + "I", header, 20)[0]
        while True:
            rec = fh.read(16)
            if len(rec) < 16:
                break
            ts_sec, ts_frac, incl, _orig = struct.unpack_from(endian + "IIII", rec, 0)
            data = fh.read(incl)
            if len(data) < incl:
                break
            ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
            yield ts, linktype, data


def _iter_pcapng(path: Path) -> Iterator[Tuple[float, int, bytes]]:
    """Yield (timestamp, linktype, packet) from a pcapng file."""
    endian = "<"
    linktypes: List[int] = []
    tsresol: List[float] = []
    with path.open("rb") as fh:
        while True:
            head = fh.read(8)
            if len(head) < 8:
                break
            btype = struct.unpack_from(endian + "I", head, 0)[0]
            if btype == 0x0A0D0D0A:  # Section Header Block — endianness may flip
                # The byte-order magic is the first 4 bytes of the body, so it
                # has to be read before the block length can be decoded.
                magic = fh.read(4)
                # The byte-order magic is 0x1A2B3C4D. Written little-endian it
                # lands on disk as 4d 3c 2b 1a; written big-endian as 1a 2b 3c 4d.
                if magic == b"\x4d\x3c\x2b\x1a":
                    endian = "<"
                elif magic == b"\x1a\x2b\x3c\x4d":
                    endian = ">"
                else:
                    raise ValueError("pcapng byte-order magic missing")
                total = struct.unpack_from(endian + "I", head, 4)[0]
                if total < 28:
                    raise ValueError("pcapng section header block too short")
                fh.read(total - 16)   # rest of the body
                fh.read(4)            # trailing block length
                linktypes = []
                tsresol = []
                continue
            total = struct.unpack_from(endian + "I", head, 4)[0]
            if total < 12:
                raise ValueError("pcapng block length invalid")
            body = fh.read(total - 12)
            fh.read(4)  # trailing block length
            if btype == 1:  # Interface Description Block
                linktypes.append(struct.unpack_from(endian + "H", body, 0)[0])
                tsresol.append(1e-6)
                opt = body[8:]
                off = 0
                while off + 4 <= len(opt):
                    ocode, olen = struct.unpack_from(endian + "HH", opt, off)
                    if ocode == 0:
                        break
                    val = opt[off + 4: off + 4 + olen]
                    if ocode == 9 and val:  # if_tsresol
                        tsresol[-1] = 2.0 ** (val[0] & 0x7F) / 1e6
                    off += 4 + ((olen + 3) & ~3)
            elif btype == 6:  # Enhanced Packet Block
                iface, ts_hi, ts_lo, incl, _orig = struct.unpack_from(
                    endian + "IIIII", body, 0)
                data = body[20: 20 + incl]
                raw = (ts_hi << 32) | ts_lo
                ts = raw * tsresol[iface] if iface < len(tsresol) else 0.0
                yield ts, (linktypes[iface] if iface < len(linktypes) else 1), data
            elif btype == 3:  # Simple Packet Block
                orig = struct.unpack_from(endian + "I", body, 0)[0]
                data = body[4: 4 + orig]
                yield 0.0, (linktypes[0] if linktypes else 1), data


def iter_packets(path: Path) -> Iterator[Tuple[float, int, bytes]]:
    if path.suffix.lower() == ".pcapng" or path.read_bytes()[:4] == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(path)
    else:
        yield from _iter_pcap(path)


# ---------------------------------------------------------------------------
# L2/L3/L4 extraction
# ---------------------------------------------------------------------------

def _decode_packet(linktype: int, data: bytes) -> Optional[Tuple[str, int, str, int, int, bytes]]:
    """Return (src, sport, dst, dport, seq, payload) for a TCP segment."""
    payload_ip = None
    if linktype == 1:      # Ethernet
        if len(data) < 14:
            return None
        etype = struct.unpack_from("!H", data, 12)[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:
            etype = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
        if etype not in (0x0800, 0x86DD):
            return None
        payload_ip = data[off:]
    elif linktype in (101, 12, 228, 229):  # RAW IP
        payload_ip = data
    elif linktype == 0:    # NULL / loopback
        if len(data) < 4:
            return None
        payload_ip = data[4:]
    elif linktype == 113:  # Linux cooked capture
        if len(data) < 16:
            return None
        payload_ip = data[16:]
    else:
        return None

    if not payload_ip:
        return None
    version = payload_ip[0] >> 4
    if version == 4:
        if len(payload_ip) < 20:
            return None
        ihl = (payload_ip[0] & 0x0F) * 4
        proto = payload_ip[9]
        src = ".".join(str(b) for b in payload_ip[12:16])
        dst = ".".join(str(b) for b in payload_ip[16:20])
        total_len = struct.unpack_from("!H", payload_ip, 2)[0]
        seg = payload_ip[ihl: total_len] if 0 < total_len <= len(payload_ip) else payload_ip[ihl:]
    elif version == 6:
        if len(payload_ip) < 40:
            return None
        proto = payload_ip[6]
        src = ":".join(f"{payload_ip[i]:02x}{payload_ip[i + 1]:02x}" for i in range(8, 24, 2))
        dst = ":".join(f"{payload_ip[i]:02x}{payload_ip[i + 1]:02x}" for i in range(24, 40, 2))
        seg = payload_ip[40:]
    else:
        return None

    if proto != 6 or len(seg) < 20:
        return None
    sport, dport = struct.unpack_from("!HH", seg, 0)
    seq = struct.unpack_from("!I", seg, 4)[0]
    doff = (seg[12] >> 4) * 4
    return src, sport, dst, dport, seq, seg[doff:]


def extract_tls_handshakes(path: Path, with_time: bool = False) -> List[Tuple]:
    """Return (src, sport, dst, dport, handshake_message) for each TLS hello.

    With with_time=True the first element of each tuple is the timestamp of
    the first packet of the flow that carried the hello, so callers can
    evaluate time-windowed thresholds.
    """
    flows: Dict[Tuple[str, int, str, int], List[Tuple[int, bytes]]] = {}
    flow_ts: Dict[Tuple[str, int, str, int], float] = {}
    for ts, linktype, data in iter_packets(path):
        decoded = _decode_packet(linktype, data)
        if decoded is None:
            continue
        src, sport, dst, dport, seq, payload = decoded
        if not payload:
            continue
        key = (src, sport, dst, dport)
        flows.setdefault(key, []).append((seq, payload))
        if key not in flow_ts or ts < flow_ts[key]:
            flow_ts[key] = ts

    results: List[Tuple] = []
    for key, segments in flows.items():
        segments.sort(key=lambda item: item[0])
        stream = bytearray()
        for seq, payload in segments:
            if stream and seq < len(stream):
                overlap = len(stream) - seq
                if overlap >= len(payload):
                    continue
                payload = payload[overlap:]
            stream.extend(payload)
        off = 0
        while off + 5 <= len(stream):
            rtype = stream[off]
            rlen = struct.unpack_from("!H", stream, off + 3)[0]
            if rtype != TLS_HANDSHAKE_RECORD:
                break
            body = bytes(stream[off + 5: off + 5 + rlen])
            if len(body) < 4:
                break
            htype = body[0]
            hlen = int.from_bytes(body[1:4], "big")
            if htype in (HS_CLIENT_HELLO, HS_SERVER_HELLO):
                if with_time:
                    results.append((flow_ts[key], key[0], key[1], key[2], key[3],
                                    body[: 4 + hlen]))
                else:
                    results.append((key[0], key[1], key[2], key[3], body[: 4 + hlen]))
            off += 5 + rlen
    return results


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def describe_client(ch: ClientHello) -> Dict[str, object]:
    out: Dict[str, object] = {}
    out.update(ch.ja4())
    out.update(ch.ja3())
    out["sni"] = ch.sni
    out["alpn"] = ch.alpn
    out["ciphers"] = [f"{c:04x}" for c in ch.ciphers]
    out["extensions"] = [f"{e:04x}" for e in ch.ext_types]
    out["sig_algs"] = [f"{s:04x}" for s in ch.sig_algs]
    out["supported_versions"] = [f"{v:04x}" for v in ch.supported_versions]
    out["groups"] = [f"{g:04x}" for g in ch.groups]
    out["point_formats"] = ch.point_formats
    return out


def describe_server(sh: ServerHello) -> Dict[str, object]:
    out: Dict[str, object] = {}
    out.update(sh.ja4s())
    out["alpn"] = sh.alpn
    out["cipher"] = f"{sh.cipher:04x}"
    out["extensions"] = [f"{e:04x}" for e in sh.ext_types]
    return out


def assume_sni(ch: ClientHello, domain: str) -> ClientHello:
    """Return a copy of the ClientHello as it would look with an SNI present.

    WinHTTP omits SNI when the target is an IP literal, so a lab capture
    against 127.0.0.1 fingerprints as "i..." while the production channel
    against a domain fingerprints as "d...". This rebuilds the hello with the
    SNI extension the production build would carry, so the rule can be written
    against the production value.

    The SNI extension is excluded from the JA4_c hash by the specification, so
    only the _a section changes (the "i" flag and the extension count). For
    JA3 the extension list is hashed in advertised order, so the insertion
    position matters: Schannel emits server_name first, which is what an
    independent capture of the same stack shows
    (extensions 0000,0005,000a,000b,000d,0023,0017,ff01).
    """
    clone = ClientHello(
        legacy_version=ch.legacy_version,
        random=ch.random,
        session_id=ch.session_id,
        ciphers=list(ch.ciphers),
        compression=list(ch.compression),
        ext_types=list(ch.ext_types),
        ext_data=dict(ch.ext_data),
        sni=domain,
        alpn=list(ch.alpn),
        sig_algs=list(ch.sig_algs),
        supported_versions=list(ch.supported_versions),
        groups=list(ch.groups),
        point_formats=list(ch.point_formats),
    )
    if EXT_SNI not in clone.ext_types:
        name = domain.encode("utf-8")
        body = struct.pack("!H", len(name) + 3) + b"\x00" + \
            struct.pack("!H", len(name)) + name
        clone.ext_types.insert(0, EXT_SNI)
        clone.ext_data[EXT_SNI] = body
    return clone


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def _synthetic_client_hello() -> ClientHello:
    """Rebuild FoxIO's canonical JA4 example (technical_details/JA4.md)."""
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030,
               0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    exts = [0x001B, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002D, 0x000D,
            0x0005, 0x0023, 0x0012, 0x002B, 0xFF01, 0x000B, 0x000A, 0x0015]
    ch = ClientHello()
    ch.legacy_version = 0x0303
    ch.ciphers = ciphers
    ch.ext_types = exts
    ch.sni = "example.com"
    ch.alpn = ["h2"]
    ch.sig_algs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    ch.supported_versions = [0x0304]
    return ch


def self_test() -> int:
    failures: List[str] = []
    ch = _synthetic_client_hello()
    expected = {
        "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
        "ja4_b": "8daaf6152771",
        "ja4_c": "e5627efa2ab1",
    }
    got = ch.ja4()
    for key, want in expected.items():
        if got[key] != want:
            failures.append(f"{key}: expected {want}, got {got[key]}")
    if got["ja4_r"] != ("t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,"
                         "c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,"
                         "0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,"
                         "0805,0501,0806,0601"):
        failures.append(f"ja4_r mismatch: {got['ja4_r']}")

    # No-SNI variant: the flag and the extension count change, the hashes do not.
    no_sni = _synthetic_client_hello()
    no_sni.sni = None
    no_sni.ext_types = [e for e in no_sni.ext_types if e != EXT_SNI]
    got_no_sni = no_sni.ja4()
    if got_no_sni["ja4_b"] != got["ja4_b"]:
        failures.append("JA4_b changed when SNI was removed (must not)")
    if got_no_sni["ja4_c"] != got["ja4_c"]:
        failures.append("JA4_c changed when SNI was removed (must not)")
    if not got_no_sni["ja4"].startswith("t13i15"):
        failures.append(f"no-SNI JA4_a wrong: {got_no_sni['ja4_a']}")

    # ALPN edge cases from the specification.
    if _alpn_pair(b"h2") != "h2":
        failures.append("ALPN 'h2' must fingerprint as h2")
    if _alpn_pair(b"http/1.1") != "h1":
        failures.append("ALPN 'http/1.1' must fingerprint as h1")
    if _alpn_pair(b"\xab\xcd") != "ad":
        failures.append("ALPN non-alnum fallback wrong")

    # JA4S cross-check against a value FoxIO's own wireshark test suite asserts
    # (wireshark/test/testdata/latest.pcapng.json -> ja4.ja4s on the server
    # hello of the first flow, and ja4.ja4s_r for the extension list).
    sh = ServerHello()
    sh.legacy_version = 0x0303
    sh.cipher = 0xC02F
    sh.ext_types = [0x0000, 0x000B, 0xFF01, 0x0010, 0x0023, 0x0017]
    sh.alpn = "h2"
    got_s = sh.ja4s()
    if got_s["ja4s"] != "t1206h2_c02f_3603f09c43ba":
        failures.append(f"JA4S mismatch: expected t1206h2_c02f_3603f09c43ba, got {got_s['ja4s']}")
    if got_s["ja4s_r"] != "t1206h2_c02f_0000,000b,ff01,0010,0023,0017":
        failures.append(f"JA4S_r mismatch: got {got_s['ja4s_r']}")

    # JA3 of the same stack: the extension list is hashed in advertised order,
    # so the SNI placement decides the digest. Schannel emits server_name
    # first (independently observed in the FoxIO capture: 0000,0005,000a,
    # 000b,000d,0023,0017,ff01), and that is the order assume_sni rebuilds.
    bare = _synthetic_client_hello()
    bare.sni = None
    bare.ext_types = [e for e in bare.ext_types if e != EXT_SNI]
    sni_first = assume_sni(bare, "example.com")
    if sni_first.ext_types[0] != EXT_SNI:
        failures.append("assume_sni must insert server_name first")

    if failures:
        for line in failures:
            LOG.error("self-test failure: %s", line)
        return 3
    print("JA4 canonical vector      : PASS  " + got["ja4"])
    print("JA4_r canonical vector    : PASS")
    print("SNI-present/absent hashes : PASS  (b,c identical, a-section differs)")
    print("ALPN edge cases           : PASS")
    print("JA4S cross-check          : PASS  " + got_s["ja4s"])
    print("SNI insertion order       : PASS")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_hex(path: Path) -> bytes:
    raw = path.read_bytes()
    text = raw.decode("ascii", "ignore").strip()
    if text and all(c in "0123456789abcdefABCDEF \t\r\n" for c in text) and len(text) > 32:
        cleaned = bytes.fromhex("".join(text.split()))
        return cleaned
    return raw


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="JA3/JA4/JA4S for the loveletter v3 channel")
    ap.add_argument("--pcap", help="pcap or pcapng file to scan")
    ap.add_argument("--hex", help="hex/binary dump of one TLS handshake")
    ap.add_argument("--role", choices=["client", "server", "auto"], default="auto")
    ap.add_argument("--assume-sni", help="report the JA4 the production domain would produce")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.self_test:
        return self_test()
    if not args.pcap and not args.hex:
        ap.error("one of --pcap or --hex is required")

    records: List[Dict[str, object]] = []
    if args.pcap:
        path = Path(args.pcap)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        print(f"[input] {path}  sha256={digest}")
        for src, sport, dst, dport, msg in extract_tls_handshakes(path):
            htype = msg[0]
            body = msg[4:]
            record: Dict[str, object] = {
                "src": src, "sport": sport, "dst": dst, "dport": dport,
                "handshake_type": "client_hello" if htype == HS_CLIENT_HELLO else "server_hello",
            }
            if htype == HS_CLIENT_HELLO:
                ch = parse_client_hello(body)
                record.update(describe_client(ch))
                if args.assume_sni:
                    record["ja4_with_sni"] = assume_sni(ch, args.assume_sni).ja4()["ja4"]
            else:
                record.update(describe_server(parse_server_hello(body)))
            records.append(record)
    else:
        path = Path(args.hex)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        print(f"[input] {path}  sha256={digest}")
        blob = _load_hex(path)
        body = strip_record(blob)
        htype = body[0]
        record = {"handshake_type": "client_hello" if htype == HS_CLIENT_HELLO else "server_hello"}
        if htype == HS_CLIENT_HELLO:
            ch = parse_client_hello(body[4:])
            record.update(describe_client(ch))
            if args.assume_sni:
                record["ja4_with_sni"] = assume_sni(ch, args.assume_sni).ja4()["ja4"]
        else:
            record.update(describe_server(parse_server_hello(body[4:])))
        records.append(record)

    if args.json:
        print(json.dumps(records, indent=2, sort_keys=True))
    else:
        for record in records:
            print("-" * 72)
            for key in ("src", "sport", "dst", "dport", "handshake_type"):
                if key in record:
                    print(f"{key:16}: {record[key]}")
            for key in ("ja4", "ja4_r", "ja4_o", "ja4_with_sni", "ja3", "ja3_md5",
                        "ja4s", "ja4s_r", "sni", "alpn", "ciphers", "extensions",
                        "sig_algs", "cipher"):
                if key in record:
                    print(f"{key:16}: {record[key]}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FileNotFoundError as exc:
        LOG.error("input not found: %s", exc)
        sys.exit(1)
    except (ValueError, struct.error, IndexError) as exc:
        LOG.error("analysis error: %s", exc)
        sys.exit(2)
