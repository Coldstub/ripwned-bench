# RIPwned - https://t.me/ripwned
# @imwfso
# verify_keygen_pe.py - static proof that the keygen UI is inside LoveLetter.exe (no execution).
#   python verify_keygen_pe.py build\LoveLetter.exe build\LoveLetter.map
# Prints: sha256, resource tree (type / id / size / magic), UI strings present, map symbols.
# Stdlib only (manual PE resource walk).
import hashlib
import re
import struct
import sys

RT = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 10: "RCDATA", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def resources(data):
    """[(type_id, id, file_offset, size)] from the PE resource directory."""
    pe = u32(data, 0x3C)
    nsec = u16(data, pe + 6)
    opt = pe + 24
    magic = u16(data, opt)
    ddir = opt + (112 if magic == 0x20B else 96)          # PE32+ / PE32 data directory start
    rsrc_rva, rsrc_size = struct.unpack_from("<II", data, ddir + 2 * 8)
    sec = opt + u16(data, pe + 20)
    base = None
    for i in range(nsec):
        s = sec + i * 40
        va, raw_size, raw_ptr = struct.unpack_from("<III", data, s + 12)
        if va <= rsrc_rva < va + max(raw_size, 1):
            base = raw_ptr + (rsrc_rva - va)
            break
    if base is None:
        return []

    out = []

    def entries(off):
        # IMAGE_RESOURCE_DIRECTORY: 16-byte header (named count +12, id count +14), entries at +16
        off = base + off
        n = u16(data, off + 12) + u16(data, off + 14)
        for i in range(n):
            name, val = struct.unpack_from("<II", data, off + 16 + i * 8)
            yield name, val

    def leaf(off):
        return struct.unpack_from("<II", data, base + off)   # data RVA, size

    def rva2off(rva):
        for i in range(nsec):
            s = sec + i * 40
            va, raw_size, raw_ptr = struct.unpack_from("<III", data, s + 12)
            if va <= rva < va + max(raw_size, 1):
                return raw_ptr + (rva - va)
        return None

    # high bit set on OffsetToData = another directory; clear = IMAGE_RESOURCE_DATA_ENTRY leaf
    for t, tv in entries(0):
        if not tv & 0x80000000:
            continue
        for e, ev in entries(tv & 0x7FFFFFFF):
            if not ev & 0x80000000:
                continue
            for lang, lv in entries(ev & 0x7FFFFFFF):
                if lv & 0x80000000:
                    continue
                rva, size = leaf(lv)
                out.append((t, e, rva2off(rva), size))
    return out


def main(exe: str, mapfile: str) -> int:
    data = open(exe, "rb").read()
    print("sha256", hashlib.sha256(data).hexdigest(), "size", len(data))

    res = resources(data)
    girl_png = None
    icons = set()
    for t, i, off, size in res:
        head = data[off:off + 8] if off is not None and t == 10 else b""
        print("resource %-11s id=%-4d size=%-8d magic=%s" % (RT.get(t, str(t)), i, size, head.hex() or "-"))
        if t == 10 and i == 101:
            girl_png = head[:8] == b"\x89PNG\r\n\x1a\n"
        if t in (3, 14):
            icons.add(t)
    print("RCDATA 101 is PNG:", girl_png)
    print("icon resources present:", sorted(icons))

    for s in ("LoveLetterKeygen", "LoveLetterMsg98", "- TEAM LOVELETTER PRESENTS -",
              "loveletter keygen", "TEAM LOVELETTER All Stars <3"):
        print("string %r: %s" % (s, "present" if s.encode("utf-16-le") in data else "MISSING"))

    m = open(mapfile, "r", errors="replace").read()
    pat = r"\?(\w*(?:ask@kg|askImpl|previewImpl|msgBox98|generateKey|drawHearts|paintFrame)\w*)@\S+"
    print("map symbols:")
    for s in sorted(set(re.findall(pat, m))):
        print("  ", s)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
