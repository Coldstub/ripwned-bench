# RIPwned - https://t.me/ripwned
# @imwfso
"""
proxy_hunt.py - find DLL side-loading / proxy-DLL candidates in a directory tree.

A DLL is a structural proxy when it sits in an application directory, shares its
name with a system DLL, and forwards the system DLL's exports (all of them, or
all but a few - the missing names fingerprint the Windows build the generator
was built against). Structure alone is not hostile: vendors ship signed
app-local redists with the same shape, so every proxy verdict carries the
Authenticode status of the file.

Packing is reported from the section table: real code sections with zero raw
size, a non-standard section of very high entropy carrying the image, and
non-standard section names.

Usage:
    python proxy_hunt.py <root> [<root> ...] [--sysdir DIR] [--json out.json]

Never executes anything: parses headers only.
"""
import collections
import datetime
import hashlib
import json
import math
import os
import struct
import subprocess
import sys

MAX_READ = 16 * 1024 * 1024          # headers, export and import tables never need more
ENTROPY_SAMPLE = 1 << 20             # bytes per entropy sample
MAX_EXPORT_NAMES = 512

INTERESTING_IMPORTS = {
    b"CreateThread", b"CreateRemoteThread", b"ShellExecuteA", b"ShellExecuteW", b"ShellExecuteExW",
    b"CreateProcessA", b"CreateProcessW", b"WinHttpOpen", b"InternetOpenA", b"InternetOpenW",
    b"InternetOpenUrlA", b"InternetOpenUrlW", b"URLDownloadToFileA", b"URLDownloadToFileW",
    b"VirtualAlloc", b"VirtualProtect", b"WriteFile", b"LoadLibraryA", b"LoadLibraryW",
    b"GetProcAddress", b"WinExec", b"SetWindowsHookExW", b"CryptEncrypt", b"BCryptEncrypt",
}

STD_SECTIONS = {
    ".text", ".rdata", ".data", ".pdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".tls",
    ".CRT", ".gfids", ".didat", ".debug", ".sxdata", "_RDATA", ".srdata", ".sdata", ".textbss",
    ".build", ".vmp",
}
CODE_SECTIONS = (".text", ".rdata", ".data")

# SignatureStatus serializes as an int through ConvertTo-Json
SIGNATURE_NAMES = {0: "Valid", 1: "UnknownError", 2: "NotSigned", 3: "HashMismatch"}


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in collections.Counter(b).values())


def cstr(d, off):
    end = d.find(b"\0", off)
    return d[off:end].decode(errors="replace") if end >= 0 else ""


# ------------------------------------------------------------------ PE parsing

def rva_to_off(secs):
    def convert(rva):
        for _, va, vs, ro, rs in secs:
            if va <= rva < va + max(vs, rs):
                return ro + (rva - va)
        return None
    return convert


def read_exports(d, to_off, exp_rva):
    eo = to_off(exp_rva)
    if eo is None:
        return []
    n_names = struct.unpack_from("<I", d, eo + 24)[0]
    names_off = to_off(struct.unpack_from("<I", d, eo + 32)[0])
    if names_off is None:
        return []
    names = []
    for i in range(min(n_names, MAX_EXPORT_NAMES)):
        o = to_off(struct.unpack_from("<I", d, names_off + i * 4)[0])
        if o is not None:
            names.append(cstr(d, o))
    return names


def read_imports(d, to_off, imp_rva, is_pe32plus):
    io = to_off(imp_rva)
    if io is None:
        return []
    thunk_fmt, thunk_size = ("<Q", 8) if is_pe32plus else ("<I", 4)
    ordinal_bit = 1 << (63 if is_pe32plus else 31)
    imports = []
    while True:
        ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", d, io)
        if not name_rva:
            break
        dll_off = to_off(name_rva)
        dll_name = cstr(d, dll_off) if dll_off is not None else ""
        names = []
        t = to_off(ilt or iat)
        while t is not None:
            v = struct.unpack_from(thunk_fmt, d, t)[0]
            if not v:
                break
            if not v & ordinal_bit:
                o = to_off(v & 0x7fffffff)
                if o is not None:
                    names.append(cstr(d, o + 2))       # skip the IMAGE_IMPORT_BY_NAME hint
            t += thunk_size
        imports.append((dll_name, names))
        io += 20
    return imports


def section_entropy(d, raw_off, raw_size):
    """Max entropy over start / middle / end 1 MB samples of the section.

    A packer's plaintext stub sits at the front of its carrier section and the
    ciphertext follows; sampling only the start misses it.
    """
    avail = max(0, min(raw_size, len(d) - raw_off))
    n = min(avail, ENTROPY_SAMPLE)
    if not n:
        return 0.0
    mid = raw_off + (avail - n) // 2
    end = raw_off + avail - n
    return max(entropy(d[s:s + n]) for s in (raw_off, mid, end))


def parse(path):
    # header + section parsing never needs more than the first 16 MB; multi-GB installers are not slurped
    with open(path, "rb") as fh:
        d = fh.read(MAX_READ)
    if d[:2] != b"MZ":
        return None
    e = struct.unpack_from("<I", d, 0x3c)[0]
    if d[e:e + 4] != b"PE\0\0":
        return None
    nsec = struct.unpack_from("<H", d, e + 6)[0]
    timestamp = struct.unpack_from("<I", d, e + 8)[0]
    optsz = struct.unpack_from("<H", d, e + 20)[0]
    opt = e + 24
    is_pe32plus = struct.unpack_from("<H", d, opt)[0] == 0x20b
    data_dirs = opt + (112 if is_pe32plus else 96)
    is_dll = bool(struct.unpack_from("<H", d, opt + 70)[0] & 0x2000)
    exp_rva = struct.unpack_from("<I", d, data_dirs)[0]
    imp_rva = struct.unpack_from("<I", d, data_dirs + 8)[0]
    entry_rva = struct.unpack_from("<I", d, opt + 16)[0]

    secs = []  # (name, virtual address, virtual size, raw offset, raw size)
    for k in range(nsec):
        name, vs, va, rs, ro = struct.unpack_from("<8sIIII", d, opt + optsz + k * 40)
        secs.append((name.rstrip(b"\0").decode(errors="replace").strip(), va, vs, ro, rs))
    end_of_image = max((ro + rs for _, _, _, ro, rs in secs), default=len(d))
    to_off = rva_to_off(secs)

    sec_rows = [(name, vs, rs, section_entropy(d, ro, rs)) for name, _, vs, ro, rs in secs]
    zero_raw_code = any(rs == 0 and vs > 0 and name in CODE_SECTIONS for name, vs, rs, _ in sec_rows)
    weird = [n for n, *_ in sec_rows if n and n not in STD_SECTIONS and not n.startswith((".vmp", ".themida"))]
    hot = [n for n, _, rs, en in sec_rows if n and rs > 1_000_000 and en > 7.5 and n not in STD_SECTIONS]
    ep_section = next((s[0] for s in secs if s[1] <= entry_rva < s[1] + max(s[2], s[4])), "?")

    real_size = os.path.getsize(path)
    sha = hashlib.sha256(d).hexdigest() + ("" if real_size == len(d) else f"...(first {len(d):,} B)")
    return {
        "size": real_size,
        "sha256": sha,
        "dll": is_dll,
        "timestamp": datetime.datetime.fromtimestamp(timestamp, datetime.UTC).strftime("%Y-%m-%d"),
        "exports": read_exports(d, to_off, exp_rva) if exp_rva else [],
        "imports": read_imports(d, to_off, imp_rva, is_pe32plus) if imp_rva else [],
        "sections": [(n, vs, rs, round(en, 2)) for n, vs, rs, en in sec_rows],
        "zero_raw_code": zero_raw_code,
        "weird_sections": weird,
        "hot_sections": hot,
        "ep_section": ep_section,
        "overlay": real_size - end_of_image,
    }


def system_exports(sysdir, name):
    p = os.path.join(sysdir, name)
    if not os.path.exists(p):
        return None, None
    try:
        info = parse(p)
        return set(info["exports"]), info["sha256"]
    except Exception:
        return None, None


# --------------------------------------------------------------------- verdicts

def proxy_verdict(row, exports, sysdir, file_name):
    """Compare exports against the same-named system DLL. Returns (verdicts, shadows_system)."""
    if not file_name.lower().endswith(".dll") or not os.path.exists(os.path.join(sysdir, file_name)):
        return [], False
    sysex, sysh = system_exports(sysdir, file_name)
    row["shadows_system"] = True
    if sysex is None:
        return [], True
    row["system_sha256"] = sysh
    mine = set(exports)
    row["missing_exports"] = sorted(sysex - mine)
    if sysex and sysex <= mine:
        return [f"PROXY (exports all {len(sysex)} system functions)"], True
    if mine & sysex:
        return [f"partial-overlap ({len(mine & sysex)}/{len(sysex)}), missing {row['missing_exports']}"], True
    return ["same name, different exports"], True


def packing_verdict(info):
    v = []
    if info["zero_raw_code"]:
        v.append("PACKED (code sections zero on disk)")
    if info["hot_sections"]:
        v.append(f"high-entropy carrier {info['hot_sections']}")
    if info["weird_sections"]:
        v.append(f"odd sections {info['weird_sections']}")
    if info["overlay"] > 100_000:
        v.append(f"overlay {info['overlay']:,} B")
    return v


def hunt(root, sysdir):
    rows = []
    for dirpath, _, filenames in os.walk(root):
        exes = [f for f in filenames if f.lower().endswith(".exe")]
        for f in filenames:
            if not f.lower().endswith((".dll", ".exe")):
                continue
            p = os.path.join(dirpath, f)
            try:
                info = parse(p)
            except Exception:
                info = None
            if not info:
                continue
            exports, imports = info["exports"], info["imports"]
            interesting = sorted({n.decode() for _, names in imports for n in names if n in INTERESTING_IMPORTS})
            row = {"path": p, **{k: v for k, v in info.items() if k not in ("exports", "imports")},
                   "n_exports": len(exports), "n_imports": sum(len(n) for _, n in imports),
                   "interesting": interesting}

            verdict, shadows_system = proxy_verdict(row, exports, sysdir, f)
            if shadows_system and exes:
                verdict.append("sideload-capable (exe in same dir)")
            verdict += packing_verdict(info)
            row["verdict"] = "; ".join(verdict) if verdict else "clean-looking"
            rows.append(row)
    return rows


def resolve_signatures(rows):
    """Structural proxies are only hostile when unsigned / hash-mismatched: one PowerShell call per tree."""
    cand = [r for r in rows if r["verdict"].startswith(("PROXY", "partial-overlap"))]
    if not cand:
        return
    try:
        quoted = ",".join("'" + r["path"].replace("'", "''") + "'" for r in cand)
        ps = (f"Get-AuthenticodeSignature -LiteralPath @({quoted}) "
              "| Select-Object Status, Path | ConvertTo-Json -Compress")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=180).stdout.strip()
        sigs = json.loads(out) if out else []
        sigs = sigs if isinstance(sigs, list) else [sigs]
        by_path = {os.path.normpath(s["Path"]): SIGNATURE_NAMES.get(s["Status"], str(s["Status"]))
                   for s in sigs}
        for r in cand:
            r["signature"] = by_path.get(os.path.normpath(r["path"]), "unknown")
            r["verdict"] += f"; signature={r['signature']}"
    except Exception as ex:
        for r in cand:
            r["verdict"] += f"; signature check failed ({ex.__class__.__name__})"


def print_rows(root, rows):
    print(f"\n=== {root}  ({len(rows)} PE files)")
    order = lambda r: (r["verdict"] == "clean-looking", "signature=Valid" in r["verdict"], r["path"])
    for r in sorted(rows, key=order):
        if r["verdict"] == "clean-looking" and not r["interesting"]:
            continue
        print(f"  {r['size']:>11,}  {r['timestamp']}  {r['sha256'][:12]}  [{r['verdict']}]  {r['path']}")
        if r["interesting"]:
            print(f"  {'':>13}  imports of interest: {', '.join(r['interesting'])}")
        if r["verdict"].startswith(("PROXY", "partial-overlap")) or "PACKED" in r["verdict"] \
                or "high-entropy" in r["verdict"]:
            print(f"  {'':>13}  sections: {r['sections']}  entry in {r['ep_section']}")


def main():
    argv = sys.argv[1:]
    sysdir = argv[argv.index("--sysdir") + 1] if "--sysdir" in argv else r"C:\Windows\System32"
    out = argv[argv.index("--json") + 1] if "--json" in argv else None
    roots = [a for a in argv if not a.startswith("--") and a not in (sysdir, out)]
    if not roots:
        print(__doc__)
        return

    all_rows = []
    for root in roots:
        rows = hunt(root, sysdir)
        resolve_signatures(rows)
        print_rows(root, rows)
        all_rows += rows

    if out:
        with open(out, "w") as fh:
            json.dump(all_rows, fh, indent=1)
        print(f"\n{len(all_rows)} rows -> {out}")


if __name__ == "__main__":
    main()
