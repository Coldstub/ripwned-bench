# RIPwned - https://t.me/ripwned
# @imwfso
"""Resolve direct call targets of selected ntoskrnl functions against the public PDB.
Usage: python callgraph.py <exe> <publics_all.txt> <llvm-objdump.exe> Sym1 Sym2 ...
Prints, per symbol: RVA, first N instructions' direct call targets with names (or 'UNRESOLVED')."""
import re, struct, subprocess, sys, bisect
exe, pubtxt, objdump, *want = sys.argv[1:]
d = open(exe, 'rb').read()
e = struct.unpack_from('<I', d, 0x3c)[0]
opt = e + 24
image_base = struct.unpack_from('<Q', d, opt + 24)[0]
nsec = struct.unpack_from('<H', d, e + 6)[0]
optsz = struct.unpack_from('<H', d, e + 20)[0]
so = opt + optsz
secs = []
for i in range(nsec):
    b = so + i * 40
    vs, va, rs = struct.unpack_from('<III', d, b + 8)
    secs.append((va, max(vs, rs)))
# publics: "flags = ..., addr = 0008:5037888" followed by "... `Name`"
pubs = {}
txt = open(pubtxt, encoding='utf-8', errors='replace').read()
for m in re.finditer(r'`([^`]+)`\D*?addr = (\d{4}):(\d+)', txt, re.S):
    name, sec, off = m.group(1), int(m.group(2)) - 1, int(m.group(3))
    if 0 <= sec < len(secs):
        rva = secs[sec][0] + off
        pubs[rva] = name
by_rva = sorted(pubs)
print(f'image_base={image_base:#x} publics={len(pubs)}')
for w in want:
    hits = [r for r, n in pubs.items() if n == w]
    if not hits:
        print(f'{w}: not in publics'); continue
    rva = hits[0]
    i = bisect.bisect_right(by_rva, rva)
    end = by_rva[i] if i < len(by_rva) else rva + 0x200
    start_va = image_base + rva
    out = subprocess.run([objdump, '-d', '--no-show-raw-insn', '--x86-asm-syntax=intel',
                          f'--start-address={start_va:#x}', f'--stop-address={image_base + end:#x}', exe],
                         capture_output=True, text=True).stdout
    calls = []
    for line in out.splitlines():
        m = re.search(r'^\s*([0-9a-f]+):\s+call\s+(?:0x)?([0-9a-f]+)', line)
        if m:
            t = int(m.group(2), 16) - image_base
            j = bisect.bisect_right(by_rva, t) - 1
            name = pubs[by_rva[j]] if j >= 0 and by_rva[j] == t else f'UNRESOLVED(rva={t:#x})'
            calls.append((int(m.group(1), 16) - image_base, name, t))
    ninstr = sum(1 for l in out.splitlines() if re.match(r'^\s*[0-9a-f]+:', l))
    print(f'\n{w}: rva={rva:#x} size~{end - rva:#x} instrs={ninstr}')
    for site, name, t in calls:
        print(f'   call @{site:#x} -> {name} (rva {t:#x})')
    if not calls:
        print('   (no direct calls in range)')
