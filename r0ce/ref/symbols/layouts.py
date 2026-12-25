# RIPwned - https://t.me/ripwned
# @imwfso
"""Dump field offsets for named UDTs from `llvm-pdbutil dump -types` output.
Usage: python layouts.py <types_all.txt> _KPROCESS _KTHREAD ...
Prints `Type.size`, then `offset name : type` per direct member; bitfields show as bitfield."""
import re, sys
txt = open(sys.argv[1], encoding='utf-8', errors='replace').read().splitlines()
idx = {}
for i, l in enumerate(txt):
    m = re.match(r'\s*0x([0-9A-F]+) \| (LF_STRUCTURE|LF_UNION|LF_CLASS|LF_INTERFACE) \[size = \d+\] `([^`]+)`', l)
    if m:
        idx.setdefault(m.group(3), []).append(i)
def dump(name):
    lines = idx.get(name)
    if not lines:
        print(f'## {name}: NOT FOUND'); return
    for i in lines:
        # real definition = next line has 'field list: 0x...' and no 'forward ref'
        hdr = txt[i + 1] + txt[i + 2] + txt[i + 3]
        m = re.search(r'field list: 0x([0-9A-F]+)', txt[i + 2])
        if not m or 'forward ref' in txt[i + 3]:
            continue
        fl = m.group(1)
        sz = re.search(r'sizeof (\d+)', txt[i + 3])
        print(f'## {name}  size=0x{int(sz.group(1)):x}' if sz else f'## {name}')
        j = 0
        while j < len(txt) and not re.match(rf'\s*0x{fl} \| LF_FIELDLIST', txt[j]):
            j += 1
        j += 1
        while j < len(txt) and not re.match(r'\s*0x[0-9A-F]+ \| LF_', txt[j]):
            m = re.search(r'LF_MEMBER \[name = `([^`]*)`, Type = ([^,]+), offset = (\d+), attrs = ([^\]]+)\]', txt[j])
            if m:
                t = m.group(2).strip()
                t = re.sub(r'^0x[0-9A-F]+ \((.*)\)$', r'\1', t) if t.startswith('0x') else t
                bf = ' : bitfield' if 'bitfield' in m.group(4) else ''
                print(f'  +0x{int(m.group(3)):03x} {m.group(1) or "<anon>"} : {t}{bf}')
            elif 'LF_ONESUFFIX' in txt[j] or 'LF_VFUNCOFF' in txt[j] or 'LF_STMEMBER' in txt[j]:
                pass
            j += 1
        return
    print(f'## {name}: only forward ref found')
for n in sys.argv[2:]:
    dump(n)
