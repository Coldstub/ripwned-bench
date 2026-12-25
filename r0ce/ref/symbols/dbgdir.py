# RIPwned - https://t.me/ripwned
# @imwfso
import struct, uuid, sys
exe, pdb = sys.argv[1], sys.argv[2]
d = open(exe, 'rb').read()
e = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, e + 6)[0]
optsz = struct.unpack_from('<H', d, e + 20)[0]
opt = e + 24
magic = struct.unpack_from('<H', d, opt)[0]
ddir = opt + (112 if magic == 0x20b else 96)
dbg_rva, dbg_sz = struct.unpack_from('<II', d, ddir + 6 * 8)
so = opt + optsz
secs = []
for i in range(nsec):
    b = so + i * 40
    name = d[b:b + 8].rstrip(b'\0').decode(errors='replace')
    vs, va, rs = struct.unpack_from('<III', d, b + 8)
    secs.append((name, va, max(vs, rs), rs))
def r2o(rva):
    for name, va, vs, rs in secs:
        if va <= rva < va + vs:
            return rva - va + rs
    raise SystemExit(f'rva {rva:#x} unmapped')
rsds = []
for i in range(dbg_sz // 28):
    base = r2o(dbg_rva) + i * 28
    ch, tds, maj, minr, typ, sz, addr, ptr = struct.unpack_from('<IIHHIIII', d, base)
    tag = d[ptr:ptr + 4]
    extra = ''
    if tag == b'RSDS':
        g = uuid.UUID(bytes_le=d[ptr + 4:ptr + 20])
        age = struct.unpack_from('<I', d, ptr + 20)[0]
        path = d[ptr + 24:d.find(b'\0', ptr + 24)].decode(errors='replace')
        extra = f'{g.hex.upper()}{age:X} {path}'
        rsds.append(extra.split()[0])
    print(f'type={typ:2d} size={sz:4d} ptr={ptr:#x} {tag.decode(errors="replace")} {extra}')
print('sections:', secs)
# PDB header check
p = open(pdb, 'rb').read(0x100)
print('pdb magic ok:', p[:0x1e].startswith(b'Microsoft C/C++ MSF 7.00'))
print('exe sha256 key candidates:', rsds)
