import struct, sys
for p in sys.argv[1:]:
    b = open(p,'rb').read(4096)
    e = struct.unpack_from('<I', b, 0x3c)[0]
    if b[e:e+4] != b'PE\0\0': print(p[-20:], 'no PE at', hex(e)); continue
    opt = e + 24
    magic = struct.unpack_from('<H', b, opt)[0]
    ep = struct.unpack_from('<I', b, opt+16)[0]
    base = struct.unpack_from('<Q', b, opt+24)[0] if magic == 0x20b else struct.unpack_from('<I', b, opt+28)[0]
    print(p.split('/')[-1][:12], 'magic', hex(magic), 'base', hex(base), 'ep', hex(base+ep))
