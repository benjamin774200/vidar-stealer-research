import struct, sys
p, va, n = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3])
d = open(p, 'rb').read(); e = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, e+6)[0]; optsz = struct.unpack_from('<H', d, e+20)[0]
base = struct.unpack_from('<Q', d, e+24+24)[0]; so = e+24+optsz
rva = va - base
for i in range(nsec):
    vs, vaddr, rs, ro = struct.unpack_from('<IIII', d, so+40*i+8)
    if vaddr <= rva < vaddr + max(vs, rs):
        off = ro + rva - vaddr; break
for k in range(n): print(hex(struct.unpack_from('<Q', d, off + 8*k)[0]))
