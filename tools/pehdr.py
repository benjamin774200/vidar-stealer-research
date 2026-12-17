import struct, sys, datetime
for p in sys.argv[1:]:
    d = open(p, 'rb').read()
    e = struct.unpack_from('<I', d, 0x3c)[0]
    nsec = struct.unpack_from('<H', d, e+6)[0]; ts = struct.unpack_from('<I', d, e+8)[0]
    optsz = struct.unpack_from('<H', d, e+20)[0]; opt = e+24
    lk = (d[opt+2], d[opt+3])
    rich = d.find(b'Rich', 0x80, e)
    secs = []
    so = opt + optsz
    for i in range(nsec):
        n = d[so+40*i:so+40*i+8].rstrip(b'\0').decode(errors='replace'); secs.append(n)
    print(p.split('/')[-1][:8], 'timestamp', ts, (datetime.datetime.utcfromtimestamp(ts).isoformat() if ts else '-'), 'linker %d.%d' % lk, 'rich', 'yes' if rich != -1 else 'no', 'sections', secs)
