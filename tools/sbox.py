import sys
for p in sys.argv[1:]:
    d = open(p, "rb").read()
    hits = [i for i in range(0, len(d) - 256, 1) if d[i] != d[i+1] and len(set(d[i:i+256])) == 256]
    # collapse
    out=[]; 
    for h in hits:
        if not out or h - out[-1] > 255: out.append(h)
    print(p.rsplit("/",1)[-1][:12], [hex(h) for h in out][:20])
