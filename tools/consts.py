import sys, struct
names = {"api_seed 0x67df392d":0x67df392d, "api_mul 0x100056b":0x100056b, "stream_seed 0xa79dd517":0xa79dd517,
 "fnv 0x1000193":0x1000193, "golden 0x9e3779b9":0x9e3779b9, "golden2 0x9e3779b1":0x9e3779b1, "strkey 0x31c97365":0x31c97365,
 "deadbeef":0xdeadbeef, "rdtsc_thr 0x7a121":0x7a121, "fnv_basis 0x811c9dc5":0x811c9dc5, "crc32 0xedb88320":0xedb88320,
 "ks1 0x6537b67c":0x6537b67c, "ks2 0x12a009f5":0x12a009f5, "ks3 0x3e0d1d92":0x3e0d1d92, "ks4 0x747f9ee2":0x747f9ee2, "ks5 0xa7573776":0xa7573776}
for p in sys.argv[1:]:
    d = open(p, "rb").read()
    print("==", p.rsplit("/",1)[-1][:12], len(d))
    for n, v in names.items():
        c = d.count(struct.pack("<I", v))
        print(f"  {n:24} {c}")
    for t in [b"Gernsoalse", b"JOHN", b"telegram", b"steamcommunity", b"v20_", b"locaConfg", b"rundll32", b"powershell", b"Vidar", b"build_id", b"hwid", b"Mozilla"]:
        print(f"  plain {t!r:20} {d.count(t)} utf16 {d.count(t.decode().encode('utf-16le'))}")
