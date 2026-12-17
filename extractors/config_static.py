"""Static settings extractor for this build (no emulation): the block at RVA 0x109020 starts
with a 16-byte XOR key; fields follow as [bytes][length byte].  usage: python -I config_static.py FIXED_BIN"""
import sys

d = open(sys.argv[1], "rb").read()
BASE = 0x109020
key = d[BASE:BASE + 16]


def field(off: int, size: int) -> str:
    n = d[off + size]
    raw = d[off:off + n]
    return bytes(b ^ key[(i) % 16] for i, b in enumerate(raw)).decode("latin-1")


print("present flag (first key byte):", hex(key[0]))
print("version :", field(0x109030, 0x20))
print("build id:", field(0x109051, 0x40))
count = d[0x10a067]
print("sources :", count)
p = 0x1091d3                       # pcVar1 in FUN_1a00ddcc0; fields sit at -0x141, -0x40, +1
for i in range(min(count, 7)):
    url_len = d[p - 0x41]
    if url_len:
        url = field(p - 0x141, 0x100)
        sep = field(p - 0x40, 0x40) if d[p] else ""
        ua = field(p + 1, 0x100) if d[p + 0x101] else ""
        print(f"  [{i}] url={url!r} codeword={sep!r} ua={ua!r}")
    p += 0x243
