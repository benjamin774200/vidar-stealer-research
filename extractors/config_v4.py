"""Static settings extractor for Vidar 4.x builds (no emulation).
Block = 16-byte key (first byte = present flag) + version[0x20]+len + build[0x40]+len + 7 x 0x243 sources
{url[0x100]+len, codeword[0x40]+len, UA[0x100]+len} + count byte + mode byte.
mode 0 = plain, 1 = 16-byte XOR, 2 = ChaCha-style key stretch to 32 bytes + byte chaining.
usage: python -I config_v4.py FILE KEY_FILE_OFFSET_HEX"""
import sys
d = open(sys.argv[1], "rb").read()
K = int(sys.argv[2], 16)
key = d[K:K + 16]
M = 0xFFFFFFFF
rol = lambda x, n: ((x << n) | (x >> (32 - n))) & M

def qr(s):
    a, b, c, dd = s
    a = (a + b) & M; dd = rol(dd ^ a, 16); c = (c + dd) & M; b = rol(b ^ c, 12)
    a = (a + b) & M; dd = rol(dd ^ a, 8); c = (c + dd) & M; b = rol(b ^ c, 7)
    return [a, b, c, dd]

def stretch(k16):
    s = [int.from_bytes(k16[i:i + 4], "little") for i in range(0, 16, 4)]
    for _ in range(32):
        s = qr(s); s[1], s[2] = s[2], s[1]
    out = b"".join(x.to_bytes(4, "little") for x in s)
    for _ in range(8):
        s = qr(s)
    return out + b"".join(x.to_bytes(4, "little") for x in s)

count = d[K + 0x1047]; mode = d[K + 0x1048]
k32 = stretch(key)

def dec(off, n):
    ct = d[off:off + n]
    if mode == 0: return ct
    if mode == 1: return bytes(b ^ key[i & 15] for i, b in enumerate(ct))
    prev = key[15] ^ key[0]; out = bytearray()
    for i, b in enumerate(ct):
        out.append(((i * 0x9B) & 0xFF) ^ k32[i & 31] ^ prev ^ b); prev = b
    return bytes(out)

def field(off, size):
    n = d[off + size]
    return dec(off, n).decode("latin-1") if n else ""

print("present flag:", hex(key[0]), " mode:", mode, " sources:", count)
print("version :", field(K + 0x10, 0x20))
print("build id:", field(K + 0x31, 0x40))
for i in range(min(count, 7)):
    p = K + 0x72 + i * 0x243
    if d[p + 0x100]:
        print(f"  [{i}] url={field(p, 0x100)!r} codeword={field(p + 0x101, 0x40)!r} ua={field(p + 0x142, 0x100)!r}")
