"""Re-implement the sample's string VM + stream cipher in Python and decode one wrapper
(FUN_1a0060258) to check the handler reading. usage: python -I vm_check.py SAMPLE_FIXED_BIN"""
import sys

data = open(sys.argv[1], "rb").read()
SBOX = data[0x105d00:0x105d00 + 256]          # realigned file: offset == RVA
M = 0xFF


def vm(code: bytes, out_len: int, key32: int) -> bytes:
    R, P, pc, out = key32 & M, 0, 0, bytearray()
    while pc < len(code) and len(out) < out_len:
        op = code[pc]; pc += 1
        if op == 0x08: R = SBOX[R]
        elif op == 0x16: R ^= 0xB7
        elif op == 0x1A:
            c = code[pc]; pc += 1
            o = R ^ c; out.append(o); P = o; R ^= o
        elif op == 0x25: R = ~R & M
        elif op == 0x31: R = ((R << 3) | (R >> 5)) & M
        elif op == 0x35: R = (R + code[pc]) & M; pc += 1
        elif op == 0x37: R = (R + 0xBB) & M
        elif op == 0x8C: R = (R - code[pc]) & M; pc += 1
        elif op == 0x9A: R ^= len(out) & M
        elif op == 0x9D: R ^= P
        elif op == 0xB3: R = ((R >> 2) | (R << 6)) & M
        elif op == 0xB5: R = (R * 0xFB) & M
        elif op == 0xDD: R ^= code[pc]; pc += 1
        elif op == 0xF9: R ^= (key32 >> ((len(out) & 3) * 8)) & M
        else: break                               # empty table slot: the interpreter stops
    return bytes(out)


def stream(k1: bytes, k2: bytes, ct: bytes) -> bytes:
    h = 0xA79DD517
    for b in k1: h = ((h ^ b) * 0x1000193) & 0xFFFFFFFF
    for b in k2: h = ((h ^ (b << 8)) + 0x9E3779B9) & 0xFFFFFFFF
    out = bytearray()
    for b in ct:
        t = (h + 0x6537B67C) & 0xFFFFFFFF
        u = ((((t >> 25) | (t << 7)) & 0xFFFFFFFF) + 0x12A009F5 ^ 0x3E0D1D92) + 0x747F9EE2
        u &= 0xFFFFFFFF
        h = ((((u << 2) | (u >> 30)) & 0xFFFFFFFF) + 0xA7573776) & 0xFFFFFFFF
        out.append(b ^ (h & M) ^ (h >> 8 & M) ^ (h >> 16 & M) ^ (h >> 24 & M))
    return bytes(out)


code = bytes.fromhex("f9f9251a0a37251a8b37b5371ad19db3311a8f16b3b51aaa16081a7631b3b51a5816081a25379a1a85b59d1a309ab3161a1708dda91a1a")
ct = bytes.fromhex("13f29c62c8eca05cdb7bee3785e6")
for key in (0x31C97365, 0xDEADBEEF):
    k = vm(code, 12, key)
    print(hex(key), "vm key:", k.hex(), "->", stream(k[:8], k[8:12], ct))
