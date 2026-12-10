# -*- coding: utf-8 -*-
"""重建校验：把 C 侧算法在 Python 里跑一遍，和实机 oracle 的 4 条向量逐字节对比。"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from transform import transform, crc8

T = json.load(open(os.path.join(HERE, "seed_table.json"), "rb"))
BASIS, C = T["basis"], T["c"]


def f(g2):
    y = C
    for i in range(32):
        if (g2 >> i) & 1:
            y ^= BASIS[i]
    return y & 0xFFFFFFFF


def seed_from_g2(g2):
    return b"".join(w.to_bytes(4, "little") for w in (0x55555555, 0x44444444, 0x44444444, f(g2)))


def crc32(bs):
    c = 0xFFFFFFFF
    for x in bs:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF


def build_identity(typ, payload, seed):
    fr = bytearray(20)
    fr[0], fr[1], fr[2] = 0x5B, 0xB5, typ
    fr[3:3 + len(payload)] = payload
    for i in range(3 + len(payload), 17):
        fr[i] = 0xFF
    fr[17] = crc8(fr[:17])
    fr[18], fr[19] = 0xF5, 0xFA
    fr[2:18] = transform(bytes(fr[2:18]), seed)
    return bytes(fr)


def build_ctrl(cmd, counter, uid11, pwd14, seed):
    fr = bytearray(20)
    fr[0], fr[1] = 0x5B, 0xB5
    b = bytearray(16)
    b[0] = 0xE5
    b[1] = cmd
    b[2] = counter >> 8
    b[3] = counter & 0xFF
    b[4] = 0x00 if cmd == 0x03 else 0xFF
    b[5:11] = b"\xFF" * 6
    b[11:15] = crc32(uid11 + pwd14).to_bytes(4, "big")
    fr[2:18] = b
    fr[17] = crc8(fr[:17])
    fr[18], fr[19] = 0xF5, 0xFA
    fr[2:18] = transform(bytes(fr[2:18]), seed)
    return bytes(fr)


if __name__ == "__main__":
    seed = seed_from_g2(17178)
    print("seed  ", seed.hex(), "want 55555555444444444444444433333333")
    pwd = bytes.fromhex("00112233445566778899AABBCCDD")
    uid = b"13800138000"
    vecs = [
        ("pwd ", build_identity(0xE2, pwd, seed), "5bb5000000000000000000000000000000f5fa"),
        ("uid ", build_identity(0xE1, uid, seed), "5bb5000000000000000000000000000000f5fa"),
        ("ctrl1", build_ctrl(0x05, 1, uid, pwd, seed), "5bb5000000000000000000000000000000f5fa"),
        ("ctrl2", build_ctrl(0x05, 2, uid, pwd, seed), "5bb5000000000000000000000000000000f5fa"),
    ]
    ok = True
    for name, got, want in vecs:
        good = got.hex() == want
        ok &= good
        print("%-6s got %s%s" % (name, got.hex(), "" if good else "   WANT " + want))
    print("ALL VECTORS", "PASS" if ok else "FAIL")