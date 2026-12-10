# -*- coding: utf-8 -*-
"""尝试把「版本帧 / KA 帧」的 16 字节块用已知种子解出来，判断这些帧是否用的固定种子。"""
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from transform import tea, transform, M, be


def tea_dec(v0, v1, k, rounds=4, delta=0x9E3779B9):
    s = (delta * rounds) & M
    for _ in range(rounds):
        y = ((((v0 << 4) & M) + k[2]) & M) ^ ((v0 + s) & M) ^ (((v0 >> 5) + k[3]) & M)
        v1 = (v1 - y) & M
        x = ((((v1 << 4) & M) + k[0]) & M) ^ ((v1 + s) & M) ^ (((v1 >> 5) + k[1]) & M)
        v0 = (v0 - x) & M
        s = (s - delta) & M
    return v0, v1


def untransform(out16, seed):
    k = [int.from_bytes(seed[i * 4:i * 4 + 4], "little") for i in range(4)]
    b = list(out16)
    v0, v1 = be(b[0:4]), be(b[4:8])
    w0, w1 = be(b[8:12]), be(b[12:16])
    q0, q1 = tea_dec(w0, w1, k)          # = v0 ^ a0, v1 ^ a1
    a0, a1 = q0 ^ v0, q1 ^ v1
    p0, p1 = tea_dec(v0, v1, k)          # = ~orig0, ~orig1
    r = bytearray(16)
    r[0:4] = ((~p0) & M).to_bytes(4, "big")
    r[4:8] = ((~p1) & M).to_bytes(4, "big")
    r[8:12] = a0.to_bytes(4, "big")
    r[12:16] = a1.to_bytes(4, "big")
    return bytes(r)


def show(tag, block, seed):
    pt = untransform(block, seed)
    asc = "".join(chr(c) if 32 <= c < 127 else "." for c in pt)
    print("%-22s %s  |%s|" % (tag, pt.hex(), asc))
    # 校验：再加密回去必须逐字节相同
    assert transform(pt, seed) == bytes(block), "roundtrip mismatch"


def seed_from_table(path="seed_table.json", g2=0):
    t = json.load(open(path, "rb").read().decode("utf-8"))
    w0, w1, w2 = t["w0"], t["w1"], t["w2"]
    basis = t.get("basis") or t.get("table") or {}
    if isinstance(basis, dict):
        if str(g2) in basis:
            f = int(basis[str(g2)], 0) if isinstance(basis[str(g2)], str) else basis[str(g2)]
        else:
            f = w2
    else:
        f = w2
    return bytes().join(x.to_bytes(4, "little") for x in (w0, w1, w2, f))


if __name__ == "__main__":
    ver = bytes.fromhex("3333333333333333333333333333333333333333")
    ka = bytes.fromhex("2222222222222222222222222222222222222222")
    block_ver = ver[2:18]
    block_ka = ka[2:18]
    print("ver block", block_ver.hex(), "len", len(block_ver))
    print("ka  block", block_ka.hex(), "len", len(block_ka))
    seeds = {
        "seed(0)": bytes.fromhex("55555555444444444444444444444444"),
        "seed(17178)": bytes.fromhex("55555555444444444444444433333333"),
        "all-XXXXXXXX": bytes.fromhex("44444444444444444444444444444444"),
        "zero": bytes(16),
    }
    for name, s in seeds.items():
        show("VER " + name, block_ver, s)
    for name, s in seeds.items():
        show("KA  " + name, block_ka, s)