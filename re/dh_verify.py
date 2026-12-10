# -*- coding: utf-8 -*-
"""用明文 KA 帧里的 DH 参数 + 已知的 f() 基向量，验证
      seed = [w0, w1, w2, f(K)]，K = g2^a mod p
其中 a 是客户端私钥（随机），由 P = g^a mod p 暴力求出（16 位空间，秒级）。

若成立 → 板子可以完全自己生成 uid/pwd/控车帧。
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from verify_algo import seed_from_g2, build_identity, crc8
from transform import transform

T = json.load(open(os.path.join(HERE, "seed_table.json"), "rb"))
BASIS, C = T["basis"], T["c"]


def f(x):
    y = C
    for i in range(32):
        if (x >> i) & 1:
            y ^= BASIS[i]
    return y & 0xFFFFFFFF


def seed_of(K):
    return b"".join(w.to_bytes(4, "little") for w in (0x55555555, 0x44444444, 0x44444444, f(K)))


def ka_params(frame_hex):
    fr = bytes.fromhex(frame_hex)
    assert fr[0] == 0x5A and fr[1] == 0xA5 and fr[2] == 0xD0, "不是 KA 帧"
    assert crc8(fr[0:2] + fr[2:17]) == fr[17], "CRC8 不对"
    w22 = (fr[5] << 8) | fr[6]
    w21 = (fr[9] << 8) | fr[10]
    w20 = (fr[13] << 8) | fr[14]
    return [fr[3], fr[4], fr[7], fr[8], fr[11], fr[12]], (w22, w21, w20)


def is_prime(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


def solve_a(g, p, P, limit=0x10000):
    x = 1
    for a in range(1, limit):
        x = (x * g) % p
        if x == P:
            return a
    return None


PWD = bytes.fromhex("0123456789ABCDEF0123456789AB")
UID = b"13800138000"

# oracle 实测（同一次进程、两次 createKaFrame 之后）
KA2 = "1111111111111111111111111111111111111111"
OBS = {
    0:     ("5bb5000000000000000000000000000000f5fa", "5bb5000000000000000000000000000000f5fa"),
    1:     ("5bb5000000000000000000000000000000f5fa", "5bb5000000000000000000000000000000f5fa"),
    2:     ("5bb5000000000000000000000000000000f5fa", "5bb5000000000000000000000000000000f5fa"),
    5349:  ("5bb5000000000000000000000000000000f5fa", "5bb5000000000000000000000000000000f5fa"),
    17178: ("5bb5000000000000000000000000000000f5fa", "5bb5000000000000000000000000000000f5fa"),
}

if __name__ == "__main__":
    rnd, params = ka_params(KA2)
    print("KA2 随机6B =", rnd)
    print("三个参数 = %#06x %#06x %#06x" % params)
    print("是否素数:", [(hex(v), is_prime(v)) for v in params])

    cands = []
    for ip, p in enumerate(params):
        if not is_prime(p):
            continue
        rest = [params[j] for j in range(3) if j != ip]
        for g, P in (rest, rest[::-1]):
            a = solve_a(g, p, P)
            if a:
                cands.append((g, p, P, a))
                print("★ 命中: g=%d p=%d P=%d a=%d" % (g, p, P, a))

    if not cands:
        print("没解出私钥（参数排列/素数假设不对）")

    for g, p, P, a in cands:
        print("\n-- 用 g=%d p=%d a=%d 验证 f(g2^a mod p) 模型" % (g, p, a))
        ok_all = True
        for g2, (want_pwd, want_uid) in OBS.items():
            K = pow(g2, a, p) if g2 else 1
            seed = seed_of(K)
            got_pwd = build_identity(0xE2, PWD, seed).hex()
            got_uid = build_identity(0xE1, UID, seed).hex()
            okp = got_pwd == want_pwd
            oku = got_uid == want_uid
            ok_all &= okp and oku
            print("  g2=%-6d K=%-6d pwd %s  uid %s"
                  % (g2, K, "OK" if okp else "x", "OK" if oku else "x"))
        print("  ==> 该排列", "全部命中 ★★★" if ok_all else "不成立")