# -*- coding: utf-8 -*-
"""不需要知道 g2：暴力枚举 16 位 g2，用「解出的类型码 + CRC8 自校验」定位会话种子，
再解出口令帧里的 pwd14 / 用户ID帧里的 uid11。

判据非常强：type 必须等于 0xE1/0xE2，且 crc8(头2字节 + 明文前15字节) 必须等于明文第16字节。
两个条件同时撞上的概率 ≈ 1/256 × 1/256，65536 次枚举里基本只有真值会中。

用法：
    python brute_g2.py <帧 hex> [另一个帧 hex]
"""
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from verify_algo import seed_from_g2, crc8
from dec_plain import untransform


def try_g2(frame, g2):
    seed = seed_from_g2(g2)
    pt = untransform(frame[2:18], seed)
    return pt


def hunt(frame, want_types, g2_from=0, g2_to=0x10000):
    hits = []
    for g2 in range(g2_from, g2_to):
        pt = try_g2(frame, g2)
        if pt[0] not in want_types:
            continue
        if crc8(frame[0:2] + pt[0:15]) != pt[15]:
            continue
        hits.append((g2, pt))
    return hits


if __name__ == "__main__":
    frames = sys.argv[1:] or [
        "5bb5555555555555555555555555555555f5fa",   # 用户ID帧
        "5bb5444444444444444444444444444444f5fa",   # 口令帧
    ]
    for fh in frames:
        fr = bytes.fromhex(fh)
        print("== %s (type 猜测 0x%02X/0x%02X)" % (fh, 0xE1, 0xE2))
        hits = hunt(fr, (0xE1, 0xE2))
        if not hits:
            print("   没撞到：帧不是用 seed=f(g2) 这套加密的（或抓的不是上行帧）")
        for g2, pt in hits:
            print("   g2=%d (0x%04X)  type=0x%02X  crc OK" % (g2, g2, pt[0]))
            print("   明文 %s" % pt.hex())
            print("   载荷 %s  |%s|" % (pt[1:15].hex(),
                  "".join(chr(c) if 32 <= c < 127 else "." for c in pt[1:15])))