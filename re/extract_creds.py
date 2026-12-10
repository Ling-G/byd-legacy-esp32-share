# -*- coding: utf-8 -*-
"""从 App 日志里的加密帧 + g2 反推 uid11 / pwd14。

原理：帧 20B = 头2 + 16B 块 + 尾2；块 = transform(明文)，而 transform 可逆，
seed = f(g2) 已经离线可算（re/verify_algo.py 验证过）。

输入就是 App 日志里那两行：
    用户ID帧 len=20 hex=5bb5....f5fa
    口令帧   len=20 hex=5bb5....f5fa
    以及同一次握手里的 KA 应答 g2=17178
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from verify_algo import seed_from_g2, crc8
from dec_plain import untransform

def untransform_seed(block, seed):
    assert untransform(block, seed) is not None
    return untransform(block, seed)


def decode(frame_hex, seed, want_type=None):
    fr = bytes.fromhex(frame_hex)
    assert len(fr) == 20, "帧长 %d" % len(fr)
    assert fr[0] in (0x5B, 0x5A) and fr[1] in (0xB5, 0xA5), "头不对"
    assert fr[18] == 0xF5 and fr[19] == 0xFA, "尾不对"
    block = fr[2:18]
    pt = untransform_seed(block, seed)
    typ, payload, crc = pt[0], pt[1:15], pt[15]
    ok = crc8(fr[0:2] + pt[0:15]) == crc
    return typ, payload, crc, ok


if __name__ == "__main__":
    g2 = 17178                       # diag.txt: "KA 应答 g2=17178 verify=XXXXXXXX"
    seed = seed_from_g2(g2)
    print("g2=%d  seed=%s" % (g2, seed.hex()))

    uid_frame = "5bb5555555555555555555555555555555f5fa"   # 用户ID帧
    pwd_frame = "5bb5444444444444444444444444444444f5fa"   # 口令帧

    for name, fh, wt in (("uid", uid_frame, 0xE1), ("pwd", pwd_frame, 0xE2)):
        typ, payload, crc, ok = decode(fh, seed, wt)
        print("%-3s type=0x%02X crc8=%02X (自校验 %s)" % (name, typ, crc, "OK" if ok else "FAIL"))
        print("    payload %s  |%s|" % (payload.hex(),
              "".join(chr(c) if 32 <= c < 127 else "." for c in payload)))