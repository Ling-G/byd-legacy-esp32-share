# -*- coding: utf-8 -*-
"""用已知 uid11 明文当靶子，暴力反推那两帧真正的种子。

diag.txt 里有：
    [直连] 开始认证：... uid11=13800138000 pwd=28字符      ← 明文 uid 已知
    · 用户ID帧 len=20 hex=5bb5555555555555555555555555555555f5fa
    · 口令帧   len=20 hex=5bb5444444444444444444444444444444f5fa
    · KA 应答 g2=17178 verify=XXXXXXXX

解密判据（比 CRC 强得多）：解出的明文中必须出现 11 位 ASCII 手机号。
命中后得到真种子 → 再解口令帧 → pwd14。
"""
import sys, os, re
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from verify_algo import seed_from_g2, crc8
from dec_plain import untransform

UID_FRAME = "5bb5555555555555555555555555555555f5fa"
PWD_FRAME = "5bb5444444444444444444444444444444f5fa"
UID_PLAIN = b"13800138000"          # diag.txt 里的 uid11

FIXED = (0x55555555, 0x44444444, 0x44444444)


def seed_custom(w3):
    return b"".join(w.to_bytes(4, "little") for w in (FIXED[0], FIXED[1], FIXED[2], w3))


def looks_like_uid(pt):
    """明文块 = type(1) + payload(14) + crc(1)；载荷里应含 11 位 ASCII 号码"""
    body = pt[1:15]
    return re.search(rb"\d{11}", body) is not None


def hunt(frame, extra_check=None):
    hits = []
    fr = bytes.fromhex(frame)
    for g2 in range(0x10000):
        pt = untransform(fr[2:18], seed_from_g2(g2))
        if extra_check is None:
            if pt[0] not in (0xE1, 0xE2):
                continue
            if crc8(fr[0:2] + pt[0:15]) != pt[15]:
                continue
        elif not extra_check(pt):
            continue
        hits.append((g2, pt))
    return hits


if __name__ == "__main__":
    print("== 用已知 uid11=%s 反查种子 ==" % UID_PLAIN.decode())
    hits = [h for h in hunt(UID_FRAME, looks_like_uid) if UID_PLAIN in h[1][1:15]]
    if not hits:
        print("   没命中：帧的种子不在 f(g2)（16 位）这个家族里")
    for g2, pt in hits:
        print("   g2=%d (0x%04X) type=0x%02X" % (g2, g2, pt[0]))
        print("   明文 %s" % pt.hex())
        print("   载荷 %r" % bytes(pt[1:15]))
        # 用同一个种子解口令帧
        pfr = bytes.fromhex(PWD_FRAME)
        ppt = untransform(pfr[2:18], seed_from_g2(g2))
        print("   口令帧 → type=0x%02X 载荷 %s  crc %s"
              % (ppt[0], ppt[1:15].hex(),
                 "OK" if crc8(pfr[0:2] + ppt[0:15]) == ppt[15] else "FAIL"))
        if ppt[0] == 0xE2:
            print("   ★ pwd14 = %s" % ppt[1:15].hex().upper())

    print()
    print("== 顺便试几个「setSocG2 没生效」时的默认尾巴 ==")
    for w in (0x44444444, 0x00000000, 0xFFFFFFFF):
        pt = untransform(bytes.fromhex(UID_FRAME)[2:18], seed_custom(w))
        print("   w3=%08X → type=0x%02X 载荷 %r" % (w, pt[0], bytes(pt[1:15])))