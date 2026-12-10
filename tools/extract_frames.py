#!/usr/bin/env python3
"""从 btsnoop / bugreport.zip 里捞出 BYD 蓝牙钥匙帧。

用法：
    python extract_frames.py btsnoop_hci.log
    python extract_frames.py bugreport.zip          # 直接吃 adb bugreport 的产物
    python extract_frames.py bugreport.zip --dir tx # 只看手机→车机
    python extract_frames.py bugreport.zip --all    # 连 7B 唤醒帧也列

为什么能从 bugreport 拿：MIUI 把 HCI log 放在 /data/misc/bluetooth/logs/btsnooz_hci.log
（shell 读不到，但 dumpstate 是 root，bugreport 会把它打包进去）。所以**不需要 root**：
    1) 手机上开「开发者选项 → 蓝牙 HCI 侦听日志」（或 settings put global bluetooth_hci_log 1 后重启蓝牙）
    2) 用 App 连一次车机（解锁/锁车/查询都行）
    3) adb bugreport bugreport.zip
    4) python tools/extract_frames.py bugreport.zip

帧头方向（仓库 btsnoop 实证）：
    手机→车机：5a a5 或 5b b5     车机→手机：a5 5a
"""
import argparse
import io
import struct
import sys
import zipfile
from collections import OrderedDict


def crc8(buf, n):
    c = 0
    for i in range(n):
        c ^= buf[i]
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
    return c


def load_btsnoop(path):
    """返回 [(名字, 原始字节)] —— zip 里可能有 .log 和 .log.last 两份，两份都要看。"""
    if path.lower().endswith(".zip"):
        z = zipfile.ZipFile(path)
        cands = [n for n in z.namelist()
                 if "btsnooz_hci.log" in n or "btsnoop_hci.log" in n]
        if not cands:
            raise SystemExit("zip 里没有 btsnooz/btsnoop 日志：" + path)
        return [(n, z.read(n)) for n in cands]
    return [(path, open(path, "rb").read())]


def iter_packets(data):
    if data[:8] != b"btsnoop\0":
        raise SystemExit("不是 btsnoop 文件")
    # btsnoop 家族有两种记录头：
    #   · 标准 24B（orig/incl/flags/drops + 8B 时间戳）
    #   · Android btsnooz 20B（同上 + 4B 时间戳，文件头仍是 16B）
    # 用首几条记录做自洽检查来选。
    for hdr, rec in ((16, 24), (16, 20)):
        off, ok, n = hdr, True, 0
        while off + rec <= len(data):
            vals = struct.unpack_from(">IIII", data, off)
            incl = vals[1]
            if incl == 0 or incl > 4096 or off + rec + incl > len(data):
                ok = False
                break
            off += rec + incl
            n += 1
            if n > 5:
                break
        if ok and n:
            break
    else:
        raise SystemExit("btsnoop 记录格式无法识别")

    off = hdr
    while off + rec <= len(data):
        orig, incl, flags, drops = struct.unpack_from(">IIII", data, off)
        ts = struct.unpack_from(">q", data, off + 16)[0] if rec == 24 else 0
        off += rec
        pkt = data[off:off + incl]
        off += incl
        if pkt:
            yield flags, ts, pkt


def frames_in_acl(pkt):
    """ATT 载荷里找 BYD 帧（20B：5b/5a 头 … f5 fa；7B 唤醒帧 5a a5 d5 00 00 f5 fa）。"""
    if len(pkt) < 9:
        return []
    acl = pkt[5:]
    if len(acl) < 4:
        return []
    cid = struct.unpack_from("<H", acl, 2)[0]
    if cid != 0x0004:            # 只要 ATT
        return []
    att = acl[4:]
    if not att or att[0] not in (0x52, 0x12, 0x1B, 0x1D):
        return []
    body = att[3:]
    out = []
    i = 0
    while i + 4 <= len(body):
        h16 = (body[i] << 8) | body[i + 1]
        if h16 in (0x5BB5, 0x5AA5, 0xA55A, 0x5B5B) and i + 20 <= len(body) \
                and body[i + 18] == 0xF5 and body[i + 19] == 0xFA:
            out.append(bytes(body[i:i + 20]))
            i += 20
            continue
        if h16 == 0x5AA5 and i + 7 <= len(body) and body[i + 5] == 0xF5 and body[i + 6] == 0xFA:
            out.append(bytes(body[i:i + 7]))
            i += 7
            continue
        i += 1
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--dir", choices=["tx", "rx", "all"], default="all")
    ap.add_argument("--all", action="store_true", help="连 7B 短帧一起列（默认只列 20B）")
    args = ap.parse_args()

    blobs = load_btsnoop(args.log)
    seen = OrderedDict()
    n_acl = n_evt = 0
    packets = []
    for name, data in blobs:
        print(f"[i] {name}（{len(data)} B）", file=sys.stderr)
        packets.extend(iter_packets(data))
    for flags, ts, pkt in packets:
        if pkt[0] == 0x04:
            n_evt += 1
            continue
        if pkt[0] != 0x02:
            continue
        n_acl += 1
        direction = "rx" if (flags & 1) else "tx"      # btsnoop flags bit0: 1=收到
        for fr in frames_in_acl(pkt):
            if not args.all and len(fr) == 7:
                continue
            key = fr.hex()
            rec = seen.setdefault(key, [0, direction, len(fr), None])
            rec[0] += 1
            if rec[3] is None:
                rec[3] = crc8(fr, 16) == fr[17] if len(fr) == 20 else True

    print(f"# ACL={n_acl} event={n_evt} 命中 BYD 帧 {sum(v[0] for v in seen.values())} 条 / 去重 {len(seen)} 条")
    for hexs, (cnt, direction, ln, ok) in seen.items():
        if args.dir != "all" and direction != args.dir:
            continue
        tag = "crc8=ok" if ok else "crc8=BAD"
        print(f"{direction} x{cnt:<3} {ln:>2}B {tag} {hexs}")


if __name__ == "__main__":
    sys.exit(main())