#!/usr/bin/env python3
"""libJniBtLib.so 符号表恢复器。

背景：仓库里这份 so 的 ELF **头被搅过** ——
  · section header 表被覆盖成 4 条假的（名字都是 "\\x7fELF..."）
  · PT_DYNAMIC 指向 0xa5e50（只有 NEEDED/SONAME/NULL 的假表）
真正的动态表躺在别处。本脚本不依赖 section/程序头，而是：
  1) 扫全文件找一串「像 .dynamic」的 16 字节 tag/value 对（DT_STRTAB/DT_SYMTAB/DT_HASH…）
  2) 用找到的 DT_HASH.nchain 当符号个数，按 Elf64_Sym 解析 .dynsym
  3) 用 DT_STRTAB 解名字
实测这份文件：真表 0xa2f30、SYMTAB 0x2910、STRTAB 0xb2f8、HASH 0x1f0、JMPREL 0x22db0，
共 1468 个符号（含全部 Java_com_byd_..._BtJniUtils_* 入口）。

用法：
    python find_symbols.py libJniBtLib.so              # 列 Java_ 入口
    python find_symbols.py libJniBtLib.so --all        # 列全部
    python find_symbols.py libJniBtLib.so --find Pwd   # 按关键字过滤
"""
import argparse
import struct
import sys

DT_STRTAB, DT_SYMTAB, DT_HASH, DT_STRSZ, DT_SYMENT = 5, 6, 4, 10, 11


def find_dynamic_table(data):
    """扫出真实 .dynamic：连续 8 个以上合法 tag，且含 STRTAB/SYMTAB/HASH。"""
    best = None
    for off in range(0, len(data) - 16 * 8, 8):
        tags = {}
        n = 0
        p = off
        while p + 16 <= len(data):
            tag, val = struct.unpack_from("<QQ", data, p)
            if tag == 0:
                break
            if tag > 0x70000000 and tag not in (0x6FFFFEF5, 0x6FFFFFF0, 0x6FFFFFF9,
                                                0x6FFFFFFB, 0x6FFFFFFE, 0x6FFFFFFF):
                break
            tags.setdefault(tag, val)
            n += 1
            p += 16
            if n > 40:
                break
        if n >= 8 and all(k in tags for k in (DT_STRTAB, DT_SYMTAB, DT_HASH)):
            if best is None or n > best[0]:
                best = (n, off, dict(tags))
    if not best:
        raise SystemExit("没找到可用的 .dynamic")
    return best[1], best[2]


def symbols(data, tags):
    strtab = tags[DT_STRTAB]
    symtab = tags[DT_SYMTAB]
    nb, nchain = struct.unpack_from("<II", data, tags[DT_HASH])
    out = []
    for i in range(nchain):
        nm, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", data, symtab + i * 24)
        if nm == 0:
            continue
        e = data.index(b"\0", strtab + nm)
        name = data[strtab + nm:e].decode("utf8", "replace")
        out.append((name, val, sz, info & 0xF))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lib")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--find", default=None)
    args = ap.parse_args()

    data = open(args.lib, "rb").read()
    dyn, tags = find_dynamic_table(data)
    syms = symbols(data, tags)
    print(f"# .dynamic @ {dyn:#x}  symtab @ {tags[DT_SYMTAB]:#x}  strtab @ {tags[DT_STRTAB]:#x}  "
          f"符号 {len(syms)} 个", file=sys.stderr)

    for name, val, sz, ty in syms:
        if args.find:
            if args.find.lower() not in name.lower():
                continue
        elif not args.all and not name.startswith("Java_"):
            continue
        print(f"{val:#08x} {sz:5d} {name}")


if __name__ == "__main__":
    main()