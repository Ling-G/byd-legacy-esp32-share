# -*- coding: utf-8 -*-
"""libJniBtLib.so 完整符号恢复（不依赖 DT_HASH.nchain）。

之前的 find_symbols.py 用 DT_HASH 的 nchain 当符号数，只能看到 1226 条，
而 .dynamic 里还有另一个（更长的）哈希表 —— 这里直接按 Elf64_Sym 结构扫描
[symtab, strtab) 整段，用 strtab 解名字，能恢复全部符号。
"""
import os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "lib_decrypted.bin")

DT_STRTAB, DT_SYMTAB, DT_HASH, DT_STRSZ = 5, 6, 4, 10


def find_dynamic(data):
    """返回所有合法的 .dynamic 候选（tag 字典），按 tag 数降序。"""
    out = []
    for off in range(0, len(data) - 16 * 8, 8):
        tags = {}
        p = off
        n = 0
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
        if n >= 6 and DT_STRTAB in tags and DT_SYMTAB in tags:
            out.append((n, off, tags))
    out.sort(reverse=True)
    return out


def scan(data, symtab, strtab, strsz):
    syms = {}
    off = symtab
    end = min(strtab + strsz, len(data))
    while off + 24 <= end:
        nm, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", data, off)
        if nm == 0:
            off += 24
            continue
        if nm >= strsz:
            off += 24
            continue
        s = strtab + nm
        e = data.index(b"\0", s)
        raw = data[s:e]
        if not raw or len(raw) > 220:
            off += 24
            continue
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            off += 24
            continue
        if not all(c.isprintable() for c in name):
            off += 24
            continue
        syms.setdefault(name, (val, sz, off))
        off += 24
    return syms


def load():
    data = open(BIN, "rb").read()
    cands = find_dynamic(data)
    best = None
    for n, off, tags in cands:
        strtab = tags[DT_STRTAB]
        symtab = tags[DT_SYMTAB]
        strsz = tags.get(DT_STRSZ, 0) or (len(data) - strtab)
        syms = scan(data, symtab, strtab, strsz)
        if best is None or len(syms) > len(best[0]):
            best = (syms, off, tags, strtab, symtab)
    syms, dyn, tags, strtab, symtab = best
    print("# .dynamic @ %#x  symtab @ %#x  strtab @ %#x  符号 %d 条"
          % (dyn, symtab, strtab, len(syms)), file=sys.stderr)
    return data, syms


if __name__ == "__main__":
    data, syms = load()
    pats = sys.argv[1:] or ["setSocG2", "createKaFrame", "createVersionFrame", "transFun"]
    for p in pats:
        hit = [(n, v) for n, (v, s, o) in syms.items() if p.lower() in n.lower()]
        print("== %s  (%d 条)" % (p, len(hit)))
        for n, v in sorted(hit, key=lambda x: x[1]):
            print("   %#08x  %s" % (v, n))