# -*- coding: utf-8 -*-
"""按符号名反汇编 libJniBtLib.so（lib_decrypted.bin）里的函数。"""
import sys, os, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_symbols import find_dynamic_table, symbols
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib_decrypted.bin")


def load():
    data = open(BIN, "rb").read()
    _, tags = find_dynamic_table(data)
    syms = symbols(data, tags)
    return data, {n: (v, s) for n, v, s, _ in syms}


def dis(addr, n_bytes=0x260, base=None):
    data, _ = load()
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    off = addr
    for ins in md.disasm(data[off:off + n_bytes], addr):
        print("%06x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


if __name__ == "__main__":
    data, table = load()
    want = sys.argv[1] if len(sys.argv) > 1 else "_Z7parseG2Phm"
    n = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x260
    hits = [n for n in table if want in n]
    for h in hits:
        print("== %s @ %#x size=%d" % (h, table[h][0], table[h][1]))
    if hits:
        dis(table[hits[0]][0], n)