# -*- coding: utf-8 -*-
"""在 so 里找「谁引用了某个全局变量」（不依赖符号表）。

AArch64 的取址模式是 adrp xN, page + add xN, xN, #imm12，
所以可以在文件上按 4 字节对齐扫这对指令，还原目标地址。
用来定位 setSocG2 一类被 strip 掉的函数：它必然写 sessionKey(0xb468c)。
"""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "lib_decrypted.bin")


def adrp_target(insn, pc):
    """解码 adrp（PC 相对页地址）"""
    if (insn & 0x9F000000) != 0x90000000:
        return None
    immhi = (insn >> 5) & 0x7FFFF
    immlo = (insn >> 29) & 0x3
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return ((pc & ~0xFFF) + (imm << 12)) & 0xFFFFFFFF


def add_imm(insn):
    """add xN, xN, #imm12（64 位，非 shift）"""
    if (insn & 0xFF800000) != 0x91000000:
        return None
    return (insn >> 10) & 0xFFF


def scan(data, targets):
    out = {}
    for off in range(0, len(data) - 8, 4):
        pc = off
        t = adrp_target(struct.unpack_from("<I", data, off)[0], pc)
        if t is None:
            continue
        imm = add_imm(struct.unpack_from("<I", data, off + 4)[0])
        if imm is None:
            continue
        addr = t + imm
        if addr in targets:
            out.setdefault(addr, []).append(off)
    return out


if __name__ == "__main__":
    data = open(BIN, "rb").read()
    names = {0xb468c: "sessionKey", 0xb4668: "mKeys", 0xb4660: "mK1",
             0xb4658: "mR", 0xb4654: "mP2", 0xb4650: "mP1", 0xb4664: "mG2",
             0xb4610: "userIdArray", 0xb461b: "pwdMd5Array"}
    hits = scan(data, set(names))
    for addr, offs in sorted(hits.items()):
        print("%-14s @%#x  引用点 %d 个: %s"
              % (names[addr], addr, len(offs), " ".join(hex(o) for o in offs[:10])))