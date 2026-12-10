# -*- coding: utf-8 -*-
"""定位引用全局变量的代码（放宽匹配）：
   text 段 vaddr == 文件偏移，data 段 vaddr = 文件偏移 + 0x10000。
   adrp+add（任意 Rd/Rn 组合）与 adrp+ldr/str(立即数) 都算。
"""
import os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "lib_decrypted.bin")
TEXT_END = 0x9f344


def adrp_target(insn, pc):
    if (insn & 0x9F000000) != 0x90000000:
        return None
    immhi = (insn >> 5) & 0x7FFFF
    immlo = (insn >> 29) & 3
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return ((pc & ~0xFFF) + (imm << 12)) & 0xFFFFFFFF


def add_imm(insn):
    """ADD (immediate) 64/32 位，任意 Rd/Rn"""
    if (insn & 0x1F000000) == 0x11000000:      # unsized add/sub immediate
        return (insn >> 10) & 0xFFF
    return None


def ldr_str_off(insn):
    """LDR/STR (unsigned offset) 64/32 位：返回 imm12（字节已按 size 缩放前的原值）"""
    if (insn & 0x3B000000) == 0x39000000:
        return (insn >> 10) & 0xFFF
    return None


def scan(data, want, ctx=0x60):
    hits = []
    for off in range(0, TEXT_END - 8, 4):
        t = adrp_target(struct.unpack_from("<I", data, off)[0], off)
        if t is None or (t >> 12) != (want >> 12):
            continue
        nxt = struct.unpack_from("<I", data, off + 4)[0]
        imm = add_imm(nxt)
        if imm is not None and t + imm == want:
            hits.append((off, "adrp+add"))
            continue
        imm2 = ldr_str_off(nxt)
        if imm2 is not None and t + imm2 == want:
            hits.append((off, "adrp+ldr/str"))
    return hits


if __name__ == "__main__":
    d = open(BIN, "rb").read()
    names = {0xb468c: "sessionKey", 0xb4668: "mKeys", 0xb4660: "mK1",
             0xb4658: "mR", 0xb4654: "mP2", 0xb4650: "mP1", 0xb4664: "mG2"}
    for addr, nm in names.items():
        hits = scan(d, addr)
        print("%-11s @%#x  file_off=%#x  命中 %d: %s"
              % (nm, addr, addr - 0x10000, len(hits),
                 " ".join("%#x(%s)" % h for h in hits[:8])))