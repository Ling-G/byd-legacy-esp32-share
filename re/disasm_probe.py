import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM
img=open("lib_decrypted.bin","rb").read()
src=open(r"repo\app\src\main\jniLibs\arm64-v8a\libJniBtLib.so","rb").read()
SYMTAB=0x2910; STRTAB=0xb2f8; HASH=0x1f0
nb,nc=struct.unpack_from("<II",src,HASH)
sym={}
for i in range(nc):
    nm,info,other,shndx,val,sz=struct.unpack_from("<IBBHQQ",src,SYMTAB+i*24)
    if nm==0: continue
    e=src.index(b"\0",STRTAB+nm)
    sym[val]=(src[STRTAB+nm:e].decode("utf8","replace"),sz)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
def dump(va,n,label):
    print("="*70); print(label,hex(va))
    for insn in md.disasm(img[va:va+n], va):
        ann=""
        if insn.mnemonic in ("bl","b") and insn.operands and insn.operands[0].type==ARM64_OP_IMM:
            t=insn.operands[0].imm
            ann="   ; "+(sym[t][0] if t in sym else "sub_%x"%t)
        print("  %06x  %-8s %-40s%s"%(insn.address,insn.mnemonic,insn.op_str,ann))
dump(0x274b4,220,"transform@274b4")
dump(0x39364,90,"helper@39364")
