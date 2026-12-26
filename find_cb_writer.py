import struct, sys
from capstone import *
from capstone.arm64 import *

PATH = r'C:\Users\nethula\Documents\ipadumo\extracted\Payload\Roblox.app\Frameworks\RobloxLib.framework\RobloxLib'
data = open(PATH, 'rb').read()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

OFF = 0x668
SCALE = 8
TEXT_ADDR, TEXT_OFF, TEXT_SIZE = 0x4000, 0x4000, 0x4DC7390
words = struct.unpack('<%dI' % (TEXT_SIZE // 4), data[TEXT_OFF:TEXT_OFF+TEXT_SIZE])
want = OFF // SCALE

hits = []
for i, w in enumerate(words):
    if (w & 0xFFC00000) == 0xF9000000 and ((w >> 10) & 0xFFF) == want:
        hits.append(TEXT_ADDR + i * 4)

def adrp_add_target(insns, idx):
    # look back for adrp Xd,page ; add Xd,Xd,#lo -> absolute addr
    reg = None
    for j in range(idx - 1, max(idx - 15, -1), -1):
        ins = insns[j]
        if ins.mnemonic == 'adrp':
            ops = ins.operands
            rd = ops[0].reg
            page = ops[1].imm
            # find matching add
            for k in range(j + 1, min(j + 8, len(insns))):
                ins2 = insns[k]
                if ins2.mnemonic == 'add' and len(ins2.operands) == 3 \
                   and ins2.operands[0].reg == rd and ins2.operands[1].reg == rd \
                   and ins2.operands[2].type == ARM64_OP_IMM:
                    return page + ins2.operands[2].imm
            return None
    return None

for h in hits:
    start = h - 64
    insns = list(md.disasm(data[start:h+4], start))
    # find the str insn index
    for idx, ins in enumerate(insns):
        if ins.address == h:
            # which reg is stored?
            ops = ins.operands
            src = ops[0].reg if ops else None
            tgt = adrp_add_target(insns, idx)
            # also check: stored reg may have been set by adrp+add earlier; find last writer of src reg
            val = None
            for j in range(idx - 1, max(idx - 20, -1), -1):
                ins2 = insns[j]
                if ins2.mnemonic in ('adrp', 'add', 'mov', 'ldr') and ins2.operands \
                   and ins2.operands[0].type == ARM64_OP_REG and ins2.operands[0].reg == src:
                    if ins2.mnemonic == 'adrp':
                        val = ('adrp', ins2.operands[1].imm)
                    elif ins2.mnemonic == 'add' and len(ins2.operands) == 3 and ins2.operands[2].type == ARM64_OP_IMM:
                        base = val[1] if val and val[0] == 'adrp' else 0
                        val = base + ins2.operands[2].imm
                    break
            if val and isinstance(val, int) and 0x4000 <= val < 0x4DCB390:
                print(f'{h:#x}: stores func {val:#x} -> +0x668')
            elif val and isinstance(val, tuple):
                print(f'{h:#x}: stores adrp-page {val[1]:#x} (unresolved add)')
            break
