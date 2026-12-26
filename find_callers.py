import struct, sys

PATH = r'C:\Users\nethula\Documents\ipadumo\extracted\Payload\Roblox.app\Frameworks\RobloxLib.framework\RobloxLib'
TARGET = int(sys.argv[1], 16)
TEXT_ADDR, TEXT_OFF, TEXT_SIZE = 0x4000, 0x4000, 0x4DC7390

data = open(PATH, 'rb').read()
code = data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]
n = TEXT_SIZE // 4
words = struct.unpack('<%dI' % n, code[:n*4])

hits = []
for i, w in enumerate(words):
    if (w & 0xFC000000) == 0x94000000:  # bl
        imm = w & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        pc = TEXT_ADDR + i*4
        if pc + (imm << 2) == TARGET:
            hits.append(pc)

print('callers of %#x:' % TARGET)
for h in hits:
    print(hex(h))
print(len(hits), 'hits')
