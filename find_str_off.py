import struct, sys

PATH = r'C:\Users\nethula\Documents\ipadumo\extracted\Payload\Roblox.app\Frameworks\RobloxLib.framework\RobloxLib'
# find STR (immediate, unsigned offset) instructions with a given byte offset
# str Xt, [Xn, #imm] 64-bit: (w & 0xFFC00000) == 0xF9000000, imm12 scaled x8
TARGET_OFF = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x668
SCALE = int(sys.argv[2]) if len(sys.argv) > 2 else 8
TEXT_ADDR, TEXT_OFF, TEXT_SIZE = 0x4000, 0x4000, 0x4DC7390

data = open(PATH, 'rb').read()
words = struct.unpack('<%dI' % (TEXT_SIZE // 4), data[TEXT_OFF:TEXT_OFF+TEXT_SIZE])

want = TARGET_OFF // SCALE
hits = []
for i, w in enumerate(words):
    if (w & 0xFFC00000) == 0xF9000000:
        imm12 = (w >> 10) & 0xFFF
        if imm12 == want:
            hits.append(TEXT_ADDR + i * 4)
print(f'str +{TARGET_OFF:#x} (scale {SCALE}) hits:')
for h in hits:
    print(hex(h))
print(len(hits))
