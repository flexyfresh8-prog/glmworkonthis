import struct, sys

PATH = r'C:\Users\nethula\Documents\ipadumo\extracted\Payload\Roblox.app\Frameworks\RobloxLib.framework\RobloxLib'
TARGET = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x5545D26

f = open(PATH, 'rb')
hdr = f.read(4000000)
ncmds = struct.unpack('<I', hdr[16:20])[0]
off = 32
text_addr = text_off = text_size = None
for i in range(ncmds):
    cmd, cmdsize = struct.unpack('<II', hdr[off:off+8])
    if cmd == 0x19 and hdr[off+8:off+24].startswith(b'__TEXT'):
        nsects = struct.unpack('<I', hdr[off+64:off+68])[0]
        soff = off + 72
        for j in range(nsects):
            sname = hdr[soff:soff+16].rstrip(b'\x00').decode()
            addr, size, offset = struct.unpack('<QQI', hdr[soff+32:soff+52])
            if sname == '__text':
                text_addr, text_size, text_off = addr, size, offset
            soff += 80
    off += cmdsize
print(f'__text addr={text_addr:#x} size={text_size:#x} fileoff={text_off:#x}')
assert text_off == text_addr, 'section file offset != vmaddr, adjust mapping'

target_page = TARGET & ~0xFFF
target_lo = TARGET & 0xFFF

f.seek(text_off)
code = f.read(text_size)
n = text_size // 4
words = struct.unpack('<%dI' % n, code[:n*4])

hits = []
i = 0
while i < n:
    w = words[i]
    if (w & 0x9F000000) == 0x90000000:  # adrp
        rd = w & 0x1F
        immlo = (w >> 29) & 0x3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        pc = text_addr + i*4
        page = (pc & ~0xFFF) + (imm << 12)
        if page == target_page:
            # look ahead up to 12 insns for add xd, xd, #lo
            for j in range(i+1, min(i+20, n)):
                w2 = words[j]
                if (w2 & 0xFF000000) == 0x91000000:  # add imm 64
                    rn = (w2 >> 5) & 0x1F
                    imm12 = (w2 >> 10) & 0xFFF
                    sh = (w2 >> 22) & 1
                    if rn == rd and imm12 == (target_lo >> (12 if sh else 0)):
                        hits.append(pc)
                        break
                    if (w2 & 0x1F) == rd and rn != rd:
                        pass
                if (w2 & 0x9F000000) == 0x90000000:
                    break  # another adrp before add: give up on this one
                elif (w2 & 0xFF000000) == 0xD1000000:  # sub imm 64 (unlikely)
                    pass
        i += 1
    else:
        i += 1

print('xrefs to %#x:' % TARGET)
for h in hits:
    print(hex(h))
print(len(hits), 'hits')
