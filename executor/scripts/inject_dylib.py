#!/usr/bin/env python3
"""Add an LC_LOAD_DYLIB command to a Mach-O (arm64) in place.
Requires slack space between end of load commands and first section
(typical: __text starts at fileoff 0x4000, leaving ~16KB of headerpad).
Usage: inject_dylib.py <binary> <@executable_path/libexecutor.dylib>
"""
import struct, sys

LC_LOAD_DYLIB = 0xC
MH_MAGIC_64 = 0xFEEDFACF

def align(x, a): return (x + a - 1) & ~(a - 1)

def inject(path, dylib_path):
    data = bytearray(open(path, 'rb').read())
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, reserved = \
        struct.unpack('<IIIIIIII', data[:32])
    assert magic == MH_MAGIC_64, 'not arm64 mach-o'

    off = 32
    first_sect_off = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack('<II', data[off:off+8])
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack('<I', data[off+64:off+68])[0]
            soff = off + 72
            for _ in range(nsects):
                s_offset = struct.unpack('<I', data[soff+48:soff+52])[0]
                if s_offset and (first_sect_off is None or s_offset < first_sect_off):
                    first_sect_off = s_offset
                soff += 80
        off += cmdsize
    assert first_sect_off, 'no sections found'

    hdr_end = 32 + sizeofcmds
    # new cmd: cmd(4) cmdsize(4) name offset(4) name(...) timestamp(4) cur_vers(4) compat_vers(4)
    name = dylib_path.encode() + b'\x00'
    cmdsize = align(24 + len(name), 8)
    new_cmd = struct.pack('<IIIIII', LC_LOAD_DYLIB, cmdsize, 24, 0, 0x10000, 0x10000) + name
    new_cmd = new_cmd.ljust(cmdsize, b'\x00')

    assert hdr_end + cmdsize <= first_sect_off, \
        f'no headerpad: need {cmdsize} bytes, have {first_sect_off - hdr_end}'

    data[hdr_end:hdr_end+cmdsize] = new_cmd
    struct.pack_into('<I', data, 16, ncmds + 1)      # ncmds @ offset 16
    struct.pack_into('<I', data, 20, sizeofcmds + cmdsize)  # sizeofcmds @ 20
    open(path, 'r+b').write(data)
    print(f'injected {dylib_path} into {path} (cmdsize={cmdsize})')

if __name__ == '__main__':
    inject(sys.argv[1], sys.argv[2])
