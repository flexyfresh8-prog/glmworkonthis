import struct, sys

PATH = r'C:\Users\nethula\Documents\ipadumo\extracted\Payload\Roblox.app\Frameworks\RobloxLib.framework\RobloxLib'
TRIE_OFF, TRIE_SIZE = 0x67B9678, 0x4C588
data = open(PATH, 'rb').read()
trie = data[TRIE_OFF:TRIE_OFF+TRIE_SIZE]

def uleb(b, p):
    r = s = 0
    while True:
        x = b[p]; p += 1
        r |= (x & 0x7F) << s
        if not (x & 0x80): break
        s += 7
    return r, p

out = []
def walk(node_off, prefix):
    p = node_off
    tsize, p = uleb(trie, p)
    term_end = p + tsize
    addr = None
    if tsize:
        flags, p = uleb(trie, p)
        if flags & 8:
            addr, p = uleb(trie, p)
        else:
            if flags & 4: _, p = uleb(trie, p)   # resolver
            if flags & 0x10: _, p = uleb(trie, p) # reexport? actually import ordinal order differs
            # be lenient: skip per spec order
            # spec: REEXPORT=8? use flag bits: 1=weak? keep simple below
        # skip remaining terminal fields conservatively
        p = term_end
    nchild, p = uleb(trie, p)
    if addr is not None:
        out.append((prefix, addr))
    for _ in range(nchild):
        e = trie.index(b'\x00', p)
        label = trie[p:e].decode('utf8', 'replace')
        p = e + 1
        noff, p = uleb(trie, p)
        walk(noff, prefix + label)

walk(0, '')
print(len(out), 'exports')
for name, addr in out:
    if any(k in name.lower() for k in ('lua', 'thread', 'resume', 'load', 'state')):
        print(hex(addr), name)
