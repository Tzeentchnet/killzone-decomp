# classtable.py: list the engine's reflected classes, their fields and their virtual functions. The records are built by
# code at start-up, so this needs your own SCUS_974.02 and a 32 MB dump of the EE memory of the running game (for example
# eeMemory.bin out of a PCSX2 save state). Any moment after the boot will do: the records do not depend on the level.
# Class record: +0x00 -> {name, size}, +0x08 factory, +0x10 base class, +0x14 id, +0x18 size, +0x20/+0x28 field count/list.
# Field record: +0x00 group, +0x04 name, +0x08 flags, +0x0C member offset + 1 (0 = none), +0x10 vtable of the field's type,
# then the default value and two member pointers {s16 this_delta, s16 vtable_index (-1 = not virtual), u32 function}: getter
# and setter. The default value has a different size per type, so their place is read from the type's own code: slot +0x24
# of its vtable stores a value (calls the setter), slot +0x28 loads one (calls the getter). Slot +0x20 returns the size of
# the value and slot +0x38 a tag of four letters (FLOA, BOOL, ...). A high bit on the first letter marks an array. CORE with
# a high bit on the second letter is a plain pointer to an object (ptr), on the third a counted reference (ref), on the last
# a structure; slot +0x48 of an array type returns the element size.
# Field names are printed as identifiers (words joined). Default values are not printed.
# usage: py -3 -I tools/classtable.py classes|fields|virtuals <SCUS_974.02> <eeMemory.bin> > ghidra/<mode>_SCUS.tsv
import re
import struct
import sys

TEXT, TEXT_END, BASE = 0x140000, 0x513340, 0x140000 - 0x1000
DATA, DATA_END = 0x513380, 0x55a674
BSS, BSS_END = 0x55a680, 0x5913f8
ARRAY, POINTER, REFERENCE, STRUCTURE = 0x80000000, 0x43cf5245, 0x434fd245, 0x434f52c5

mode, elf, ram = sys.argv[1], open(sys.argv[2], 'rb').read(), open(sys.argv[3], 'rb').read()
words = memoryview(ram[:len(ram) & ~3]).cast('I')


def mem(a): return words[a // 4]
def code(a): return struct.unpack_from('<I', elf, a - BASE)[0]
def s16(x): return x - 0x10000 if x & 0x8000 else x
def pointer(a): return 0x100000 <= a < len(ram) - 0x40 and a % 4 == 0


def text(p):
    if not 0x100000 <= p < len(ram): return None
    s = ram[p:ram.find(b'\0', p, p + 200)]
    return s.decode('ascii') if s and all(32 <= c < 127 for c in s) else None


def identifier(s):
    return ''.join(w[0].upper() + w[1:] for w in re.findall(r'[A-Za-z0-9_]+', s or '')) or '-'


classes = {}
for a in range(BSS, BSS_END - 0x2c, 4):
    p = mem(a)
    if pointer(p) and mem(p + 4) == mem(a + 0x18) and 0 < mem(a + 0x18) < 0x20000 and text(mem(p)): classes[a] = text(mem(p))


def name(a): return classes.get(a, '-')


# Every class has a virtual GetClass: lui v0 / jr ra / addiu v0, in slot +0x14 of the class' vtable.
get_class = {}
for f in range(TEXT, TEXT_END - 8, 4):
    a, b, c = code(f), code(f + 4), code(f + 8)
    if a >> 16 == 0x3c02 and b == 0x03e00008 and c >> 16 == 0x2442:
        r = ((a & 0xffff) << 16) + s16(c & 0xffff)
        if r in classes: get_class[f] = r
vtables = {}
for v in range(DATA, DATA_END - 0x18, 4):
    if code(v + 0x14) in get_class and all(code(v + o) == 0 or TEXT <= code(v + o) < TEXT_END for o in range(0, 0x20, 4)):
        vtables.setdefault(get_class[code(v + 0x14)], []).append(v)
getter_of = {r: f for f, r in get_class.items()}


def member_pointer_at(func):
    # the first lh v1, X(a0..) in the function reads vtable_index of the member pointer: it starts 2 bytes before
    for p in range(func, func + 0x80, 4):
        i = code(p)
        if i >> 26 == 33 and (i >> 16) & 31 == 3 and 0x14 < s16(i & 0xffff) < 0x80: return s16(i & 0xffff) - 2
        if i == 0x03e00008: break
    return None


places = {}


def accessors(f):
    t = mem(f + 0x10)
    if t not in places:
        fs = code(t + 0x24), code(t + 0x28)
        places[t] = [member_pointer_at(x) if TEXT <= x < TEXT_END else None for x in reversed(fs)]
    out = []
    for place in places[t]:
        r = '-'
        if place is not None:
            head, func = mem(f + place), mem(f + place + 4)
            if head == 0xffff0000 and TEXT <= func < TEXT_END: r = '%08x' % func
            elif head & 0xffff == 0 and 0 < head >> 16 < 0x200 and func: r = 'virtual+%x' % ((head >> 16) * 4 - 4)
        out.append(r)
    return out


def constant(func):
    # the value returned by a function that only loads a constant
    reg, p = {0: 0}, func
    while p < func + 0x10:
        i = code(p)
        if i == 0x03e00008: i, p = code(p + 4), func + 0x10                          # jr ra: its delay slot is the last one
        op, rs, rt, im = i >> 26, (i >> 21) & 31, (i >> 16) & 31, i & 0xffff
        if op == 15: reg[rt] = im << 16
        elif op == 13 and rs in reg: reg[rt] = reg[rs] | im
        elif op in (9, 25) and rs in reg: reg[rt] = (reg[rs] + s16(im)) & 0xffffffff
        p += 4
    return reg.get(2, 0)


def type_name(f):
    t = mem(f + 0x10)
    tag = constant(code(t + 0x38))
    kind = tag & ~ARRAY
    if kind in (POINTER, REFERENCE): s = ('ptr ' if kind == POINTER else 'ref ') + name(mem(f + 0x14))
    elif kind == STRUCTURE: s = 'struct %x' % (constant(code(t + 0x48)) & 0xffff if tag & ARRAY else constant(code(t + 0x20)))
    else: s = struct.pack('>I', kind).decode('ascii').strip().replace(' ', '_')
    return 'array ' + s if tag & ARRAY else s


def field_list(a):
    n, l = mem(a + 0x20), mem(a + 0x28)
    if not 0 < n < 400 or not pointer(l): return []
    rows = [mem(l + 4 * i) for i in range(n)]
    return [f for f in rows if pointer(f) and text(mem(f + 4)) and DATA <= mem(f + 0x10) < DATA_END]


def virtuals(v):
    # slots from +8 up to the first word that is not code, or to the next class' vtable
    out, a = {}, v + 8
    while a < DATA_END and TEXT <= code(a) < TEXT_END and code(a) % 4 == 0 and a not in starts: out[a - v], a = code(a), a + 4
    return out


starts = {v for l in vtables.values() for v in l}
by_name = sorted(classes.items(), key=lambda c: c[1])
if mode == 'classes':
    print('# class\tbase\tsize\tid\trecord\tfactory\tget_class\tvtables')
    for a, n in by_name:
        print('%s\t%s\t%x\t%08x\t%08x\t%08x\t%s\t%s' % (n, name(mem(a + 0x10)), mem(a + 0x18), mem(a + 0x14), a, mem(a + 8),
              '%08x' % getter_of[a] if a in getter_of else '-', ' '.join('%08x' % v for v in vtables.get(a, [])) or '-'))
elif mode == 'fields':
    print('# class\tfield\tgroup\ttype\toffset\tgetter\tsetter')
    for a, n in by_name:                                                             # a class lists the inherited records too
        base = mem(a + 0x10)
        inherited = set(field_list(base)) if base in classes else set()
        for f in field_list(a):
            if f in inherited: continue
            o = mem(f + 0xc)
            print('%s\t%s\t%s\t%s\t%s\t%s\t%s' % (n, identifier(text(mem(f + 4))), identifier(text(mem(f))), type_name(f),
                  '%x' % (o - 1) if o else '-', *accessors(f)))
else:
    print('# class\tvtable\tslot\tfunction\t(new or changed against the base class)')
    for a, n in by_name:
        base = mem(a + 0x10)
        while base in classes and base not in vtables: base = mem(base + 0x10)
        old = virtuals(vtables[base][0]) if base in vtables else {}
        for v in vtables.get(a, []):
            for slot, func in virtuals(v).items():
                if old.get(slot) != func: print('%s\t%08x\t%x\t%08x' % (n, v, slot, func))
