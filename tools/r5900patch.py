# r5900patch.py: write a copy of the ELF in which the R5900 instructions that Ghidra's MIPS64 does not know are replaced by
# plain MIPS64 ones, so that its decompiler no longer stops at them with "bad instruction data". For reading only:
#   mult rd / mult1 rd -> mul rd        div1, mflo1, mfhi1 -> div, mflo, mfhi        por -> or
#   lq / sq -> ld / sd (the upper 64 bits are lost)        every other MMI instruction, COP2, lqc2, sqc2 -> nop
# So vector maths (VU0) disappears from the output. Read that part in a disassembler.
# In Ghidra: import the copy as MIPS:LE:64:64-32addr with compiler spec o32; ghidra/scripts/DecompileAt.java then
# decompiles functions at given addresses, also where the analysis made none.
# usage: py -3 -I tools/r5900patch.py <SCUS_974.02> <copy.elf>
import struct
import sys

CODE, CODE_END = 0x140000, 0x513340                                                  # .text; the VU1 microcode in it is no loss

elf = bytearray(open(sys.argv[1], 'rb').read())
phoff, = struct.unpack_from('<I', elf, 28)
phsize, phcount = struct.unpack_from('<HH', elf, 42)


def plain(i):
    op, f, rs_rt, rd = i >> 26, i & 63, i & 0x03ff0000, i & 0xf800
    if op == 0 and f in (0x18, 0x19) and rd: return 0x70000002 | rs_rt | rd          # mult(u) with a destination
    if op == 0x1c:
        if f in (0x18, 0x19): return 0x70000002 | rs_rt | rd                         # mult1, multu1
        if f == 0x1a: return 0x0000001a | rs_rt                                      # div1
        if f in (0x10, 0x12): return f | rd                                          # mfhi1, mflo1
        if f == 0x29 and i >> 6 & 31 == 0x12: return 0x00000025 | rs_rt | rd         # por
        return 0
    if op in (0x1e, 0x1f): return (0x37 if op == 0x1e else 0x3f) << 26 | i & 0x03ffffff
    if op in (0x12, 0x36, 0x3e): return 0
    return i


count = 0
for n in range(phcount):
    kind, offset, address, _, size = struct.unpack_from('<5I', elf, phoff + n * phsize)
    if kind != 1: continue
    for o in range(0, size - 3, 4):
        if not CODE <= address + o < CODE_END: continue
        i, = struct.unpack_from('<I', elf, offset + o)
        if plain(i) != i:
            struct.pack_into('<I', elf, offset + o, plain(i))
            count += 1
open(sys.argv[2], 'wb').write(elf)
print(count, 'instructions replaced')
