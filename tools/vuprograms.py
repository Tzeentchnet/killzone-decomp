# vuprograms.py: list the pieces of VU1 microcode that the renderer links together for each material layer, and disassemble
# them. The code at 0x001619e8-0x00163b1c fills a table at 0x0055dfb0 with one entry of 0x18 bytes per piece: +0x00 debug
# name, +0x04 number of 64-bit instructions, +0x08 its number, +0x10 address of the microcode. That code only stores
# constants, so it is run here on 32 registers. The names are the engine's own.
# usage: py -3 -I tools/vuprograms.py list <SCUS_974.02> > ghidra/vuprograms_SCUS.tsv
#        py -3 -I tools/vuprograms.py show <SCUS_974.02> <name or address>[:<instructions>] ...   (microcode: keep it local)
import struct
import sys

BASE = 0x140000 - 0x1000
FILL, FILL_END = 0x1619e8, 0x163b1c
TABLE, ENTRY, PIECES = 0x55dfb0, 0x18, 0x59

elf = open(sys.argv[2], 'rb').read()


def word(a): return struct.unpack_from('<I', elf, a - BASE)[0]
def s16(x): return x - 0x10000 if x & 0x8000 else x
def text(a): return elf[a - BASE:elf.find(b'\0', a - BASE)].decode('ascii')


def pieces():
    reg, mem = [0] * 32, {}

    def step(i):
        op, rs, rt, rd, im = i >> 26, (i >> 21) & 31, (i >> 16) & 31, (i >> 11) & 31, i & 0xffff
        if op == 15: reg[rt] = im << 16                                              # lui
        elif op in (9, 25): reg[rt] = (reg[rs] + s16(im)) & 0xffffffff               # addiu, daddiu
        elif op == 13: reg[rt] = reg[rs] | im                                        # ori
        elif op == 0 and i & 63 in (0x21, 0x2d): reg[rd] = (reg[rs] + reg[rt]) & 0xffffffff
        elif op == 0 and i & 63 == 0x25: reg[rd] = reg[rs] | reg[rt]
        elif op == 0 and i & 63 == 0x23: reg[rd] = (reg[rs] - reg[rt]) & 0xffffffff
        elif op == 0 and i & 63 == 3: reg[rd] = reg[rt] >> (i >> 6 & 31)             # sra, of positive values
        elif op in (41, 43): mem[(reg[rs] + s16(im)) & 0xffffffff] = reg[rt]         # sh, sw
        reg[0] = 0

    a = FILL
    while a < FILL_END:
        i = word(a)
        if i >> 26 == 3: a, i = a + 4, word(a + 4)                                   # jal: only its delay slot counts
        step(i)
        a += 4
    entries = [TABLE + n * ENTRY for n in range(PIECES)]
    return [(n, text(mem[e]), mem[e + 0x10], mem[e + 4]) for n, e in enumerate(entries)]


AXES = 'xyzw'
ARITH = ['ADD', 'SUB', 'MADD', 'MSUB', 'MAX', 'MINI', 'MUL']
WITH_QI = {28: 'MULq', 29: 'MAXi', 30: 'MULi', 31: 'MINIi', 32: 'ADDq', 33: 'MADDq', 34: 'ADDi', 35: 'MADDi', 36: 'SUBq',
           37: 'MSUBq', 38: 'SUBi', 39: 'MSUBi'}
WITH_VF = {40: 'ADD', 41: 'MADD', 42: 'MUL', 43: 'MAX', 44: 'SUB', 45: 'MSUB', 46: 'OPMSUB', 47: 'MINI'}
ACC_QI = {28: 'MULAq', 30: 'MULAi', 32: 'ADDAq', 33: 'MADDAq', 34: 'ADDAi', 35: 'MADDAi', 36: 'SUBAq', 37: 'MSUBAq',
          38: 'SUBAi', 39: 'MSUBAi'}
ACC_VF = {40: 'ADDA', 41: 'MADDA', 42: 'MULA', 44: 'SUBA', 45: 'MSUBA', 46: 'OPMULA'}
FLAGS = {0x14: 'FSEQ', 0x15: 'FSSET', 0x16: 'FSAND', 0x17: 'FSOR', 0x18: 'FMEQ', 0x1a: 'FMAND', 0x1b: 'FMOR', 0x1c: 'FCGET'}
BRANCH = {0x28: 'IBEQ', 0x29: 'IBNE', 0x2c: 'IBLTZ', 0x2d: 'IBGTZ', 0x2e: 'IBLEZ', 0x2f: 'IBGEZ'}
INTEGER = {0x30: 'IADD', 0x31: 'ISUB', 0x34: 'IAND', 0x35: 'IOR'}


def dest(i): return ''.join(c for n, c in enumerate(AXES) if i >> (24 - n) & 1)


def upper(i):
    d, ft, fs, fd, op, bc = dest(i), i >> 16 & 31, i >> 11 & 31, i >> 6 & 31, i & 63, AXES[i & 3]
    if op < 28: s = f'{ARITH[op >> 2]}.{d} vf{fd}, vf{fs}, vf{ft}{bc}'
    elif op in WITH_QI: s = f'{WITH_QI[op][:-1]}.{d} vf{fd}, vf{fs}, {WITH_QI[op][-1].upper()}'
    elif op in WITH_VF: s = f'{WITH_VF[op]}.{d} vf{fd}, vf{fs}, vf{ft}'
    elif op >= 60:
        o = (i >> 6 & 31) << 2 | i & 3
        if o == 47: s = 'NOP'
        elif o < 16: s = f'{ARITH[o >> 2]}A.{d} ACC, vf{fs}, vf{ft}{bc}'
        elif o < 24: s = f'{"ITOF" if o < 20 else "FTOI"}{[0, 4, 12, 15][o & 3]}.{d} vf{ft}, vf{fs}'
        elif o < 28: s = f'MULA.{d} ACC, vf{fs}, vf{ft}{bc}'
        elif o == 29: s = f'ABS.{d} vf{ft}, vf{fs}'
        elif o == 31: s = f'CLIP vf{fs}, vf{ft}w'
        elif o in ACC_QI: s = f'{ACC_QI[o][:-1]}.{d} ACC, vf{fs}, {ACC_QI[o][-1].upper()}'
        elif o in ACC_VF: s = f'{ACC_VF[o]}.{d} ACC, vf{fs}, vf{ft}'
        else: s = f'?{i:08x}'
    else: s = f'?{i:08x}'
    flags = ''.join(c for c, b in zip('IEMDT', (31, 30, 29, 28, 27)) if i >> b & 1)
    return s + (f' [{flags}]' if flags else '')


def lower(i, pc):
    if i == 0x8000033c: return 'NOP'
    op, d, ft, fs, it, si, di = i >> 25, dest(i), i >> 16 & 31, i >> 11 & 31, i >> 16 & 15, i >> 11 & 15, i >> 6 & 15
    im = (i & 0x7ff) - 0x800 if i & 0x400 else i & 0x7ff
    if op == 0: return f'LQ.{d} vf{ft}, {im}(vi{si})'
    if op == 1: return f'SQ.{d} vf{fs}, {im}(vi{it})'
    if op in (4, 5): return f'{"ILW" if op == 4 else "ISW"}.{d} vi{it}, {im}(vi{si})'
    if op in (8, 9): return f'{"IADDIU" if op == 8 else "ISUBIU"} vi{it}, vi{si}, {(i >> 10 & 0x7800) | i & 0x7ff:#x}'
    if op in range(0x10, 0x14): return f'{["FCEQ", "FCSET", "FCAND", "FCOR"][op & 3]} {i & 0xffffff:#x}'
    if op in FLAGS: return f'{FLAGS[op]} vi{it}, vi{si}/{i & 0xfff:#x}'
    if op in (0x20, 0x21): return f'{"B" if op == 0x20 else "BAL"} {pc + 1 + im:#x}'
    if op in (0x24, 0x25): return f'{"JR" if op == 0x24 else "JALR"} vi{it}, vi{si}'
    if op in BRANCH: return f'{BRANCH[op]} vi{it}, vi{si}, {pc + 1 + im:#x}'
    if op != 0x40: return f'?{i:08x}'
    o = i & 63
    if o in INTEGER: return f'{INTEGER[o]} vi{di}, vi{si}, vi{it}'
    if o == 0x32: return f'IADDI vi{it}, vi{si}, {(i >> 6 & 31) - (32 if i >> 10 & 1 else 0)}'
    if o < 0x3c: return f'?{i:08x}'
    o, ff, tf = (i >> 6 & 31) << 2 | i & 3, AXES[i >> 21 & 3], AXES[i >> 23 & 3]
    return {0x30: f'MOVE.{d} vf{ft}, vf{fs}', 0x31: f'MR32.{d} vf{ft}, vf{fs}', 0x34: f'LQI.{d} vf{ft}, (vi{si}++)',
            0x35: f'SQI.{d} vf{fs}, (vi{it}++)', 0x36: f'LQD.{d} vf{ft}, (--vi{si})', 0x37: f'SQD.{d} vf{fs}, (--vi{it})',
            0x38: f'DIV Q, vf{fs}{ff}, vf{ft}{tf}', 0x39: f'SQRT Q, vf{ft}{tf}', 0x3a: f'RSQRT Q, vf{fs}{ff}, vf{ft}{tf}',
            0x3b: 'WAITQ', 0x3c: f'MTIR vi{it}, vf{fs}{ff}', 0x3d: f'MFIR.{d} vf{ft}, vi{si}', 0x3e: f'ILWR.{d} vi{it}, (vi{si})',
            0x3f: f'ISWR.{d} vi{it}, (vi{si})', 0x64: f'MFP.{d} vf{ft}, P', 0x68: f'XTOP vi{it}', 0x69: f'XITOP vi{it}',
            0x6c: f'XGKICK vi{si}', 0x70: f'ESADD P, vf{fs}', 0x71: f'ERSADD P, vf{fs}', 0x72: f'ELENG P, vf{fs}',
            0x73: f'ERLENG P, vf{fs}', 0x74: f'EATANxy P, vf{fs}', 0x75: f'EATANxz P, vf{fs}', 0x76: f'ESUM P, vf{fs}',
            0x78: f'ESQRT P, vf{fs}{ff}', 0x79: f'ERSQRT P, vf{fs}{ff}', 0x7a: f'ERCPR P, vf{fs}{ff}', 0x7b: 'WAITP',
            0x7c: f'ESIN P, vf{fs}{ff}', 0x7d: f'EATAN P, vf{fs}{ff}', 0x7e: f'EEXP P, vf{fs}{ff}'}.get(o, f'?{i:08x}')


table = pieces()
if sys.argv[1] == 'list':
    print('# number\tname\taddress\tinstructions')
    for n, name, a, count in table: print('%02x\t%s\t%08x\t%d' % (n, name, a, count))
else:
    named = {name: (a, count) for _, name, a, count in table}
    for arg in sys.argv[3:]:
        what, _, n = arg.partition(':')
        a, count = named[what] if what in named else (int(what, 16), 32)
        print(f'--- {what} at {a:08x}')
        for pc in range(int(n) if n else count):
            lo, hi = word(a + pc * 8), word(a + pc * 8 + 4)
            low = 'I = %g' % struct.unpack('<f', struct.pack('<I', lo))[0] if hi >> 31 else lower(lo, pc)
            print(f'  {pc:3x}: {upper(hi):<44} {low}')
