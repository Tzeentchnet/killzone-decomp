# syncfuncinfo.py: put the names of the hand file into the F rows of the function table, so that both agree without a new
# export from Ghidra. Only names and the source column change; functions without a hand name are left as they are.
# usage: py -3 -I tools/syncfuncinfo.py ghidra/hand_SCUS.txt ghidra/funcinfo_SCUS.tsv
import re
import sys

names = {}
for line in open(sys.argv[1], encoding='utf-8'):
    m = re.match(r'0x([0-9a-f]{8}) func (\S+) hand ', line)
    if m: names[m[1]] = m[2]
rows, changed = open(sys.argv[2], encoding='utf-8').read().splitlines(), 0
for i, row in enumerate(rows):
    f = row.split(' ')
    if f[0] == 'F' and f[1] in names and f[2] != names[f[1]]:
        rows[i], changed = ' '.join(['F', f[1], names[f[1]], 'USER_DEFINED'] + f[4:]), changed + 1
open(sys.argv[2], 'w', encoding='utf-8', newline='\n').write('\n'.join(rows) + '\n')
print(changed, 'names changed')
