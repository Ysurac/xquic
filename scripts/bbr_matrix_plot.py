"""Plot trial ranges relative to each profile's median BBRv2+ goodput."""
import csv
from pathlib import Path
import sys

import matplotlib.pyplot as plt

root = Path(sys.argv[1])
with (root/'medians.csv').open() as f:
    rows = list(csv.DictReader(f))
names = list(dict.fromkeys(r['profile'] for r in rows))
refs = {r['profile']:float(r['Mbps']) for r in rows if r['cc']=='bbr2+' and r.get('Mbps')}
with (root/'trials.csv').open() as f:
    failed = {(r['profile'],r['cc']) for r in csv.DictReader(f) if r['completed']!='1'}
fig, ax = plt.subplots(figsize=(10, len(names)*.63+1.8))
for j, cc in enumerate(dict.fromkeys(r['cc'] for r in rows)):
    label = cc
    for r in (x for x in rows if x['cc']==cc):
        i = names.index(r['profile'])
        if not r.get('Mbps') or not refs.get(r['profile']):
            ax.text(.02, i+(j-2)*.15, cc + ' n/a', transform=ax.get_yaxis_transform(), fontsize=7)
            continue
        x, low, high = [100*float(r['Mbps'+suffix])/refs[names[i]] for suffix in ('','_min','_max')]
        if (r['profile'],cc) in failed:
            ax.annotate(f"n={r['completed']}", (high+1,i+(j-2)*.15), fontsize=8)
        ax.errorbar(x,i+(j-2)*.15,xerr=[[x-low],[high-x]],fmt='o',ms=4,
                    color=f'C{j}',label=label)
        label = None
ax.axvline(100,ls='--',color='gray')
ax.set_yticks(range(len(names)),names)
ax.invert_yaxis()
ax.grid(axis='x',alpha=.2)
ax.set_xlabel('H3 echo goodput relative to BBRv2+ median (%)')
ax.set_title('MinRTT on two paths   /   median and observed range',pad=40)
if ax.lines[1:]:
    ax.legend(ncol=5,loc='lower center',bbox_to_anchor=(.5,1),frameon=False)
fig.tight_layout()
fig.savefig(root/'goodput.png',dpi=150)
