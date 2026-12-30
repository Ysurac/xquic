"""Combine trials and show all completed rates. Input roots follow the output directory."""
import csv
from pathlib import Path
import sys

import matplotlib.pyplot as plt

out = Path(sys.argv[1])
out.mkdir(exist_ok=True)
rows = {}
for name in sys.argv[2:]:
    root = Path(name)
    manifest = (root/'manifest').read_text().splitlines()
    stack = 'picoquic' if any(x.startswith('default no-rapid ') for x in manifest) else 'xquic'
    paths, = ({int(x.split()[1]) for x in manifest if x.startswith("paths ")} or
              {1 if "MP=0 " in f.read_text() else 2 for f in root.glob("*/*/env")})
    with (root/'trials.csv').open() as f:
        for r in csv.DictReader(f):
            key = stack, paths, r['profile'], r['cc'], r['block']
            assert key not in rows, key
            rows[key] = dict(stack=stack, paths=paths, source=root.name, **r)
with (out/'trials.csv').open('w',newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows.values() for k in r)))
    w.writeheader()
    w.writerows(rows.values())

fig, axes = plt.subplots(2,2,figsize=(14,9),sharex=True,layout='constrained')
names = sorted({r['profile'] for r in rows.values()})
for i, stack in enumerate(('picoquic','xquic')):
    arms = ['no-rapid','default'] if not i else ['bbr2+','bbr3','bbr3-rapid','bbr3-delay','bbr3-delay-rapid']
    for p, ax in enumerate(axes[i],1):
        ax.set_title(f'{stack}, {p} path' + ('s' if p==2 else ''))
        for j, cc in enumerate(arms):
            label = cc
            for k, name in enumerate(names):
                group = [r for key,r in rows.items() if key[:4]==(stack,p,name,cc)]
                if not group:
                    continue
                x = k+(j-(len(arms)-1)/2)*.8/len(arms)
                rates = [float(r['Mbps']) for r in group if r['valid']=='1']
                ax.scatter([x]*len(rates),rates,color=f'C{j}',alpha=.65,label=label)
                label = None
                if len(group)>len(rates):
                    ax.text(x,0,f'{len(group)-len(rates)}×',color='red',ha='center')
        ax.set_xticks(range(len(names)),names,rotation=18)
        ax.set_ylim(bottom=0)
        ax.grid(axis='y',alpha=.25)
        ax.set_ylabel('Body once / transaction (Mbps)')
        if ax.collections:
            ax.legend(fontsize=8,ncol=3,loc='best')
        else:
            ax.text(.5, .5, 'No trials', ha='center', transform=ax.transAxes)
fig.suptitle('Rapid ProbeBW • dots show completed runs, red counts mark failures')
fig.savefig(out/'goodput.png',dpi=150)
