"""Print median [min,max] and draw raw paired echo goodput points."""
import csv
from html import escape
from pathlib import Path
from statistics import median
import sys

for arg in sys.argv[1:]:
    path = Path(arg)
    with (path/'runs.csv').open() as f:
        rows = list(csv.DictReader(f))
    groups = sorted({r['cc'] for r in rows})
    print(path, 'valid/total, Mbps, final SRTT ms, loss %, retx, CPU s, RSS KiB')
    ceiling = max([float(r['Mbps'] or 0) for r in rows] + [1])
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="720" height="{70+40*len(groups)}">',
           '<rect width="100%" height="100%" fill="white"/>',
           '<text x="15" y="24">Echo goodput (Mbps), one point per valid trial</text>']
    for i, cc in enumerate(groups):
        runs = [r for r in rows if r['cc'] == cc]
        good = [r for r in runs if r['valid'] == '1']
        print(cc, f'{len(good)}/{len(runs)}', end=' ')
        if not good:
            print('no valid data')
            continue
        for r in good:
            r['ms'] = float(r['srtt_us']) / 1000
            r['loss'] = 100*int(r['lost'])/int(r['sent'])
        for k in ['Mbps','ms','loss','retx','cpu_s','rss_KiB']:
            a = [float(r[k]) for r in good]
            print(f'{median(a):.3f} [{min(a):.3f},{max(a):.3f}]',end=' ')
        print()
        y = 55+i*40
        svg.append(f'<text x="15" y="{y+5}">{escape(cc)}</text>')
        svg.append(f'<path d="M90 {y}h500" stroke="#ccc"/>')
        for j,r in enumerate(good):
            x = 90+500*float(r['Mbps'])/ceiling
            svg.append(f'<circle cx="{x}" cy="{y+20*(j-(len(good)-1)/2)/max(1,len(good)-1)}" r="3" fill="#006a83"/>')
        m = median(float(r['Mbps']) for r in good)
        svg.append(f'<text x="610" y="{y+5}">{m:.3f}</text>')
    svg.append('</svg>')
    (path/'goodput.svg').write_text('\n'.join(svg))
