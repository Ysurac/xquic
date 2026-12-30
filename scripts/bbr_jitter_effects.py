"""Report both contrasts for each switch using the same block and profile."""
import csv
from pathlib import Path
from statistics import median
import sys

arms = ('bbr2+', 'bbr3', 'bbr3-startup', 'bbr3-up', 'bbr3-delay')
for arg in sys.argv[1:]:
    root = Path(arg)
    groups = {}
    with (root/'trials.csv').open() as f:
        for r in csv.DictReader(f):
            cc = r['cc']
            block = groups.setdefault(r['profile'], {}).setdefault(r['block'], {})
            assert cc not in block
            if r['completed'] != '1':
                print('missing outcome',root,r['profile'],r['block'],cc,r['rc'],file=sys.stderr)
                block[cc] = None
                continue
            if r['strict'] != '1':
                sys.exit(f"check path use in {root}")
            if cc not in ('bbr3-startup','bbr3-delay') and int(r['delay_startup']):
                sys.exit('unexpected STARTUP exit')
            if cc not in ('bbr3-up','bbr3-delay') and int(r['delay_up']):
                sys.exit('unexpected UP exit')
            block[cc] = float(r['Mbps'])
    with (root/'effects.csv').open('w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['profile','block','standard_vs_plus','startup_only_vs_standard',
                         'up_only_vs_standard','both_vs_up','both_vs_startup','both_vs_standard'])
        for name, blocks in groups.items():
            effects = []
            for i, block in blocks.items():
                plus, standard, startup, up, both = [block[k] for k in arms]
                values = [100*(x/y-1) if x and y else None for x,y in ((standard,plus),(startup,standard),
                          (up,standard),(both,up),(both,startup),(both,standard))]
                writer.writerow([name,i,*values])
                effects.append(values)
            estimates = []
            for pairs in zip(*effects):
                v = [x for x in pairs if x is not None]
                estimates.append(f'{median(v):+.1f}%({sum(x<0 for x in v)}/{len(v)})' if v else 'NA')
            print(root.name,name,*estimates)
