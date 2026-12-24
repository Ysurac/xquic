"""Summarize both-direction netem drops and within-block B - A changes."""
import csv
from pathlib import Path
import re
from statistics import median
import sys

for arg in sys.argv[1:]:
    path = Path(arg)
    runs = {}
    previous = 0
    with (path / 'runs.csv').open() as f:
        for row in csv.DictReader(f):
            key = row['seed'], row['cc']
            stats = (path / ('-'.join(key) + '.qdisc')).read_text()
            dropped = int(re.search(r'dropped (\d+)', stats)[1])
            if dropped < previous or key in runs:
                sys.exit(f'{path} invalid counter or duplicate {key}')
            if row['valid'] == '1':
                log = (path / ('-'.join(key) + '.server')).read_text(errors='replace')
                counts = re.search(r'send_count:(\d+), lost_count:(\d+)', log)
                if not counts or not int(counts[1]):
                    sys.exit(f'{path} missing server counters for {key}')
                runs[key] = [float(row['Mbps']), int(row['srtt_us']) / 1000,
                             100 * int(row['lost']) / int(row['sent']),
                             int(row['retx']), float(row['cpu_s']), dropped - previous,
                             100 * int(counts[2]) / int(counts[1])]
            else:
                print(path, 'invalid', key)
            previous = dropped
    print(path, 'Mbps ms loss_pct retx CPU_s qdisc_drops server_loss_pct')
    groups = sorted({cc for _, cc in runs})
    for cc in groups:
        values = [v for (_, name), v in runs.items() if name == cc]
        print(cc, len(values), *(round(median(col), 4) for col in zip(*values)))
    pairs = [[b - a for a, b in zip(v, runs[seed, 'bbr3-delay'])]
             for (seed, cc), v in runs.items()
             if cc == 'bbr3' and (seed, 'bbr3-delay') in runs]
    print('paired median delta', len(pairs), *(round(median(c), 4) for c in zip(*pairs)))
    print('B lower', *(sum(x < 0 for x in c) for c in zip(*pairs)))
