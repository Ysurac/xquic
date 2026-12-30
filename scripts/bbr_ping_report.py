"""Compare ICMP replies received 0.5–4.0 seconds into the fast scenario."""
import csv
from math import ceil
from pathlib import Path
import re
from statistics import median
import sys

writer = csv.writer(sys.stdout)
writer.writerow(['block', 'cc', 'dev', 'replies', 'p50_ms', 'p95_ms', 'p99_ms'])
groups = {}
for arg in sys.argv[1:]:
    path = Path(arg)
    with (path/'runs.csv').open() as f:
        for row in csv.DictReader(f):
            if row['valid'] != '1' or int(row['us']) < 4000000:
                sys.exit(f'check active transfer window {arg} {row}')
            prefix = row['seed']+'-'+row['cc']
            start = float((path/(prefix+'.start')).read_text())
            for dev in ('c1', 'c2'):
                data = (path/(prefix+'.'+dev+'.ping')).read_text()
                values = sorted(float(ms) for t, ms in re.findall(
                    r'\[([\d.]+)\].*?time=([\d.]+) ms', data)
                    if .5 <= float(t)-start < 4)
                if not values:
                    sys.exit(f'no replies {arg} {prefix} {dev}')
                quantiles = [values[ceil(len(values)*q)-1] for q in (.50, .95, .99)]
                writer.writerow([row['seed'], row['cc'], dev, len(values), *quantiles])
                groups.setdefault((dev, row['cc']), []).append(quantiles)
for key, values in sorted(groups.items()):
    print(key, len(values), *map(median, zip(*values)), file=sys.stderr)
