"""Account for both directions separately. Arguments are output directories."""
import csv
from pathlib import Path
import re
from statistics import median
import sys

from bbr_netns_counters import counters


def extract(path):
    single = 'MP=0 ' in (path/'env').read_text()
    with (path/'completion.csv').open() as f:
        completion = {(seed, cc): int(ok) for seed, cc, ok in csv.reader(f)}
    with (path/'runs.csv').open() as f:
        for row in csv.DictReader(f):
            key = row['seed'], row['cc']
            prefix = '-'.join(key)
            if not completion[key]:
                print('incomplete', path, prefix, file=sys.stderr)
                continue
            before = counters(path/(prefix+'.before'))
            after = counters(path/(prefix+'.after'))
            diff = {k: after[k]-v for k, v in before.items()}
            if min(diff.values()) < 0:
                raise ValueError(prefix)
            client = (path/(prefix+'.client')).read_text(errors='replace')
            server = (path/(prefix+'.server')).read_text(errors='replace')
            counts = re.search(r'send_count:(\d+), lost_count:(\d+)', server)
            state = 0 if single else 3
            info = re.search(rf'mp_state:{state}, .*stream_info:([^\n]+)', client)[1]
            paths = {pid: tuple(map(int, (tx, rx, srtt))) for pid, tx, rx, srtt in
                     re.findall(r'#(\d+)-\d+-\d+-(\d+)-(\d+)-(\d+)(?:-\d+)?(?=#|$)', info)}
            if not paths:
                raise ValueError(f'missing stream metrics {prefix}')
            a = paths.get('0', (0, 0, None))
            if single and set(paths) != {'0'}:
                raise ValueError(f'unexpected single-path stream {prefix}')
            b = paths.get('1', (0, 0, None))
            yield dict(block=int(key[0]), cc=key[1], strict=int(all(a[:2]) and (single or all(b[:2]))), original=int(row['valid']),
                       Mbps=int(row['bytes'])*8/int(row['us']),
                       client_loss=100*int(row['lost'])/int(row['sent']),
                       server_loss=100*int(counts[2])/int(counts[1]) if counts else None,
                       A_ms=None if a[2] is None else a[2]/1000, B_ms=None if b[2] is None else b[2]/1000,
                       B_tx_pct=100*b[0]/(a[0]+b[0]) if a[0]+b[0] else None,
                       B_rx_pct=100*b[1]/(a[1]+b[1]) if a[1]+b[1] else None,
                       retx=int(row['retx']), cpu_s=float(row['cpu_s']),
                       rss_KiB=int(row['rss_KiB']),
                       drops=sum(v for k, v in diff.items() if k.endswith('drops')), **diff)


if __name__ == '__main__':
    rows = [row for arg in sys.argv[1:] for row in extract(Path(arg))]
    index = {(r['block'], r['cc']): r for r in rows}
    if len(index) != len(rows):
        sys.exit('duplicate block, pass directories for one scenario at a time')
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    for cc in sorted({r['cc'] for r in rows}):
        group = [r for r in rows if r['cc'] == cc]
        print(cc, 'strict/completed', sum(r['strict'] for r in group), len(group), file=sys.stderr)
        for k in list(rows[0])[4:]:
            vals = [r[k] for r in group if r[k] is not None]
            if not vals:
                continue
            print(f'{k} {median(vals):.4f} [{min(vals):.4f}, {max(vals):.4f}]', file=sys.stderr)
    for ref in ('bbr2+', 'bbr3'):
        pairs = [(r, index[r['block'], ref]) for r in rows if r['cc'] == 'bbr3-delay'
                 and (r['block'], ref) in index]
        if pairs:
            print('delay minus', ref, 'median difference and lower count', file=sys.stderr)
            for k in ('Mbps', 'client_loss', 'server_loss', 'A_ms', 'B_ms', 'cpu_s', 'drops'):
                d = [a[k]-b[k] for a, b in pairs if None not in (a[k], b[k])]
                if not d:
                    continue
                print(f'{k} {median(d):.4f} {sum(x < 0 for x in d)}/{len(d)}', file=sys.stderr)
