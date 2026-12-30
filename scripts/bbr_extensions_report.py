"""Report queue, blackout and per-trial client branch evidence."""
import csv
from pathlib import Path
import re
from statistics import median
import sys

from bbr_netns_counters import counters


def hits(data, code):
    found = [value for line, value in data if line.strip() == code]
    if not found:
        raise ValueError('missing gcov marker '+code)
    return sum(found)


def execution_counts(report, source):
    # gcov reads the current file when printing. Use the matching build
    # snapshot if a different revision was being compiled concurrently.
    lines = source.read_text().splitlines()
    for count, number in re.findall(r'^\s*(\d+|#####)\*?:\s*(\d+):', report, re.M):
        yield lines[int(number)-1], 0 if count == '#####' else int(count)


def record(path, row):
    def read(ext):
        return (path/(row['seed']+'-'+row['cc']+'.'+ext)).read_text(errors='replace')
    stem = row['seed']+'-'+row['cc']
    a = counters(path/(stem+'.before'))
    b = counters(path/(stem+'.after'))
    coverage = read('coverage')
    source = path/'controller.c'
    if not source.exists():
        source = Path(__file__).resolve().parents[1]/'src/congestion_control/xqc_bbr3.c'
    c = list(execution_counts(coverage, source))
    counts = re.search(r'send_count:(\d+), lost_count:(\d+)', read('server'))
    result = dict(profile=path.name, cc=row['cc'], block=row['seed'],
                  Mbps=float(row['Mbps']), ms=int(row['us'])/1000,
                  A_ms=int(row['srtt_us'])/1000,
                  loss=100*int(row['lost'])/int(row['sent']),
                  server_loss=100*int(counts[2])/int(counts[1]), retx=int(row['retx']),
                  cpu_s=float(row['cpu_s']),
                  drops=sum(b[k]-a[k] for k in a if k.endswith('drops')),
                  rcv_errors=sum(b[k]-a[k] for k in a if k.endswith('RcvbufErrors')),
                  HyStart=hits(c,'b->hystart = 1;'), hold=hits(c,'b->gap = 1;'),
                  seed_saved=hits(c,'b->pto_stamp = now;'), resume=hits(c,'b->resuming = 1;'),
                  losses=hits(c,'b->lost += size;'), events=hits(c,'b->loss_events++;'),
                  startup_loss=hits(c,'b->undo = B3_STARTUP;'))
    if (path/(stem+'.gap')).exists():
        gap = read('gap')
        begin, end = map(float, gap.splitlines()[0].split())
        result['blocked_ms'] = (end-begin)*1000
        result['filter_drops'] = int(re.search(r'dropped (\d+)', gap)[1])
        if result['filter_drops'] == 0:
            raise ValueError('no reverse traffic during impairment')
        links = [(float(r['seconds']), int(r['tx_bytes'])) for r in
                 csv.DictReader(read('links').splitlines()) if r['dev']=='c1']
        # Window anchored to sampler launch. Queues delay the visible ACK gap.
        result['tx_window'] = (next(v for t,v in links if t >= 1.90) -
                               next(v for t,v in links if t >= 1.55))
        # First three successive 25 ms intervals above half of 20 Mbit/s.
        spans = [(t, (v-u)*8/(t-s)) for (s,u),(t,v) in zip(links, links[1:]) if t>=1.9]
        result['steady_ms'] = next((round((t-1.9)*1000, 2)
            for i,(t,_) in enumerate(spans) if i>=2 and
            all(rate>=10e6 for _,rate in spans[i-2:i+1])), '')
    return result


if __name__ == '__main__':
    for arg in sys.argv[1:]:
        path = Path(arg)
        with (path/'runs.csv').open() as f:
            rows = list(csv.DictReader(f))
        values = [record(path, row) for row in rows if row['valid']=='1']
        print(path.name, len(values), '/', len(rows))
        if not values:
            continue
        with (path/'metrics.csv').open('w') as f:
            writer = csv.DictWriter(f, fieldnames=values[0].keys())
            writer.writeheader()
            writer.writerows(values)
        with (path/'summary.txt').open('w') as f:
            for cc in sorted({r['cc'] for r in values}):
                g = [r for r in values if r['cc']==cc]
                print(cc, len(g), file=f)
                for k in list(g[0])[3:]:
                    v = [r[k] for r in g if r[k]!='']
                    if v:
                        print(f'{k} {median(v):.4f} [{min(v):.4f},{max(v):.4f}] nonzero={sum(x>0 for x in v)}/{len(v)}', file=f)
                print(cc, len(g), *(round(median(r[k] for r in g),3) for k in
                      ('Mbps','loss','server_loss','drops','cpu_s','HyStart','hold','resume','losses','events','startup_loss')))
