"""Compare sender models from the separate TRACE runs, one row per path and side."""
import csv
from itertools import groupby
from pathlib import Path
import re
from statistics import median
import sys

phases = ('startup', 'drain', 'down', 'cruise', 'refill', 'up', 'rtt', 'pre_up')
cycle = ('up', 'down', 'cruise', 'refill', 'pre_up')
inf = 2**32-1


def events(log, cc):
    paths = {}
    compensation = None
    with log.open() as f:
        for line in f:
            if '|cwnd_for_rttvar:' in line:
                compensation = int(line.split('|cwnd_for_rttvar:')[1].split('|')[0])
            if '|bbr2_model|' not in line and '|bbr3|path:' not in line:
                continue
            b2 = '|bbr2_model|' in line
            assert b2 == (cc in ('bbr2+', 'B'))
            r = {k:int(v) for k,v in re.findall(r'\|(\w+):(\d+)(?=\|)',line)}
            state = r['state']
            if b2:
                r['phase'] = cycle[r['cycle']] if state == 2 else ('startup','drain',None,'rtt')[state]
            else:
                r['phase'] = phases[state]
            r['comp'] = compensation
            compensation = None
            r['effective'] = min(r['max_bw'],r['short_bw'])
            paths.setdefault(r['path'], []).append(r)
    if not paths:
        raise ValueError(f'no model samples in {log}')
    return paths


def analyze(rows, meta, changes):
    start = rows[0]['time']
    assert all(a['time'] <= b['time'] for a,b in zip(rows, rows[1:]))
    spans = []
    for phase, group in groupby(rows, key=lambda x:x['phase']):
        first = next(group)
        spans.append(first)
        changes.writerow([*meta.values(), first['time']-start, phase,
                          *[first[k] for k in columns]])
    up = [b['time']-a['time'] for a,b in zip(spans, spans[1:]) if a['phase']=='up']
    exit_row = next((r for r in spans if r['phase']!='startup'), None)
    # Use the central 80% of ACKed bytes to exclude handshake and idle tails.
    total = sum(x['acked'] for x in rows)
    middle = []
    pos = 0
    for x in rows:
        if total <= 10*pos+x['acked']*5 <= 9*total:
            middle.append(x)
        pos += x['acked']
    if not middle or total == 0:
        raise ValueError(f'empty transfer {meta}')
    result = dict(meta, samples=len(rows), acked_bytes=total,
                  startup_ms=(exit_row['time']-start)/1000 if exit_row else None,
                  exit_plateau=exit_row.get('plateau') if exit_row else None,
                  exit_max_Mbps=exit_row['max_bw']*8e-6 if exit_row else None,
                  up_completed=len(up), up_ms=median(up)/1000 if up else None,
                  zero_interval=sum(x['interval']==0 for x in rows))
    for k in columns:
        values = [x[k] for x in middle if x[k] is not None]
        result[k] = median(values) if values else None
    for k in ('long','short','short_bw'):
        result[k+'_finite_pct'] = 100*sum(x[k]<inf for x in middle)/len(middle)
    result['limited_pct'] = 100*sum(bool(x['limited']) for x in middle)/len(middle)
    result['near_window_pct'] = 100*sum(x['flight']>=.9*x['window'] for x in middle)/len(middle)
    return result


columns = 'rate max_bw effective short_bw flight window long short min_us pace comp'.split()
root = Path(sys.argv[1])
with (root/'trials.csv').open() as f:
    runs = list(csv.DictReader(f))
results = []
with (root/'transitions.csv').open('w', newline='') as f:
    changes = csv.writer(f)
    changes.writerow(['profile','block','cc','side','path','elapsed_us','phase',*columns])
    for r in runs:
        if r['strict'] != '1':
            sys.exit(f"invalid trace {r['profile']} {r['block']} {r['cc']}")
        folder = root/r['profile']/r['block']
        for side in ('clog','slog'):
            log = folder/f"{r['block']}-{r['cc']}.{side}"
            paths = events(log,r['cc'])
            assert set(paths) == ({0,1} if r['B_ms'] else {0})
            for pid, rows in sorted(paths.items()):
                meta = dict(profile=r['profile'],block=r['block'],cc=r['cc'],side=side,path=pid)
                results.append(analyze(rows,meta,changes))
with (root/'models.csv').open('w', newline='') as f:
    writer = csv.DictWriter(f,fieldnames=results[0].keys())
    writer.writeheader()
    writer.writerows(results)

# Fixed block and path for illustration. All blocks and paths are in models.csv.
import matplotlib.pyplot as plt

controllers = list(dict.fromkeys(r['cc'] for r in runs))
for name in sorted({r['profile'] for r in runs}):
    fig, axes = plt.subplots(len(controllers), 3, figsize=(14, 2*len(controllers)),
                             sharey='col', squeeze=False)
    for cc, (rate, window, mode) in zip(controllers, axes):
        samples = events(root/name/'0'/f'0-{cc}.clog',cc)[0]
        t = [(x['time']-samples[0]['time'])/1e6 for x in samples]
        rate.set_ylabel('BBR2' if cc=='B' else cc)
        for k in ('rate','max_bw','effective'):
            rate.plot(t,[x[k]*8e-6 for x in samples],lw=1,ls='--' if k=='effective' else '-',label=k)
        for k in ('flight','window','long','short'):
            window.plot(t,[x[k]/1000 if x[k]<inf else float('nan') for x in samples],lw=1,label=k)
        mode.step(t,[phases.index(x['phase']) for x in samples],where='post')
        mode.set_yticks(range(len(phases)),phases,fontsize=8)
    axes[0,0].set_title('Delivery and bandwidth (Mbps)')
    axes[0,1].set_title('Flight and bounds (kB)')
    axes[0,2].set_title('Controller state')
    for ax in axes[0,:2]:
        ax.legend(fontsize=8,ncol=2)
    fig.supxlabel('Seconds since first model update on client path A')
    fig.suptitle(f'{root.name} / {name} / block 0')
    fig.tight_layout()
    fig.savefig(root/name/'model.png',dpi=120)
    plt.close(fig)
