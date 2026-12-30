"""Summarize Rapid experiments. Each argument is a fresh matrix output root."""
import ast
import csv
from pathlib import Path
from statistics import median
import sys

from bbr_extensions_report import hits, execution_counts
from bbr_netns_report import extract


def write(file, rows):
    with file.open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)


def read_block(path, pico, arms):
    with (path/'runs.csv').open() as f:
        runs = list(csv.DictReader(f))
    if pico:
        assert [x['cc'] for x in runs] == ['default','no-rapid'][::1 if int(path.name)%2==0 else -1]
        for x in runs:
            assert int(x['block']) == int(path.name)
            if x['valid']=='1':
                assert x['cc']=='default' or not (int(x['crapid']) or int(x['srapid']))
            yield x
        return
    verified = {x['cc']:x for x in extract(path)}
    i = int(path.name) % len(arms)
    assert [x['cc'] for x in runs] == arms[i:]+arms[:i]
    for x in runs:
        cc = x['cc']
        assert x['seed']==path.name
        result = dict(cc=cc,block=path.name,valid=x['valid'])
        if cc in verified:
            result.update(verified[cc])
            assert int(x['valid']) == result['strict']
            data = (path/(path.name+'-'+cc+'.coverage')).read_text()
            result['crapid'] = hits(execution_counts(data,path/'controller.c'),
                                    'b->wait = b->min_rtt + xqc_random() % (span + 1);')
            assert cc.endswith('-rapid') or not result['crapid']
        yield result


for arg in sys.argv[1:]:
    root = Path(arg)
    line, = [s for s in (root/'manifest').read_text().splitlines()
             if s.startswith(('default no-rapid ', 'bbr2+ bbr3 bbr3-rapid '))]
    pico = line.startswith('default ')
    config, profiles = line.split(' [',1)
    arms = config.split()[:-2]
    count = int(config.split()[-1])
    expected = {root/name/str(i)/'runs.csv' for name in ast.literal_eval('['+profiles)
                for i in range(count)}
    actual = set(root.glob('*/*/runs.csv'))
    if actual != expected:
        sys.exit(f'unexpected or missing blocks: {actual ^ expected}')
    rows, stats, effects = [], [], []
    for folder in sorted(root.iterdir()):
        blocks = sorted(folder.glob('*/runs.csv'))
        if not blocks:
            continue
        groups = {}
        for file in blocks:
            for x in read_block(file.parent,pico,arms):
                rows.append(dict(profile=folder.name,**x))
                g = groups.setdefault(x['cc'],{})
                if x['valid']=='1':
                    g[int(x['block'])] = x
        for cc,g in groups.items():
            s = dict(profile=folder.name,cc=cc,attempts=len(blocks),completed=len(g))
            for k in ('Mbps','drops','crapid','srapid','client_loss','server_loss','A_ms','B_ms','cpu_s'):
                values = [float(x[k]) for x in g.values() if x.get(k) is not None]
                if values:
                    s[k],s[k+'_min'],s[k+'_max'] = median(values),min(values),max(values)
            stats.append(s)
        pairs = [('no-rapid','default')] if pico else [
            ('bbr3','bbr3-rapid'),('bbr3-delay','bbr3-delay-rapid')]
        for base,arm in pairs:
            a,b = groups[base],groups[arm]
            pct = []
            for i in sorted(a.keys() & b.keys()):
                diff = 100*(float(b[i]['Mbps'])/float(a[i]['Mbps'])-1)
                pct.append(diff)
                effects.append(dict(profile=folder.name,block=i,base=base,arm=arm,pct=diff))
            if pct:
                print(root.name,folder.name,arm,round(median(pct),1),sum(x>0 for x in pct),'/',len(pct))
    write(root/'trials.csv', rows)
    write(root/'medians.csv', stats)
    write(root/'effects.csv', effects)
    print(root.name, len(rows), 'invalid', sum(x['valid']!='1' for x in rows))
