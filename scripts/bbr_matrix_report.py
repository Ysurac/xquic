"""Summarize complete blocks, preserving failures in the raw CSV."""
import ast
import csv
from pathlib import Path
from statistics import median
import sys

from bbr_extensions_report import execution_counts, hits
from bbr_netns_report import extract

root = Path(sys.argv[1])
line = next(x for x in (root/'manifest').read_text().splitlines() if x.startswith('bbr'))
fields, names = line.split(' [')
profiles = ast.literal_eval('['+names)
*controllers, workers, blocks = fields.split()
markers = dict(hystart='b->hystart = 1;', hold='b->gap = 1;', saved='b->pto_stamp = now;',
               resume='b->resuming = 1;', losses='b->lost += size;', events='b->loss_events++;',
               startup_loss='b->undo = B3_STARTUP;')


def save(name, rows, columns=()):
    with (root/name).open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=columns or list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)


rows, failures, summary, pairs = [], [], [], []
for name in profiles:
    groups = {cc: {} for cc in controllers}
    for i in range(int(blocks)):
        path = root/name/str(i)
        with (path/'status.csv').open() as f:
            status = list(csv.reader(f))
        n = i % len(controllers)
        if [(b, cc) for b, cc, rc in status] != [(str(i), x) for x in controllers[n:]+controllers[:n]]:
            sys.exit(f'incomplete or misordered block {path}')
        done = {r['cc']: r for r in extract(path)}
        for b, cc, rc in status:
            meta = dict(profile=name, block=i, cc=cc, rc=int(rc), completed=int(cc in done))
            if cc not in done:
                failures.append(meta)
                continue
            r = done[cc]
            assert r['block'] == i and not int(rc) and r['strict'] == r['original']
            data = list(execution_counts((path/f'{b}-{cc}.coverage').read_text(), path/'controller.c'))
            r.update({k: hits(data, v) for k, v in markers.items()})
            # Count entries via the executable line preceding each debug log.
            for phase in ('startup', 'up'):
                marker = f'|bbr3_delay|{phase}|'
                lines = (path/'controller.c').read_text().splitlines()
                loc, = [j for j, line in enumerate(lines) if marker in line]
                assert 'xqc_log(' in lines[loc-1]
                report = (path/f'{b}-{cc}.coverage').read_text()
                count, = [x.split(':')[0].strip().rstrip('*') for x in report.splitlines()
                          if x.split(':', 2)[1].strip() == str(loc)]
                r['delay_'+phase] = 0 if count == '#####' else int(count)
            groups[cc][i] = r
            rows.append({**meta, **r})
    for cc, group in groups.items():
        s = dict(profile=name, cc=cc, completed=len(group), strict=sum(r['strict'] for r in group.values()))
        if group:
            for key in list(next(iter(group.values())))[4:]:
                values = [x[key] for x in group.values() if x[key] is not None]
                if key == "server_loss":
                    s["server_n"] = len(values)
                if not values:
                    s[key] = s[key+"_min"] = s[key+"_max"] = None
                    continue
                s[key], s[key+'_min'], s[key+'_max'] = median(values), min(values), max(values)
        summary.append(s)
        for ref in ('bbr2+', 'bbr3-delay'):
            if ref not in groups or ref == cc:
                continue
            for i in group.keys() & groups[ref].keys():
                a, b = group[i], groups[ref][i]
                pairs.append(dict(profile=name, block=i, cc=cc, ref=ref,
                                  pct=100*(a['Mbps']/b['Mbps']-1),
                                  **{k:a[k]-b[k] if None not in (a[k], b[k]) else None for k in ('Mbps','client_loss','server_loss',
                                                          'A_ms','B_ms','cpu_s','drops')}))
    print(name, *(round(r.get('Mbps',0),2) for r in summary[-len(controllers):]))
save('trials.csv', rows+failures)
save('medians.csv', summary)
save('paired.csv', pairs, 'profile block cc ref pct Mbps client_loss server_loss A_ms B_ms cpu_s drops'.split())
print('completed',len(rows),'strict',sum(r['strict'] for r in rows),'failed',len(failures))
