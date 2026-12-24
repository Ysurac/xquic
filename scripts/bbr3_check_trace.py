"""Check paired BBRv3 ACK records from one MinRTT connection per endpoint."""
from collections import Counter
from pathlib import Path
import re
import sys

# draft-ietf-ccwg-bbr-07 §5.6.1, in hundredths
gains = [(277, 200), (50, 200), (90, 200), (100, 200),
         (100, 200), (125, 225), (100, 50)]


def fields(line):
    return {key: int(value) for key, value in re.findall(r'\|(\w+):(\d+)(?=\|)', line)}


def check(path):
    rounds = Counter()
    states = Counter()
    lost = Counter()
    pending = None
    scheduled = False
    with path.open(errors='replace') as log:
        for n, line in enumerate(log, 1):
            where = f'{path}:{n}'
            if '|wlb|' in line or '|xqc_wlb_scheduler_get_path|' in line:
                sys.exit(f'{where} unexpected WLB event')
            if '|xqc_minrtt_scheduler_get_path|best path:' in line:
                scheduled = True
            if '|bbr3_loss|' in line:
                event = fields(line)
                lost[event['path']] += event['size']
            if '|persistent_congestion|reset_rtt|' in line:
                reset = fields(line)
                if 'path' not in reset:
                    sys.exit(f'{where} reset missing path ID')
                rounds[reset['path']] = 0
            if '|bbr3|path:' in line:
                if pending is not None:
                    sys.exit(f'{where} missing control record')
                pending = fields(line)
            if pending is None or '|bbr on ack|' not in line:
                continue
            a, c = pending, fields(line)
            pending = None
            pid, mode = a['path'], a['state']
            if a['lost_total'] != lost[pid]:
                sys.exit(f'{where} inconsistent cumulative lost bytes on path {pid}')
            rounds[pid] += c['round_start']
            states[pid, mode] += 1
            hystart, resume = a.get('hystart', 0), a.get('resuming', 0)
            if (hystart and resume) or (mode and (hystart or resume)):
                sys.exit(f'{where} invalid STARTUP state')
            expected = (200, 200) if hystart else (125, 125) if resume else gains[mode]
            if c['mode'] != mode or (a['pg'], a['cg']) != expected:
                sys.exit(f'{where} inconsistent state/gains')
            if rounds[pid] != a['round']:
                sys.exit(f'{where} inconsistent round counter on path {pid}')
            bw = min(a['max_bw'], a['short_bw'])
            if c['bw'] != bw or not c['pacing_rate'] or not c['cwnd']:
                sys.exit(f'{where} invalid control output')
            if hystart:
                target = max(1, min(2**32-1, 2000000 * a['prior_window'] // a['min_us']))
                if c['pacing_rate'] != target:
                    sys.exit(f'{where} invalid HyStart pacing, expected {target}')
                continue
            # Before full bandwidth the pacing rate may only increase.
            target = min(2**32-1, bw * a['pg'] * 99 // 10000)
            if c['pacing_rate'] < target or (target and c['full_bw_reached']
                                             and c['pacing_rate'] != target):
                sys.exit(f'{where} pacing {c["pacing_rate"]}, target {target}')
    if pending is not None or not states or not scheduled:
        sys.exit(f'{path} incomplete MinRTT trace')
    print(path, sum(states.values()), dict(states))


if len(sys.argv) == 1:
    sys.exit('pass the client and server debug logs')
for arg in sys.argv[1:]:
    check(Path(arg))
