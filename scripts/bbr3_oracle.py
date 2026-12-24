"""Closed-form draft-07 oracle for a constant delivery train and false loss."""
import subprocess
import sys

# One 12kB flight delivered per 10 ms. Limited round 2 is ignored.
# Round 5 reaches plateau, round 6 declares 987 B lost, 7 undoes it.
inf = 2**32 - 1
out = subprocess.check_output([sys.argv[1], 'xqc_test_bbr3_trace'], text=True)
rows = [line.split()[1:] for line in out.splitlines() if line.startswith('B3TRACE ')]
if len(rows) != 7:
    sys.exit(f'expected 7 events, found {len(rows)}')
for r, row in enumerate(rows, 1):
    drain = r >= 5
    # §§5.5.9, 5.6.4 2 BDP + one ACK burst. Before plateau stop
    # growing at the target. 70% short term cap applies only on loss.
    expected = [int(drain), r, int(r == 2), 1200000, 1200000 if r == 6 else inf,
                10000, 12000, inf, 25200 if r == 6 else inf, 50 if drain else 277,
                200, 594000 if drain else 33240000,
                25200 if r == 6 else min(36000, (r+1)*12000)]
    if list(map(int, row)) != expected:
        sys.exit(f'first mismatch ACK {r}, expected {expected}, got {row}')
print('7 ACK snapshots match exactly')
