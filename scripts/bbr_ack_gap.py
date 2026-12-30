"""Block reverse traffic on isolated server veth s1 during the upload."""
from pathlib import Path
import subprocess as sp
import sys
import time

duration = float(sys.argv[2])
if not 0 < duration <= 2 or {line.split(':')[0].strip() for line in
        Path('/proc/net/dev').read_text().splitlines()[2:]} != {'lo', 's1', 's2'}:
    sys.exit('requires bbr_netns.sh server namespace and a gap <= 2 s')
time.sleep(1.45)
sp.run('tc qdisc add dev s1 clsact'.split(), check=True)
try:
    sp.run('tc filter add dev s1 egress protocol ip matchall action drop'.split(), check=True)
    start = time.monotonic()
    time.sleep(duration)
    stats = sp.check_output('tc -s filter show dev s1 egress'.split(), text=True)
finally:
    sp.run('tc qdisc del dev s1 clsact'.split(), check=True)
Path(sys.argv[1]).write_text(f'{start} {time.monotonic()}\n'+stats)
