"""Run one isolated namespace pair per block on disjoint CPU sets."""
import concurrent.futures
import hashlib
import os
from pathlib import Path
import queue
import subprocess as sp
import sys
import time

here = Path(__file__).resolve().parent
build, root = [Path(x).resolve() for x in sys.argv[1:3]]
names = [line.split('|')[0] for line in (here/'bbr_matrix.txt').read_text().splitlines()]
jobs = sys.argv[3:] or names
if not set(jobs) <= set(names) or len(set(jobs)) != len(jobs):
    sys.exit('unknown or duplicate profile')
controllers = 'bbr2+ bbr3 bbr3-delay bbr3-hystart bbr3-all'
paths = os.getenv('JITTER_PATHS')
trace = paths and os.getenv('TRACE') == '1'
if paths is not None:
    if paths not in ('1', '2'):
        sys.exit('JITTER_PATHS must be 1 or 2')
    controllers = 'bbr2+ bbr3 bbr3-startup bbr3-up bbr3-delay'
    if os.getenv('RAPID') == '1':
        controllers = 'bbr2+ bbr3 bbr3-rapid bbr3-delay bbr3-delay-rapid'
    if trace:
        controllers += ' B'  # BBR2 without either plus flag
pico = os.getenv('PICOQUIC') == '1'
if pico:
    if not paths or trace or not os.getenv('PICO_CERTS'):
        sys.exit('set JITTER_PATHS and PICO_CERTS, unset TRACE')
    controllers = 'default no-rapid'
cpus = queue.Queue()
available = os.sched_getaffinity(0)
groups = {}
for cpu in sorted(available):
    topology = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list')
    groups.setdefault(topology.read_text().strip(), []).append(str(cpu))
for selected in groups.values():
    cpus.put(','.join(selected))
workers = min(cpus.qsize(), int(os.getenv('JOBS', '8')))
blocks = int(os.getenv('BLOCKS', '5'))
if min(blocks, workers) < 1:
    sys.exit('positive JOBS and BLOCKS required')
root.mkdir(parents=True)
with (root/'manifest').open('w') as f:
    print(controllers, workers, blocks, jobs, file=f)
    print('PROBE_RTT', os.getenv('PROBE_RTT', '0'), file=f)
    for args in ['git rev-parse HEAD', 'git status --short', 'tc -V', 'uname -a', 'lscpu']:
        sp.run(args.split(), stdout=f, check=True)
    files = [build/'picoquicdemo'] if pico else [build/'tests/test_client', build/'tests/test_server']
    print('paths', paths or 2, file=f)
    for file in [*files, here/'bbr_matrix.txt']:
        print(hashlib.sha256(file.read_bytes()).hexdigest(), file, file=f)


def run(job):
    name, block = job
    affinity = cpus.get()
    dest = root/name/str(block)
    dest.parent.mkdir(exist_ok=True)
    env = dict(os.environ, FIRST_BLOCK=str(block), REPEATS='1', SIZE=os.getenv('TRACE_SIZE', '6291456') if trace else '20971520',
               CC_LIST=controllers, CC_COVERAGE='1', MP='0' if paths == '1' else '1', TRANSFER_TIMEOUT='300',
               GCOV_PREFIX=str(root/'cov'/affinity))
    env.pop('ACK_GAP', None)
    if not paths:
        env.pop('TRACE', None)
    try:
        start = time.monotonic()
        with dest.with_suffix('.log').open('w') as log:
            print(time.time(), affinity, name, block, file=log, flush=True)
            result = sp.run(['taskset','-c',affinity,'unshare','-Urn','bash',
                             here/'bbr_netns.sh',build,dest,'--profile',name],
                            stdout=log, stderr=sp.STDOUT, env=env)
        print(name, block, affinity, result.returncode, round(time.monotonic()-start), flush=True)
        return result.returncode
    finally:
        cpus.put(affinity)


# Start expensive workloads early and rotate CC order in each profile.
priority = ['congested','jit_20','lte_geo','dual_lte','lte_starlink','rtt_320']
order = [x for x in priority if x in jobs] + [x for x in jobs if x not in priority]
with concurrent.futures.ThreadPoolExecutor(workers) as pool:
    status = list(pool.map(run, [(x,i) for i in range(blocks) for x in order]))
sys.exit(int(any(status)))
