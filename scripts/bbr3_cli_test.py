# Copyright (c) 2026, mp0rta
"""Check test endpoint flags and H3 echo with BBR3 enabled and disabled."""
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

on, off = (Path(path).resolve() for path in sys.argv[1:])
presets = {
    'bbr3': '0', 'bbr3-delay': '100', 'bbr3-startup': '2000',
    'bbr3-up': '4000', 'bbr3-rapid': '8000', 'bbr3-delay-rapid': '8100',
    'bbr3-hystart': '300', 'bbr3-feedback': '500', 'bbr3-resume': '900',
    'bbr3-ranges': '1100', 'bbr3-all': '1f00',
}

def require(condition, detail):
    if not condition:
        raise SystemExit(str(detail))


def bound_port(server, path):
    deadline = time.monotonic() + 5
    with path.open(errors='replace') as log:
        while server.poll() is None and time.monotonic() < deadline:
            for line in log:
                match = re.fullmatch(r'bound UDP port ([0-9]+)\n', line)
                if match:
                    return match[1]
            time.sleep(.02)
    raise SystemExit(f'Server failed to bind: {path.read_text(errors="replace")}')


with tempfile.TemporaryDirectory() as tmp:
    os.environ['GCOV_PREFIX'] = tmp
    for side in ('test_client', 'test_server'):
        for build, names in ((on, ['bbr3-unknown', '3oops', 'Dinosaur', '3', 'D']), (off, presets)):
            for cc in names:
                r = sp.run([build/'tests'/side, '-c', cc], cwd=tmp,
                           capture_output=True, timeout=3)
                require(r.returncode == (255 if cc == 'bbr3' else 1), (side, cc, r))
                if cc != 'bbr3':
                    require(b'Unsupported BBR3 option' in r.stderr, r)

    for ext in ('key', 'crt'):
        name = 'server.' + ext
        (Path(tmp)/name).symlink_to(on/name)
    for cc, mask in presets.items():
        args = ['-a', '127.0.0.1', '-C', '-l', 'e', '-c', cc]
        path = Path(tmp)/'server.log'
        with path.open('w') as log:
            server = sp.Popen([on/'tests/test_server', '-e', *args, '-p', '0'],
                              cwd=tmp, stdout=log, stderr=sp.STDOUT)
            try:
                port = bound_port(server, path)
                c = sp.run([on/'tests/test_client', *args, '-1', '-E', '-t', '1',
                            '-s', '65536', '-p', port], cwd=tmp, timeout=8,
                           stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors='replace')
            finally:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except sp.TimeoutExpired:
                    server.kill()
                    server.wait()
        require(c.returncode == 0 and 'pass:1' in c.stdout
                and 'response_size:65536' in c.stdout, c.stdout)
        for output in (c.stdout, path.read_text(errors='replace')):
            require('congestion control flags: ' + mask in output.splitlines(), output)
        print(cc, mask, 'PASS')
