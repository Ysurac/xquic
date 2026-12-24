"""Run the unmodified picoquicdemo perf transaction within bbr_netns.sh."""
import csv
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time

from bbr_netns_counters import counters

build, out = (Path(x).resolve() for x in sys.argv[1:])
out.mkdir()
peer = ['nsenter','-t',os.environ['XQC_PEER_PID'],'-n']
mp = os.environ['MP'] == '1'
size = int(os.getenv('SIZE','20971520'))
block = int(os.getenv('FIRST_BLOCK','0'))
certs = Path(os.environ['PICO_CERTS']).resolve()
notes = build/'CMakeFiles/picoquic-core.dir/picoquic/bbr.c.gcno'


def snapshot(file):
    with file.open('w') as f:
        for ns in ([],peer):
            sp.run(ns+['tc','-s','qdisc','show'],stdout=f,check=True)
            sp.run(ns+['cat','/proc/net/snmp'],stdout=f,check=True)
    return counters(file)


def coverage(folder, dest):
    data, = folder.rglob('bbr.c.gcda')
    shutil.copyfile(notes,data.with_suffix('.gcno'))
    text = sp.check_output(['gcov','-t',data],text=True)
    dest.write_text(text)
    def count(statement):
        match, = [x.split(':')[0].strip().rstrip('*') for x in text.splitlines()
                  if x.split(':',2)[-1].strip()==statement]
        return 0 if match=='#####' else int(match)
    return (count('BBRCheckStartupDone(bbr_state, path_x, rs);'),
            count('bbr_state->exp_flags.do_rapid_start = 0;'),
            count('BBRPickProbeWaitEarly(bbr_state);'))


def run(cc,tmp):
    args = [build/'picoquicdemo','-0','-G','bbr']
    if cc=='no-rapid':
        args += ['-H','R']
    alt = []
    if mp:
        args += ['-M']
        alt = ['-A','10.2.0.1/'+str(socket.if_nametoindex('c2'))]
    server = peer+args+['-1','-p','8443','-c',certs/'cert.pem','-k',certs/'key.pem']
    client = ['timeout','300',*args,*alt,'-a','perf','-n','test.example.com',
              '10.99.0.1','8443',f'=b1:{size}:{size};']
    (out/(cc+'.args')).write_text(str(server)+'\n'+str(client))
    before = snapshot(out/(cc+'.before'))
    with (out/(cc+'.server')).open('w') as f:
        proc = sp.Popen(server,cwd=tmp,env=dict(os.environ,GCOV_PREFIX=str(tmp/'s')),
                        stdout=f,stderr=sp.STDOUT)
        try:
            time.sleep(.15)
            c = sp.run(client,cwd=tmp,env=dict(os.environ,GCOV_PREFIX=str(tmp/'c')),
                       stdout=sp.PIPE,stderr=sp.STDOUT,text=True,errors='replace')
            (out/(cc+'.client')).write_text(c.stdout)
            try:
                proc.wait(timeout=10)
            except sp.TimeoutExpired:
                # Keep a failed transaction in the block even if the peer stays up.
                proc.kill()
                proc.wait()
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
    after = snapshot(out/(cc+'.after'))
    delta = {k:after[k]-v for k,v in before.items()}
    assert min(delta.values())>=0
    row = dict(block=block,cc=cc,client_rc=c.returncode,server_rc=proc.returncode)
    for side in ('c','s'):
        calls,disabled,rapid = (0,0,0)
        if not (c.returncode or proc.returncode) and any((tmp/side).rglob("bbr.c.gcda")):
            calls,disabled,rapid = coverage(tmp/side,out/(cc+'.'+side+'.coverage'))
        row.update({side+'acks':calls,side+'disabled':disabled,side+'rapid':rapid})
    row.update(Connection_duration_sec=None,Nb_transactions=None,Upload_bytes=None,Download_bytes=None)
    for k,v in re.findall(r'^(Connection_duration_sec|Nb_transactions|Upload_bytes|Download_bytes): ([0-9.]+)',c.stdout,re.M):
        row[k] = float(v)
    paths = dict(re.findall(r'Path\[(\d+)\], packets sent: (\d+)',c.stdout))
    row['path1_packets'] = int(paths.get('1','0'))
    row['valid'] = int(not c.returncode and not proc.returncode and
        row.get('Nb_transactions')==1 and row.get('Upload_bytes')==size and
        row.get('Download_bytes')==size and (row['Connection_duration_sec'] or 0)>0 and
        all(row[k+'acks'] and bool(row[k+'disabled'])==(cc=='no-rapid') and
            (cc!='no-rapid' or not row[k+'rapid']) for k in ('c','s')) and
        (not mp or (row['path1_packets'] > 0 and int(paths.get('0','0')) > 0)))
    row['Mbps'] = size*8e-6/row['Connection_duration_sec'] if row['valid'] else ''
    row['drops'] = sum(v for k,v in delta.items() if k.endswith('drops'))
    return {**row,**delta}


with (out/'runs.csv').open('w') as f:
    for i,cc in enumerate(('default','no-rapid')[::1 if block%2==0 else -1]):
        with tempfile.TemporaryDirectory() as tmp:
            row = run(cc,Path(tmp))
        if not i:
            writer = csv.DictWriter(f,fieldnames=row.keys())
            writer.writeheader()
        writer.writerow(row)
        f.flush()
