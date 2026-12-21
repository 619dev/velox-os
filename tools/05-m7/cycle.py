import json, os, socket, subprocess, time
from pathlib import Path

def until(condition):
    for _ in range(2400):
        if proc.poll() is not None:
            raise RuntimeError("early exit")
        if condition():
            return
        time.sleep(.1)
    raise TimeoutError(log.read_text(errors='replace')[-500:])

def wait(marker):
    until(lambda: marker in log.read_bytes())

def qmp(name, **args):
    stream.write(json.dumps(dict(execute=name, arguments=args)).encode()+b'\n')
    while True:
        response=json.loads(stream.readline())
        if 'event' not in response:
            return response['return']

def key(k):
    qmp('send-key', keys=[dict(type='qcode', data=k)])
    time.sleep(.45)

run=subprocess.check_output
os.environ['VELOX_TEST_QMP']='1'
disk=Path('data.raw')
marker=Path('marker')
for n in range(1,43):
    mode='gtk' if n<=15 else 'none' if n<=30 else 'persistent'
    if n==42:
        mode='restore'
        run(['cp','--sparse=always','backup.raw','data.raw'])
    log=Path(f'/proof/{n}.log')
    if n<=31:
        disk.unlink(missing_ok=True)
    else:
        assert run(['debugfs','-R','cat /m7','data.raw'])==marker.read_bytes()
    print(n,mode,time.time(),flush=True)
    with log.open('wb') as output:
        proc=subprocess.Popen(['./start']+([] if mode=='gtk' else ['--headless']),stdout=output,stderr=subprocess.STDOUT)
    try:
        wait(b'desktop page=Locked')
        if mode=='gtk':
            win=run(['xdotool','search','--onlyvisible','--name','QEMU']).splitlines()[0]
            print(run(['xdotool','getwindowgeometry',win]),flush=True)
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(20)
            s.connect('control')
            stream=s.makefile('rwb',buffering=0)
            json.loads(stream.readline())
            qmp('qmp_capabilities')
            time.sleep(2)
            key('ret')
            wait(b'desktop page=Home')
            for _ in range(4):
                key('tab')
            key('ret')
            wait(b'desktop page=System')
            time.sleep(2)
            qmp('system_powerdown')
        assert proc.wait(timeout=150)==0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    raw=log.read_bytes()
    assert b'reboot: Power down' in raw
    for err in (b'Kernel panic',b'Scheduled restart job',b'layout timed out',b'EXT4-fs error',b'missing portrait mode',b'reason=ui-timeout'):
        assert err not in raw,err
    run(['e2fsck','-fn','data.raw'])
    if n>31:
        assert run(['debugfs','-R','cat /m7','data.raw'])==marker.read_bytes()
    if 31<=n<41:
        marker.write_text(f'pass {n}\n')
        if n>31:
            run(['debugfs','-w','-R','rm /m7','data.raw'])
        run(['debugfs','-w','-R','write marker /m7','data.raw'])
    if n==40:
        run(['cp','--sparse=always','data.raw','backup.raw'])
    print('PASS',n,mode,flush=True)
