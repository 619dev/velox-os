"""Export allowlisted guest events. Never package raw host directories."""
import hashlib
import json
import re
from pathlib import Path

base = Path('out/04m7')
dest = Path('docs/04-m7')
dest.mkdir(exist_ok=True)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(name, rows):
    (dest/name).write_text(''.join(row+'\n' for row in rows))


for f in ['components.sha256', 'packages.txt']:
    assert (base/'a'/f).read_bytes() == (base/'b'/f).read_bytes()
    (dest/f).write_bytes((base/'a'/f).read_bytes())
for variant in ['a','b','lab']:
    d = base/variant
    sums = (d/'SHA256SUMS').read_text().splitlines()
    assert sums[:2] == (base/'a/SHA256SUMS').read_text().splitlines()[:2]
    tests = re.findall(r'test result: ok\. (\d+) passed; 0 failed', (d/'log').read_text())
    assert tests
    record(variant+'.txt',sums+[f'tests={sum(map(int,tests))}',digest(d/'log')+'  build.log',
        digest(d/'components.sha256')+'  components.sha256',digest(d/'packages.txt')+'  packages.txt'])
(dest/'lab.sha256').write_bytes((base/'lab/components.sha256').read_bytes())
(dest/'fs.txt').write_bytes((base/'fs.txt').read_bytes())
front = (base/'frontend-a/frontend.sha256').read_bytes()
assert front == (base/'frontend-b/frontend.sha256').read_bytes()
(dest/'frontend.sha256').write_bytes(front)
sdk = [json.loads(x) for x in (base/'sdk.log').read_text().splitlines() if "verify" in x and x.startswith('{"code":"OK"')]
assert len(sdk)>=7 and all(x['stage']=='verify' for x in sdk)
record('sdk.txt',[json.dumps(x) for x in sdk])
report = (base/'cycles/report').read_text()
rows=['boot,mode,width,height,lock_s,home_s,settings_s,poweroff_s,volume_index,serial_sha256']
volumes=[]
windows=re.findall(r'Geometry: (\d+)x(\d+)', report)
assert len(windows)==15
for n in range(1,42):
    mode='gtk' if n<=15 else 'none' if n<=30 else 'persistent'
    assert f'PASS {n} {mode}\n' in report
    path=base/f'cycles/{n}.log'
    serial=path.read_text(errors='replace')
    assert not re.search(r'Kernel panic|Scheduled restart job|layout timed out|EXT4-fs error|missing portrait mode|reason=ui-timeout|Out of memory:|Failed to start .*Velox',serial)
    for service in ['battery','sensor']:
        for event in ['starting','stopped']:
            assert serial.count(f'V42 event={event} service={service}')==1
    volume,=re.findall(r'V4 ready volume=(\S+) seq=0 apps=0',serial)
    if n<=31:
        assert volume not in volumes
        volumes.append(volume)
    assert volume==volumes[-1]
    times=[re.search(r'\[\s*([0-9.]+)\].*'+token,serial)[1] for token in
        ['desktop page=Locked','desktop page=Home','desktop page=System','reboot: Power down']]
    assert list(map(float,times))==sorted(map(float,times))
    w,h=windows[n-1] if n<=15 else ('','')
    rows.append(','.join([str(n),mode,w,h,*times,str(len(volumes)),digest(path)]))
record('cycles.csv',rows)
for name in ['notes/write','notes/read','devices/1']:
    path=base/name
    batch=(base/(name+'.log') if name.startswith('notes') else base/'devices/batch.log').read_text()
    assert 'PASS '+('devices 1' if name=='devices/1' else path.name) in batch
    serial=path/'serial.log'
    assert 'reboot: Power down' in serial.read_text(errors='replace')
    host=(path/'host.log').read_text()
    assert ('HAL UI PASS' if name=='devices/1' else 'utf16=2') in host
    record(name.replace('/','-')+'.txt',[digest(serial)+'  serial.log',host.strip()])
