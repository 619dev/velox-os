"""Validate complete guest evidence. Do not discard repeated or failing rounds."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import sys

src, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True,exist_ok=True)
log = (src/'serial.log').read_text(errors='replace')
boot = (src/'boot.log').read_text()
if any(x in log for x in ('QA FAIL','Kernel panic','EXT4-fs error','W1 engine failure','reason=ui-timeout','layout timed out')):
    raise ValueError('failed guest')
assert 'reboot: Power down' in log and 'VELOX_DATA:' in boot
assert log.count('QA PASS') == log.count('QA BEGIN') == 1
assert log.index('W2 handshake') < log.index('QA BEGIN') < log.index('QA PASS') < log.rindex('N6 input focused')
assert len(set(re.findall(r'desktop\[(\d+)\]: desktop page=',log))) == 1
assert log.count('W2 handshake')==log.count('T2 launch id=3 ')==1
note, = re.findall(r'T2 launch id=3 epoch=\d+ uid=61008 pid=(\d+)',log)
assert f'taskd[{note}]: W2 handshake' in log
assert f'taskd[{note}]: W1 DOM verified' in log.split('QA PASS')[1]
assert 'utf16=2' in log.split('QA PASS')[1]
assert log.count('V42 event=stall ')==10
assert log.count('V42 event=degraded ')==10
assert 'event=draining' in log and 'event=stopped' in log
cases = re.findall(r'QA case=(\w+) round=(\d+) device=(\w+) elapsed_ms=(\d+) old=(\d+) new=(\d+) status=ok',log)
def when(token):
    stamps = [float(t) for t, event in re.findall(r"\[\s*([0-9.]+)\] bash\[\d+\]: (QA [^\n]+)", log)
              if event.startswith(token)]
    assert len(stamps)==1, (token, stamps)
    return stamps[0]

waits=[]
expected=Counter()
for kind in ('reverse','missing','disconnect','consumer','crash','stall'):
    for i in range(1,11):
        expected[kind,str(i),'battery' if i%2 else 'sensor']+=1
for d in ('battery','sensor'):
    assert log.count(f'QA audit={d} peer=denied device=denied')==1
    assert log.count(f'velox-device@{d}.service: Start request repeated too quickly.')==5
    assert log.count(f'velox-device@{d}.service: Watchdog timeout')==5
    for i in range(1,6):
        assert log.count(f'QA limit={i} device={d} attempt=4 state=failed pid=0 result=')==1
        second=when(f'QA case=launch2 round={i} device={d} ')
        third=when(f'QA case=launch3 round={i} device={d} ')
        blocked=when(f'QA limit={i} device={d} ')
        restored=when(f'QA case=window round={i} device={d} ')
        assert second < third < blocked and blocked-second<60 and restored-blocked>=60
        waits.append((i,d,second,third,blocked,restored,round(restored-blocked,3)))
        for kind in ('launch2','launch3','window'):
            expected[kind,str(i),d]+=1
assert Counter(x[:3] for x in cases)==expected
for i in range(1,6):
    for device in ('battery','sensor'):
        history = {k:(a,b) for k,n,d,_,a,b in cases if n==str(i) and d==device}
        assert history['launch2'][1] == history['launch3'][0]
        assert history['launch3'][1] == history['window'][0]
        for event in ('launch2','launch3','window'):
            assert f"event=ready service={device} epoch={history[event][1]}" in log
for k,i,d,ms,a,b in cases:
    assert 0<int(ms)<=15000
    if k=='stall':
        assert int(ms)<=10000
    assert (a==b)==(k in ('consumer','disconnect'))
print('desktop and note stable, note PID',note)
for k in dict.fromkeys(x[0] for x in cases):
    values=[int(x[3]) for x in cases if x[0]==k]
    print(k,len(values),min(values),max(values))
with (dest/'windows.csv').open('w') as f:
    print("round,device,second_s,third_s,blocked_s,restored_s,blocked_to_read_s",file=f)
    for row in waits: print(','.join(map(str,row)),file=f)
with (dest/'rounds.csv').open('w') as f:
    print('case,round,device,elapsed_ms,old_epoch,new_epoch',file=f)
    for row in cases: print(','.join(row),file=f)
with (dest/'guest.txt').open('w') as f:
    for name in ['boot.log','serial.log','host.log','before.png','after.png']:
        print(sha256((src/name).read_bytes()).hexdigest(),name,file=f)
    for line in log.splitlines():
        if re.search(r'QA (?:BEGIN|PASS|case=|limit=|audit=)|V42 event=|[Ww]atchdog timeout|Start request repeated too quickly|marker: No such file|W2 handshake|T2 launch id=3 |N6 input focused|reboot: Power down|desktop keyboard focus acquired',line):
            print(re.sub(r'\x1b\[[0-9;:]*m','',line).strip(),file=f)
