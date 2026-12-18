"""Offline verification, using guest timestamps for response measurements."""
import hashlib
import re
import sys
from pathlib import Path
from audit import audit, require

root=Path(sys.argv[1])
serial=(root/'serial.log').read_bytes()
s=serial.decode(errors='replace')
h=(root/'host.log').read_text()
require((root/'binaries.sha256').read_bytes()==(root.parent/'m7-a2-11/binaries.sha256').read_bytes(),"changed test build")
require('02-01 PASS clean shutdown' in h and 'reboot: Power down' in s,'shutdown')
require(not any(e in s for e in ('panicked','reason=protocol','reason=heartbeat-timeout','Out of memory:','reason=frame-timeout','reason=transition-timeout')),'diagnostic error')
require(audit(s)>=10,'02-A')
print('touch releases',h.count('touch end '),'rotation controls',h.count('panel f6 '))
prefix=r'\[\s*([\d.]+)\][^\n]*?'
faults=[]
for n,p in enumerate(s.split('M6 shield requested')[1:],1):
    locked=p.split('Shell frame Velox',1)[0]
    require('plane=locked' in locked,('missing lock',n))
    require(not any(t in locked for t in ('plane=app','M6 foreground','phase=Front','MT Counter down','M4 focus=counter','M6 preview')),('protection',n))
print('lock intervals checked',s.count('M6 shield requested'))
for interval in s.split('M6 shield requested')[:-1]:
    if 'M6 stalled' not in interval: continue
    block=interval.rsplit('M6 stalled',1)[1]
    action=re.search(prefix+r'M2 action=Home',block)
    if not action: continue
    shown=re.search(prefix+'M6 presented plane=shell',block[action.end():])
    if not shown: continue
    elapsed=float(shown[1])-float(action[1])
    if 'reason=ui-timeout' in block[:action.end()+shown.end()]: continue
    require(0<=elapsed<1,elapsed)
    faults.append(round(elapsed*1000,2))
print('02-B Home to shell ms',faults)
require(len(faults)>=3,'02-B')
print('serial SHA256',hashlib.sha256(serial).hexdigest())
print('host SHA256',hashlib.sha256(h.encode()).hexdigest())
before,after=s.rsplit('victim=0',1)
epoch=re.findall(r'T2 empty id=0 epoch=(\d+) reason=pressure',before)[-1]
require(f'id=0 epoch={epoch} ' in before and
        re.search(fr'id=0 epoch={epoch} seq=\d+ phase=Frozen',before),'eviction not frozen')
rev=re.findall(r'Draft saved=true rev=(\d+)',before)[-1]
require(f'Draft recovered rev={rev} selected=true' in after,'recovery')
new=re.search(r'M6 foreground slot=0 epoch=(\d+)',after)[1]
require(new!=epoch,'cold instance')
print('pressure recovery',epoch,'->',new,'revision',rev)
