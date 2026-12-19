"""Verify the ordinary image separately from diagnostic fault injection."""
from pathlib import Path
from hashlib import sha256
import sys
import re

src,dest=map(Path,sys.argv[1:])
dest.mkdir(parents=True,exist_ok=True)
log=(src/'serial.log').read_text(errors='replace')
boot=(src/'boot.log').read_text()
assert 'VELOX_DATA:' in boot and 'reboot: Power down' in log
assert all(t in log for t in ('installed=false dev=false','desktop page=Locked','desktop page=Home'))
assert all(t not in log for t in ('event=ready','event=stall','Scheduled restart job','QA BEGIN','Kernel panic','EXT4-fs error'))
for d in ['battery','sensor']:
    for state in ['starting','degraded']:
        assert log.count(f'event={state} service={d} ')==1
with (dest/'ordinary.txt').open('w') as f:
    for name in ['serial.log','host.log','boot.log','home.png']:
        print(sha256((src/name).read_bytes()).hexdigest(),name,file=f)
    for line in log.splitlines():
        if re.search('V42 event=|desktop page=|installed=false dev=false|reboot: Power down',line):
            print(line.strip(),file=f)
    print(boot.splitlines()[-1],file=f)
