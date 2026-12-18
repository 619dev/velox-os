"""Monotonic host timings. Do not mix with guest kernel timestamps."""
import math,re,statistics,sys
from pathlib import Path
root=Path(sys.argv[1])
batch=(root/"batch.log").read_text()
series={name:[] for name in ["cold","resume","switch"]}
for n in range(2,32):
    if f"PASS perf {n} exit=0" not in batch.splitlines():continue
    host=(root/str(n)/"host.log").read_text()
    values=dict(re.findall(r"^MEASURE \d+ (cold|resume) ([0-9.]+)$",host,re.M))
    values["switch"],=re.findall(r"^switch 1 False ([0-9.]+)$",host,re.M)
    for k,v in series.items():v.append(float(values[k]))
for k,v in series.items():
    if not v:continue
    print(k,"seconds",len(v),"missing or failed",30-len(v),"median %.3f P95 %.3f max %.3f"%(
        statistics.median(v),sorted(v)[math.ceil(.95*len(v))-1],max(v)))
if len(series["cold"])!=30:sys.exit(1)
