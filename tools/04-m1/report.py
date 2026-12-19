"""Validate all guest batches before producing evidence. No best-of selection."""
import csv
import hashlib
import itertools
import re
import sys
from pathlib import Path

source, dest = map(Path,sys.argv[1:])
dest.mkdir(exist_ok=True,parents=True)
serial = (source/'serial.log').read_text(errors='replace')
if any(x in serial for x in ['panicked at','Kernel panic','Scheduled restart job','EXT4-fs error']):
    raise SystemExit("guest failure")
if 'reboot: Power down' not in serial:
    raise SystemExit("missing power down")
events = re.findall(r'ipc\[\d+\]: ((?:SEC|BEGIN|PASS|ROW) [^\n]+)',serial)
if serial.find('desktop keyboard focus acquired') < 0 or serial.index('desktop keyboard focus acquired') >= serial.index('BEGIN unix'):
    raise SystemExit('IPC started before desktop focus')
if events.count('BEGIN unix')!=1 or events.count('BEGIN bus')!=1 or len(events)!=84:
    raise SystemExit('unexpected event count or repeated service')
rows={}
gate={}
for mode in ['unix','bus']:
    section=events[events.index('BEGIN '+mode)+1:events.index('PASS '+mode)]
    checks=['SEC spoof=100 denied=100',
            'SEC size=65537+64 stale=100 quota=32+1 secondary=limited cancel=32 late=33 timeout=1 duplicate=1 revoked=1',
            'SEC death=detected','SEC restart=100 denied=100 fresh=ok']
    if section[:4]!=checks or len(section)!=40:
        raise ValueError((mode,section[:4],len(section)))
    gate[mode]=True
    for line, key in zip(section[4:],itertools.product([64,1024,65536],[1,8,32],range(4)),strict=True):
        kind,name,*values=line.split()
        size,width,batch,n,us,p50,p95,p99,maximum,rss,ticks,vol,invol=map(int,values)
        if (kind,name,size,width,batch,n)!=('ROW',mode,*key,1000 if batch else 100):
            raise ValueError(line)
        if not 0<p50<=p95<=p99<=maximum or not us or not rss:
            raise ValueError(line)
        if batch and (size,width)==(1024,8) and (p95>20000000 or p99>50000000):
            gate[mode]=False
        rows[(mode,*key)]=[mode,*key,n,us,round(n*1e6/us,2),p50,p95,p99,maximum,rss,ticks,
                           round(ticks*1e6/us,2),vol,invol]
rust=[s for s in (source/'smoke.log').read_text().splitlines() if s.startswith('VECTOR ')]
if rust!=(source/'ts.log').read_text().splitlines() or len(set(rust))<40:
    raise ValueError("contract drift")
with (dest/'batches.csv').open('w') as f:
    out=csv.writer(f,lineterminator='\n')
    out.writerow('transport bytes concurrency batch count elapsed_us calls_s p50_ns p95_ns p99_ns max_ns sum_hwm_kib cpu_ticks cpu_percent voluntary involuntary'.split())
    out.writerows(rows.values())
(dest/'vectors.txt').write_text('\n'.join(rust)+'\n')
with (dest/'guest.txt').open('w') as f:
    for name in ['target/release/velox-ipc','serial.log','smoke.log','ts.log']:
        print(hashlib.sha256((source/name).read_bytes()).hexdigest(),name,file=f)
    for line in serial.splitlines():
        if re.search(r'ipc\[\d+\]: (SEC|BEGIN|PASS|ROW) |desktop keyboard focus acquired|reboot: Power down',line):
            print(line.strip(),file=f)
    print('budget',gate,file=f)
print(gate)
if not any(gate.values()):
    raise SystemExit('neither transport meets the budget')

with (dest/'summary.md').open('w') as f:
    print('# M1 · 分档结果',file=f)
    print('\n每行 3 批，每批 1000 次。吞吐按合计耗时计算，延迟与内存列均取三批对应统计量中的最大值。CPU 和上下文切换分别按总耗时和总请求数折算。预热及单批详情见[原始表](batches.csv)。\n',file=f)
    print('| 传输 | 字节 | 并发 | 次/秒 | P50 ms | P95 ms | P99 ms | 最大 ms | RSS 上界 KiB | CPU % | 切换/次 |',file=f)
    print('|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',file=f)
    for name,size,width in itertools.product(['unix','bus'],[64,1024,65536],[1,8,32]):
        group=[rows[name,size,width,b] for b in range(1,4)]
        elapsed=sum(r[5] for r in group)
        values=[name,size,width,round(3e9/elapsed)]
        values.extend(f'{max(r[i] for r in group)/1e6:.3f}' for i in range(7,11))
        values.extend([max(r[11] for r in group),round(sum(r[12] for r in group)*1e6/elapsed,1),
                       round(sum(r[14]+r[15] for r in group)/3000,2)])
        print('| '+' | '.join(map(str,values))+' |',file=f)
