import re, statistics, sys
from pathlib import Path
p=Path("out/05m6")/sys.argv[1]
s=(p/"1/serial.log").read_text(errors="replace")
h=(p/"1/host.log").read_text()
assert "M57 FAIL" not in s and "M57 done" in s and "PASS 1" in (p/"boot.log").read_text()
assert [int(x) for x in re.findall(r"M57 overlap (\d+)",s)]==list(range(1,31))
rounds=re.findall(r"M57 cycle (\d+) ([\d.]+)",h)
assert len(rounds)>=100 and float(rounds[-1][1])>=7200
print("rounds",len(rounds),"seconds",rounds[-1][1],"locks",h.count("M6 presented plane=locked"))
for kind in ("audio","network","camera"):
    for signal in ("KILL","STOP"):
        count=s.count(f"M57 recovered {kind} {signal} ")
        assert count>=10
        print(kind,signal,count)
values={}
for row in re.findall(r"M57 mem (\w+) (\S+) (\d+) (\d+) (\d+)  (\d+) (\d+)",s):
    k,name,*nums=row
    values.setdefault(k,{}).setdefault(name,[]).append(list(map(int,nums)))
def idle(k):
    assert len(values[k])==4 and all(len(v)==5 for v in values[k].values())
    return statistics.median(sum(r[0] for r in sample) for sample in zip(*values[k].values()))
a,b=idle("before"),idle("after")
print("idle KiB",a,b,"delta",b-a)
assert max(a,b)<=81920 and b-a<=10240
for name,rows in values["load"].items():
    print(name,"peak KiB PSS/shared clean/shared dirty, fd, tasks",*map(max,zip(*rows)))
print("capture interruptions",h.count("M57 interrupted capture"),"activation retries",h.count("M57 denied activation"))
