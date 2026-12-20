"""Correlate M4 device, cold restart, decode and desktop evidence."""
from pathlib import Path
import statistics
import sys
import re
import hashlib
import json

root=Path("out/05m4")
guest,ui=[root / arg for arg in sys.argv[1:]]
out=guest/"report"

def check(value,name):
    if not value:
        sys.exit(name)

def text(path):
    return path.read_text(errors="replace")

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def serial(path):
    log=text(path)
    check("reboot: Power down" in log and "M54 FAIL" not in log and "Kernel panic" not in log,path)
    return log

log=serial(guest/"serial.log")
reboot=serial(guest/"restart.log")
screen=serial(ui/"serial.log")
boot=text(guest/"boot.log")+text(guest/"decode.log")
check("M54 PASS restart" in reboot and "M54 decoded 40" in boot, "restart and decode")
check(boot.count("photos.raw:")>=2 and "photos.raw:" in text(ui/"boot.log"), "fsck")
events=re.findall(r"\[\s*(\d+\.\d+)\] [^\n]*?: M54 ([^\n]+)",log)
lines=[e for _,e in events]
check(lines[-1]=="PASS" and "denied" in lines,"guest result")
for op in ("negative","expired","unplug","crash"):
    ids=[int(e.split()[1]) for e in lines if e.startswith(op+" ")]
    check(ids==list(range(10) if op=="expired" else range(1,11)),op)
check(sum(x.startswith("recovered ") for x in lines)==20,"recovery")
shots=[list(map(int,e.split()[1:])) for e in lines if e.startswith("shot ")]
check([(s[0],s[1]) for s in shots]==[(a,i) for a in range(4) for i in range(10)],"angle")
first,shutter=[sorted(r[i] for r in shots)[37] for i in (3,4)]
check(first<=2000 and shutter<=3000,"latency")
hashes=text(guest/"photos/hashes")
check(len(hashes.splitlines())==40,"committed")
for a,i,seq,_,_ in shots:
    path=guest/"photos"/f"a{a}-{i}.jpg"
    digest=sha(path)
    check(f"{digest}  {path.name}" in hashes and f"{path.name}: OK" in reboot and digest in boot,path)
    check(f"M54 jpeg {a} {i} " in boot,path)
fps=[]
for line in lines:
    if line.startswith("fps "):
        fps.extend(json.loads(line.split(" ",2)[2]))
check(len(fps)==900 and statistics.median(fps)>=10,"rate")
total,gaps,repeat,median,longest=map(int,next(e for e in lines if e.startswith("long ")).split()[1:])
check(total==sum(fps) and repeat==0,"frame counts")
pss=[int(e.split()[1]) for e in lines if e.startswith("pss ")]
check(len(pss)>=29,"memory")
check(len([e for e in lines if e.startswith("sample ")])==30,"samples")
ui_log=text(ui/"boot.log")
check([int(i) for i in re.findall(r"PASS lock (\d+)",ui_log)]==list(range(1,11)),"locks")
check("M54 UI saved" in screen and screen.count("M54 UI review")==2 and "M54 UI live Vivid 1" in screen,"capture UI")
check("frame=indicator" in ui_log and "frame=review" in ui_log and "rgb=008860" in ui_log,"indicator")
check((ui/"photo.jpg").read_bytes().startswith(bytes.fromhex("ffd8ff")),"saved")
frames=re.findall(r"\[\s*(\d+\.\d+)\] desktop\[\d+\]: M54 UI frames (\d+)",screen)
check(len(frames)>=5,"UI frames")
rate=120/(float(frames[4][0])-float(frames[0][0]))
check(rate>=10,"UI delivery")
summary=[f"first_p95_ms={first} shutter_p95_ms={shutter}",
         f"seconds={len(fps)} frames={total} median={statistics.median(fps)} min={min(fps)} max={max(fps)}",
         f"sequence_gaps={gaps} repeats={repeat} longest_interval_ms={longest}",
         f"pss_kib samples={len(pss)} start={pss[0]} end={pss[-1]} peak={max(pss)}",
         f"desktop_delivery_fps_30_to_150={rate:.2f}"]
build=text(root/"build.log")
check(build.count("test result: ok. 8 passed")==2,"cargo")
for file in [root/"normal",root/"diagnostic",root/"desktop",root/"build.log",guest/"boot.log",
             guest/"serial.log",guest/"restart.log",guest/"decode.log",ui/"boot.log",ui/"serial.log",ui/"photo.jpg"]:
    digest=sha(file)
    if file.name in ("normal","diagnostic"):
        check(digest in build,file)
    summary.append(f"{digest}  {file.relative_to(root)}")
out.mkdir(exist_ok=True)
(out/"summary.txt").write_text("\n".join(summary)+"\n")
(out/"events.txt").write_text("".join(f"{ts} {e}\n" for ts,e in events))
(out/"jpeg.txt").write_text("".join(line+"\n" for line in boot.splitlines() if line.startswith("M54 jpeg ") or line.startswith("M54 bars ")))
(out/"ui.txt").write_text("".join(line+"\n" for line in ui_log.splitlines() if line.startswith(("M54 UI ","PASS lock ","VELOX-M3 frame="))))
print(*summary[:5],sep="\n")
