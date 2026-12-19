"""Audit guest events and keep only verification data, never app records or handles."""
import csv
import hashlib
import re
import shutil
import sys
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
base = Path("out/04m4")
proof = base / "proof"
proof.mkdir(exist_ok=True)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def rounds(name, case):
    batch = base / name / "batch.log"
    text = batch.read_text(errors="replace")
    for n in re.findall(rf"PASS {case} (\d+) exit=0", text):
        d = batch.parent / n
        for kind in ("serial", "host"):
            assert digest(d / (kind + ".log")) + f"  /proof/{n}/{kind}.log" in text
        log = (d / "serial.log").read_text(errors="replace")
        assert "reboot: Power down" in log
        assert not re.search(r"ui-timeout|layout timed out|engine failure|Kernel panic|panicked at|result=LEAK",log)
        yield d,log

def device(d,log):
    for token in ("device.request NOT_DECLARED", "decision DENIED", "HAL React Revoked",
                  "W1 group frozen=true", "W1 group frozen=false", "reason=pressure",
                  "M6 presented plane=locked", "V44 distinct signers private records and UID isolation PASS"):
        assert token in log,(d,token)
    assert log.count("V4 trial verified")==3
    assert log.count("V4 desktop remove Removed")==2
    assert log.count("V5 decision OK")==6
    first=log.index("V5 decision OK")
    assert "op=Subscribe " not in log[:first] and "op=Battery " not in log[:first]
    for part in log.split("V5 decision OK")[1:]:
        assert part.count("V44 bus op=Battery ")==1
        assert part.count("V44 bus op=Subscribe ")==1
        assert part.count("V44 bus op=Drain ")==1
    counts=[]
    for label,ident in (("React","motion"),("Vue","motionvue")):
        for state in ("Diagnostic","Cancelled"):
            assert f"N6 test HAL {label} {state}" in log
        for op in ("battery.snapshot","sensors.drain"):
            n=log.count(f"V44 replay app=org.example.{ident} op={op} result=EXPIRED")
            assert n>=2,(d,ident,op,n)
            counts.append(n)
    assert log.count("V44 bus op=Cancel ")==2
    for service in ("sensor","battery"):
        assert log.count("V42 event=release service="+service+" leases=0")>=6
    return counts

def events(d,log,kind):
    lines=[s.strip() for s in log.splitlines() if re.search(
        r"V44 |V42 event=release|V4 desktop (confirm|remove)|V4 verified installed|"
        r"V5 (decision|device\.|sensors\.|battery\.|cancelSession|storage.commit|files.read)|"
        r"W1 group frozen=|T2 empty id=3|M6 shield requested|M6 presented plane=locked|"
        r"N6 test HAL |reboot: Power down",s)]
    lines=[s[s.find("[",s.rfind("\x1b")+1):] if "\x1b" in s else s for s in lines]
    (proof/f"{kind}.txt").write_text("\n".join(lines)+"\n")

def main():
    notes,*batches=sys.argv[1:]
    all_devices=[entry for name in batches for entry in rounds(name,"devices")]
    assert len(all_devices)==10 and len({d for d,_ in all_devices})==10
    with (proof/"devices.csv").open("w") as f:
        table=csv.writer(f,lineterminator="\n")
        table.writerow(["run","react_foreign_grant_denied","react_foreign_stream_denied",
                        "vue_foreign_grant_denied","vue_foreign_stream_denied","serial_sha256"])
        for i,(d,log) in enumerate(all_devices,1):
            table.writerow([i,*device(d,log),digest(d/"serial.log")])
            events(d,log,f"devices-{i:02}")
    for name in ("grant","react","vue","locked"):
        # Review composed screenshots separately: DOM status precedes scanout.
        chosen = all_devices[1 if name=="react" else 0][0] / (name+".png")
        print(name,chosen)
        shutil.copyfile(chosen,proof/chosen.name)
    boot=list(rounds(notes,"journey"))
    assert len(boot)==11
    volumes=set()
    disk=(base/notes/"batch.log").read_text()
    checks=re.findall(r"verified bodies and JPEG (\d+) ([0-9a-f]{64})",disk)
    assert len(checks)==11
    with (proof/"notes.csv").open("w") as f:
        table=csv.writer(f,lineterminator="\n")
        table.writerow(["boot","records","index_sha256","serial_sha256"])
        for i,(d,log) in enumerate(boot,1):
            volumes.add(re.search(r"V4 ready volume=(\S+)",log)[1])
            if i<=10:
                for token in ("V5 storage.commit OK","W1 group frozen=true","W1 group frozen=false","reason=pressure"):
                    assert token in log
            if i>1:assert "V5 files.read OK" in log
            assert int(checks[i-1][0])==min(i,10)
            table.writerow([i,*checks[i-1],digest(d/"serial.log")])
            events(d,log,f"notes-{i:02}")
    assert len(volumes)==1 and checks[-1]==checks[-2]
    (proof/"build.txt").write_text("".join(
        line+"\n" for filename in ("test","devices","sdk")
        for line in (base/(filename+".log")).read_text().splitlines()
        if line.startswith(("test result:", "PASS "))))
    artifacts=["normal","diag","vappd","replay","desktop","counter",
               "developer.json","media/1.vapp","media/2.vapp","media/3.vapp"]
    (proof/"artifacts.sha256").write_text("".join(digest(base/f)+"  "+f+"\n" for f in artifacts)
        +digest(Path("out/03m7/frontend-a/out/03m6/public/1.vapp"))+"  notes-0.3.vapp\n")
    for case,code in [("legacy","UNSUPPORTED"),("missing","UNAVAILABLE")]:
        (folder,log),=rounds(case,case)
        assert log.count("V5 device.request "+code)==1
        assert "V5 native prompt" not in log and "V5 decision OK" not in log
        assert "V44 bus op=Subscribe" not in log
        assert f"N6 test HAL React {code}" in log
        lines=[line.strip() for line in log.splitlines()
               if re.search(r"V42 event=degraded|V5 device.request|V4 verified installed|"
                            r"V4 desktop confirm|N6 test HAL React |reboot: Power down",line)]
        (proof/(case+".txt")).write_text("\n".join(lines)+"\n")
        shutil.copyfile(folder/(case+".png"),proof/(case+".png"))
    (folder,log),=rounds("layoutKeyboard","layout")
    for marker in ("night=true","shown=true","shown=false","turn=1","V5 native prompt device.request"):
        assert marker in log,marker
    for name in ("dark.png","landscape.png","keyboard.png"):
        shutil.copyfile(folder/name,proof/name)
    lines=[line.strip() for line in log.splitlines()
           if re.search(r"night=true|Draft frame turn=|V5 native prompt|M1 rotate|reboot: Power down",line)]
    (proof/"layout.txt").write_text("\n".join(lines)+"\n")
    print("04-04 PASS")

if __name__=="__main__":
    main()
