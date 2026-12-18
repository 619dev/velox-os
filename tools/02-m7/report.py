"""Compile only independently verified QEMU results. No hardware sign-off."""
import hashlib
import json
import math
import re
import statistics
import subprocess
import sys
from pathlib import Path

def require(test, detail):
    if not test:
        raise ValueError(detail)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def stats(name, values):
    require(len(values)==30,name)
    print(name, "n=30 failures=0 median=%.3f p95=%.3f max=%.3f seconds" %
          (statistics.median(values),sorted(values)[math.ceil(.95*len(values))-1],max(values)))

def verify(directory, label):
    data=(directory/"host.log").read_text()
    require(label in data, directory)
    print(directory.name, digest(directory/"serial.log"),digest(directory/"host.log"))
    return data

a,b,series,inputs=map(Path,sys.argv[1:])
for root in (a,b):
    print(root, (root/"archive.sha256").read_text().strip())
    subprocess.run(["shasum","-a","256","-c","archive.sha256"],cwd=root,check=True)
    files=(root/"files.sha256").read_text()
    for exe in ("taskcheck","check-faults","check-session"):
        require("/usr/lib/velox/"+exe not in files,exe)
subprocess.run([sys.executable,"tools/02-m7/compare.py",a,b],check=True)
print("serial.sha256 host.sha256")
boots=[]
for i in range(1,31):
    root=series/f"{i:02}"
    verify(root,"PASS cold ")
    require((root/"tested.sha256").read_bytes()==(a/"SHA256SUMS").read_bytes(),root)
    result=json.loads((root/"result.json").read_text())
    require(result["exit"]==0,root)
    t=result["times"]
    print(i,t)
    boots.append(t)
for field in ("protected","lock","interactive","B5","shutdown"):
    stats(field,[row[field] for row in boots])
base=Path("out/02m1")
reference=None
for line in inputs.read_text().splitlines():
    if not line:
        continue
    name,token=line.split(" ",1)
    root=base/name
    h=verify(root,"02-01 PASS clean shutdown")
    audit=(root/"audit.log").read_text()
    require(token in audit,name)
    print(audit.strip())
    s=(root/"serial.log").read_text(errors="replace")
    print("cancels",s.count("M1 cancel"),"foreground",s.count("M6 foreground"),"freezes",s.count("phase=Frozen"))
    if "M7 replacing selection" in h:
        require("M6 document PASS" in s and "Draft recovered rev=2 selected=true" in s,name)
        for turn in (1,2,3,0):
            require(f"Draft frame turn={turn}" in s,name)
    if "M7 faults PASS" in h:
        print(re.search(r"M7 stalled Home .*",h)[0],re.search(r"M7 limited seconds=\d+",s)[0])
        for fault in ("display","session","desktop"):
            old,rest=s.split("M7 inject "+fault,1)
            before=rest.split("M7 recovered "+fault,1)[0]
            last=re.findall(r"\[\s*([\d.]+)\].*?M6 presented plane=app",old)[-1]
            frames=re.findall(r"\[\s*([\d.]+)\].*?(M3 protected output|M6 presented plane=(?:locked|shield))",before)
            require(frames,fault)
            print(fault,"guest last_app",last,"first_observed_protection",frames[0],"lock",frames[-1])
    if "M7 timing " in h:
        samples=[json.loads(row[10:]) for row in h.splitlines() if row.startswith("M7 timing ")]
        for field in ("switch","thaw"):
            stats(field,[v[field] for v in samples])
    binaries=dict((path.split("/")[-1],sha) for sha,path in
                  (row.split() for row in (root/"binaries.sha256").read_text().splitlines()))
    if reference is None:
        reference=binaries
        print("test binaries",reference)
    for exe,sha in binaries.items():
        if name=="m7-pressure" and exe not in ("taskd","taskcheck","velox-sessiond"):
            continue
        require(reference[exe]==sha,(name,exe))
print("QEMU synthetic batch ends. See separate ADB live verification.")
