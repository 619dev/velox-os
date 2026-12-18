"""Export counts and hashes only. Avoid copying raw guest logs or phone tokens."""
import hashlib,json,re,sys
from pathlib import Path

import os
base=Path("out") / os.environ.get("M7_OUT","03m7")
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
for batch in sorted(base.iterdir()):
    src=batch/"batch.log"
    if not src.is_file():continue
    text=src.read_text(errors="replace")
    for mode,n in re.findall(r"^start (\w+) (\d+)$",text,re.M):
        root=batch/n
        logs={p.name:digest(p) for p in root.glob("*.log")}
        def read(name):
            p=root/name
            return p.read_text(errors="replace") if p.exists() else ""
        guest=read("serial.log")
        host=read("host.log")
        passed=f"PASS {mode} {n} exit=0" in text.splitlines()
        markers=r"W1 group frozen=(?:true|false)|W1 present (?:home|\d+)|W2 handshake epoch=\d+|V5 (?:storage.commit|files.read|decision) [A-Z_]+|T2 empty id=\d+ epoch=\d+ reason=[a-z-]+|reboot: Power down"
        print(json.dumps(dict(batch=batch.name,case=mode,round=int(n),accepted=passed,
            hashes=logs,steps=re.findall(r"step accepted (\d+)",host),
            events=re.findall(markers,guest),restarts=guest.count("Scheduled restart job"))))
