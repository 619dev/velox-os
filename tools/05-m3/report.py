"""Cross-check guest, proxy, fixture and idle/boot evidence without publishing packets."""
from collections import Counter
import hashlib
from pathlib import Path
import re
import struct
import sys

root = Path("out/05m3")
lab, idle, offline = [root / name for name in sys.argv[1:]]
out = lab / "report"


def check(ok, reason):
    if not ok:
        sys.exit(str(reason))


def read(path):
    return path.read_text(errors="replace")


def guest(d):
    log = read(d / "serial.log")
    check("reboot: Power down" in log and "M53 FAIL" not in log, d)
    check("desktop page=Locked" in log and "Kernel panic" not in log, d)
    return log


log = guest(lab)
events = re.findall(r"\[\s*([0-9.]+)\] [^\n]*?\]: M53 ([^\n]+)", log)
lines = [e for _, e in events]
check(lines[-1] == "PASS", "not complete")
check("uid=60002" in log and all(x in lines for x in ("denied","headers","discarded")), "isolation")
for key, count in dict(link=30, config=30, blocked=10, DNS=10, TLS=10, HTTP=10,
                       Limit=10, Cancel=10, Revoke=10, Background=10, ok=100).items():
    ids = [int(e.split()[1]) for e in lines if e.startswith(key+" ")]
    check(ids == list(range(1,count+1)), key)
states = [e.split() for e in lines if e.startswith("state ")]
check([e[1] for e in states] == ["Unverified"]*2 +
      ["Down","Unverified","Local","Configuring","Unverified"]*30, "state")
gens = [int(e[2]) for e in states]
check(gens == sorted(set(gens)) and all(e[3]=="0" for e in states), "generation")
started = [int(e.split()[2]) for e in lines if e.startswith("proxy start ")]
delivered = [int(e.split()[2]) for e in lines if e.startswith("proxy deliver ")]
ok = [e.split() for e in lines if e.startswith("ok ")]
check(started == list(range(1,174)), "starts")
check(delivered == [int(e[2]) for e in ok] == list(range(74,174)), "delivery")
check("quota-timeout 72 73" in lines, "quota")
latency = sorted(int(e[3]) for e in ok)
check(latency[94]<=2000, "GET p95")
digest = hashlib.sha256(b"Velox05!"*8192).hexdigest()
site = Counter(read(lab/"site.log").splitlines())
# The second quota client may disappear before, during, or after DNS/TLS.
check(site["slow"] in (31,32) and site["dns"] in (162,163), site)
expected = Counter(dns=site["dns"], nxdomain=10, badcert=10, redirect=10, limit=10,
                   request=121+site["slow"], slow=site["slow"], timeout=1, ok=100)
expected["200 65536 "+digest]=100
check(site == expected, site)
print("lab PASS",latency[49],latency[94],latency[-1],site)

def idle_check():
    text = guest(idle)
    a,b = [float(x) for x in re.findall(r"\[\s*([0-9.]+)\].*M53 idle (?:start|end)",text)]
    check(b-a>=59.9 and "M53 proxy start" not in text, "idle")
    p = (idle/"idle.pcap").read_bytes()
    check(p[:4]==bytes.fromhex("d4c3b2a1") and int.from_bytes(p[20:24],"little")==1, "pcap")
    pos = 24
    types = Counter()
    while pos<len(p):
        _,_,n,size = struct.unpack_from("<IIII",p,pos)
        pos+=16
        packet = p[pos:pos+n]
        pos+=n
        check(len(packet)==n==size and n>=14, "packet length")
        if packet[6:12]!=bytes.fromhex("525400123456"):
            continue
        kind=packet[12:14].hex()
        if kind=="86dd" and packet[20]==58 and packet[38]==255:
            kind="ipv6-link-multicast-control"
        if (kind=="0800" and packet[23]==17 and packet[30:34]==bytes([10,0,2,2])
                and packet[36:38]==struct.pack("!H",39053) and packet[42:]==b"VELOX53-CONTROL"):
            kind="control-after-idle"
        types[kind]+=1
    check(types["control-after-idle"]==1 and "M53 capture control" in text, types)
    check(set(types)<= {"0806","ipv6-link-multicast-control","control-after-idle"},types)
    return f"idle_seconds={b-a:.3f} guest_packets={dict(types)}"


idle_summary = idle_check()
print(idle_summary)
boots = []
for i in range(1,11):
    d = offline/str(i)
    text = guest(d)
    host = read(d/"host.log")
    check(all(x in text for x in ("M53 absent","M53 offline","M52 pcm-ref frames=96000 xruns=0",
                                 'V4 verified installed id="org.example.notes" version=1',
                                 "V5 storage.get OK")), d)
    check("utf16=2" in host and "T2 empty id=3" in host and "M53 proxy start" not in text, d)
    check(f"PASS boot {i}" in read(offline/"boot.log").splitlines(), d)
    boots.append(f"{i} absent notes_v1 storage_get utf16=2 audio=96000 xruns=0 poweroff fsck")
for batch,n in [(offline,10),(idle,1),(lab,1)]:
    check(read(batch/"boot.log").count("VELOX_DATA:")>=n,batch)
build = read(root/"build.log")
check(build.count("test result: ok. 8 passed")==2 and "test result: ok. 7 passed" in build,"tests")
out.mkdir(exist_ok=True)
(out/"events.txt").write_text("".join(f"{t} {e}\n" for t,e in events))
(out/"offline.txt").write_text("\n".join(boots)+"\n")
summary = [f"GET_ms p50={latency[49]} p95={latency[94]} max={latency[-1]}",
           "proxy started=173 delivered=100",idle_summary]
summary.extend(f"site {name} count={count}" for name,count in sorted(site.items()))
for d,paths in [(root,["normal","diagnostic","lab","build.log"]),
                (lab,["boot.log","site.log","serial.log"]),
                (idle,["boot.log","serial.log","idle.pcap"]),
                (offline,["boot.log"]+[f"{i}/{name}.log" for i in range(1,11) for name in ("serial","host")])]:
    for path in paths:
        h=hashlib.sha256((d/path).read_bytes()).hexdigest()
        if path in ("normal","diagnostic","lab"):
            check(h in build,path)
        summary.append(f"{h}  {(d/path).relative_to(root)}")
(out/"summary.txt").write_text("\n".join(summary)+"\n")
