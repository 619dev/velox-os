import os,re,json,subprocess
from pathlib import Path
log=Path(os.environ["VELOX_PROOF"],"serial.log").read_text(errors="replace")
assert "V44 distinct signers private records and UID isolation PASS" in log
assert "result=LEAK" not in log
for app in ("React","Vue"):
    assert "N6 test HAL "+app+" Cancelled" in log
    assert "N6 test HAL "+app+" FAIL" not in log
for ident in ("motion","motionvue"):
    for op in ("battery.snapshot","sensors.drain"):
        n=len(re.findall(r"V44 replay app=org.example."+ident+r" op="+op+" result=EXPIRED",log))
        assert n>=2,(ident,op,n)
assert log.count("V4 desktop remove Removed")==2
state=subprocess.check_output(["debugfs","-R","cat /state","data.raw"])
assert not json.loads(state.split(b"\n",1)[1])["apps"]
print("HAL package PASS")
