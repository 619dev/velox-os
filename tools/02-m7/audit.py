from pathlib import Path
import os,sys
root=Path(sys.argv[1])
s=(root/"serial.log").read_text(errors="replace")
h=(root/"host.log").read_text()
mode=os.environ["M7_PATH"]
if mode=="faults":
    assert "02-01 PASS clean shutdown" in h and "M7 faults PASS" in h
    assert "reason=ui-timeout" in s and "reason=exit" in s and "M7 limited seconds=" in s
    assert s.count("M7 recovered ")==4 and "panicked" not in s
    print("M7 faults PASS")
    sys.exit()
assert "02-01 PASS clean shutdown" in h and "M6 clean registry" in s
assert not any(t in s for t in ["panicked","reason=ui-timeout","reason=frame-timeout","reason=protocol","reason=transition-timeout","T2 request error","Out of memory:"])
if mode=="timing":
    assert h.count("M7 timing ")==30
else:
    assert h.count("M7 path "+mode+" ")==10
    assert s.count("reason=close")==30
print("M7 PASS", mode)
