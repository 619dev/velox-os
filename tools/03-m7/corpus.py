"""Independent host validation of every frozen package, then cross-check three guest passes."""
from pathlib import Path
import hashlib
import sys

root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root/"tools/03-m3"))
import vapp as v  # noqa: E402

cases=root/"out/03m3/a/cases"
results=[]
for line in (cases/"expect").read_text().splitlines():
    name,error,digest=line.split()
    data=(cases/(name+".vapp")).read_bytes()
    assert hashlib.sha256(data).hexdigest()==digest
    try:
        v.verify(data,v.parse((cases/(name+".json")).read_bytes()))
        code="OK"
    except v.Reject as e:
        code=str(e)
    assert code==error,(name,code,error)
    print(name,code,digest)
    results.append(f"V3 CASE {name} {code}"+(" "+digest if code=="OK" else ""))
assert len(results)>=58
if len(sys.argv)>1:
    logs=Path(sys.argv[1])
    lines=(logs/"first.log").read_text(errors="replace").splitlines()
    assert [s for s in lines if s.startswith("V3 CASE ")]==results*3
    assert "V3 PASS" in (logs/"recheck.log").read_text(errors="replace")
    print("03-C validator PASS",len(results),"x3")
