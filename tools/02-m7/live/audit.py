"""Check the live operator's synthetic test document and guest milestones."""
import hashlib
import re
import struct
import sys
from pathlib import Path

def document(revision):
    body="今天去公园".encode()
    return hashlib.sha256(struct.pack("<6Q",0x564c5801,revision,0,9,15,len(body))+body+bytes(24)).hexdigest()

def require(condition,label):
    if not condition:
        raise ValueError(label)

def audit(text):
    passes=0
    for i,part in enumerate(text.split("M6 shield requested")):
        if "M6 foreground slot=0" not in part:
            continue
        saved=[int(n) for n in re.findall(r"Draft saved=true rev=(\d+)",part)]
        verified=[n for n in saved if document(n) in part]
        print("segment",i+1,"saved",saved,"matching",verified)
        if len(verified)<2:
            continue
        tokens=["M6 foreground slot=0", "Draft batch active=false field=0"]+[
            "Draft saved=true rev="+str(verified[0])]+[
            "M1 rotate rev=\\d+ turn="+str(t) for t in (1,2,3,0)]+[
            "M2 action=Home","M6 foreground slot=1","M4 count=1 pid=",
            "M4 count=2 pid=","M4 count=3 pid=","M2 action=Recent",
            "M6 foreground slot=0","Draft saved=true rev="+str(verified[-1])]
        rest=part
        for token in tokens:
            m=re.search(token,rest)
            require(m,token)
            rest=rest[m.end():]
        ids=re.findall(r"M6 foreground slot=0 epoch=(\d+)",part)
        require(ids[0]==ids[1],"warm resume")
        require("phase=Thawing" in part and "phase=Frozen" in part,"freeze")
        require(part.count("Draft batch active=false field=0")>=4,"candidate commits")
        passes+=1
    print("02-A complete",passes)
    return passes

if __name__=="__main__":
    audit(Path(sys.argv[1]).read_text(errors="replace"))
