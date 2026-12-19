"""Validate synthetic records only on a powered-off disk."""
import hashlib,json,os,secrets,subprocess,sys
from pathlib import Path

def digest(data):
    return hashlib.sha256(data).hexdigest()

def read(path):
    return subprocess.check_output(["debugfs","-R","cat "+path,"data.raw"],stderr=subprocess.DEVNULL)

def checked(path):
    checksum,data=read(path).split(b"\n",1)
    assert digest(data)==checksum.decode()
    return json.loads(data)

if sys.argv[1]=="init":
    volume="V4.1-"+secrets.token_hex(32)
    data=json.dumps(dict(volume=volume,seq=0,dev=False,apps={})).encode()
    # mkfs.ext4 -d preserves the host mode. Match vappd's private metadata
    # even on a fresh volume, before the first package transaction.
    for name,content in (("volume",volume.encode()),("state",digest(data).encode()+b"\n"+data)):
        with os.fdopen(os.open(Path("seed")/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb") as f:
            f.write(content)
    sys.exit()
state=checked("/state")
assert state["volume"]==Path("seed/volume").read_text()
case=os.environ["CASE"]
if case in ("cold","locks"):
    assert state["apps"]=={} and not state["dev"]
    sys.exit()
app=state["apps"]["dev-org.example.notes"]
prefix="/g"+str(app["generation"])+"/private/"
if case in ("mixed","absent","revoke"):
    assert app["generation"]
    sys.exit()
if case=="pair":
    assert len(state["apps"])==2
    ids=set()
    for suffix,expected in [("","A11"),("vue","B10")]:
        item=state["apps"]["dev-org.example.notes"+suffix]
        folder="/g"+str(item["generation"])+"/private/"
        data=checked(folder+"index")["records"]
        assert set(data)=={"owner","only"+expected[0]}
        assert data["owner"]["value"]==expected
        photo,=data["owner"]["attachments"]
        ids.add(photo["attachmentId"])
        assert digest(read(folder+"blob-"+photo["attachmentId"]))==photo["sha256"]
    assert len(ids)==2
    print("PASS pair private indexes and blobs")
    sys.exit()
records=checked(prefix+"index")["records"]
rows=records["catalog"]["value"]["rows"]
if case in ("live","journey"):
    n=int(os.environ["ROUND"])
    assert len(rows)==min(n,10)==len(records)-1
    for row in rows:
        record=records["n."+row["id"]]
        assert record["value"]["body"]==("🙂" if case=="live" else "你好")
        photo,=record["attachments"]
        assert digest(read(prefix+"blob-"+photo["attachmentId"]))==photo["sha256"]=="912c6d404a91825bccb8db2ff00212b2918eae82c22acb539e30fd62cacfb24e"
    print("verified bodies and JPEG",len(rows),digest(read(prefix+"index")))
if case=="perf":assert len(rows)==100
