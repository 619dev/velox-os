"""Diagnostic VM only. Observe durable owner records without logging grant values."""
import hashlib,json,os,time
from pathlib import Path
def checked(path):
    checksum,raw=path.read_bytes().split(b"\n",1)
    assert hashlib.sha256(raw).hexdigest().encode()==checksum
    return json.loads(raw)

def observe():
    while True:
        time.sleep(.5)
        try:
            apps=checked(Path("/srv/state"))["apps"]
            if len(apps)!=2:continue
            assert len({a["signer"] for a in apps.values()})==2
            assert len({a["generation"] for a in apps.values()})==2
            for app in apps.values():
                private=Path("/srv/g"+str(app["generation"]))/"private"
                owner=checked(private/"index")["records"]["owner"]["value"]
                assert owner=={"org.example.motion":"React","org.example.motionvue":"Vue"}[app["id"]]
                for uid in (61008,61009):
                    pid=os.fork()
                    if not pid:
                        os.setgroups([])
                        os.setgid(uid)
                        os.setuid(uid)
                        try:os.listdir(private)
                        except PermissionError:os._exit(0)
                        os._exit(1)
                    assert os.waitpid(pid,0)[1]==0
        except FileNotFoundError:continue
        print("V44 distinct signers private records and UID isolation PASS",flush=True)
        return
if os.fork()==0:
    observe()
    os._exit(0)
