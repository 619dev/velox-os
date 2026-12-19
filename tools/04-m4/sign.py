"""Ephemeral independent test signers. Only public keys enter the guest."""
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sys.path.insert(0,"tools/03-m3")
import vapp as v
root=Path("out/04m4")
keys=[]
for name,ident,folder,versions in [
    ("React Motion","org.example.motion","5",[1,2]),
    ("Vue Motion","org.example.motionvue","6",[1])
]:
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes_raw()
    keys.extend(v.trust(pub,ident)["keys"])
    dest=root/"dist"/folder
    (dest/"icon.png").write_bytes(Path("out/03m7/frontend-a/out/03m6/dist",folder,"icon.png").read_bytes())
    for version in versions:
        i=3 if folder=="6" else version
        meta=dict(formatVersion=1,appId=ident,name=name,versionName=f"{version}.0",versionCode=version,
                  permissions=[] if i==1 else ["battery.read","sensors.accelerometer"],
                  origins=[],minApi=1,targetApi=1,entry="app/index.html",icon="app/icon.png")
        raw=v.index(meta,dest,pub)
        (root/"media"/f"{i}.vapp").write_bytes(v.pack(raw,v.sign(raw,key),pub,dest))
(root/"developer.json").write_bytes(v.canonical(dict(keys=keys,installed={})))
