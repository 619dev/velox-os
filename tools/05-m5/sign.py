"""Ephemeral independent test signers. Only public keys enter the guest."""
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
sys.path.insert(0,"tools/03-m3")
import vapp as v
root=Path("out/05m5")
keys=[]
import wave,struct
for i,(name,ident,folder) in enumerate([
    ("React Media","org.example.media","5"),
    ("Vue Media","org.example.mediavue","6")
],1):
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes_raw()
    keys.extend(v.trust(pub,ident)["keys"])
    dest=root/"dist"/folder
    (dest/"icon.png").write_bytes(Path("out/03m7/frontend-a/out/03m6/dist",folder,"icon.png").read_bytes())
    with wave.open(str(dest/"tone.wav"),"wb") as w:
        w.setparams((1,2,48000,48000,"NONE",""))
        w.writeframes((struct.pack("<h",4096)*24+struct.pack("<h",-4096)*24)*1000)
    meta=dict(formatVersion=1,appId=ident,name=name,versionName="2.0",versionCode=2,
              permissions=["audio.playback","network.observe","network.request","camera.capture"],
              origins=["https://velox.test:8443"],minApi=2,targetApi=2,entry="app/index.html",icon="app/icon.png")
    if i==1:
        tone=dest/"tone.wav"
        data=tone.read_bytes()
        tone.unlink()
        initial=dict(meta,versionCode=1,versionName="1.0",permissions=[],origins=[])
        raw=v.index(initial,dest,pub)
        (root/"media"/"1.vapp").write_bytes(v.pack(raw,v.sign(raw,key),pub,dest))
        tone.write_bytes(data)
    raw=v.index(meta,dest,pub)
    (root/"media"/f"{i+1}.vapp").write_bytes(v.pack(raw,v.sign(raw,key),pub,dest))
(root/"developer.json").write_bytes(v.canonical(dict(keys=keys,installed={})))
