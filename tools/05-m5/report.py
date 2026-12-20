"""Verify complete, independent boots and retain only selected, nonsecret events."""
import array
import hashlib
import re
import sys
import wave
from pathlib import Path

if not __debug__:
    raise RuntimeError("assertions required")
root=Path("out/05m5")
dest=Path("docs/05-m5")
ops=["audio.play","network.observe","network.get","camera.capture"]
evidence=[]
rows=[]
inputs=None
seen=set()
for batch in sys.argv[1:]:
    folder=root/batch
    boot=(folder/"boot.log").read_text(errors="replace")
    hashes=re.findall(r"^[a-f0-9]{64}  /out/.*$",boot,re.M)
    assert len(hashes)==8
    if inputs is None:
        inputs=hashes
    assert hashes==inputs
    for n in re.findall(r"^PASS (\d+)$",boot,re.M):
        d=folder/n
        assert d.resolve() not in seen
        seen.add(d.resolve())
        host=(d/"host.log").read_text()
        log=(d/"serial.log").read_text(errors="replace")
        assert "M55 PASS "+n in host and "reboot: Power down" in log
        assert "panicked at" not in log and "Kernel panic" not in log
        assert host.count("V4 desktop confirm Installed")==3
        assert host.count("V4 desktop remove Removed")==2
        assert host.count("W1 group frozen=true")==6
        assert "victim=3" in log and "M6 presented plane=locked" in log
        assert host.count("N6 test Media React Revoked")==2
        assert log.count("V5 decision OK")==36
        assert log.count("M55 panel camera.live Vivid")==6
        assert log.count("M55 panel camera.review Vivid")==6
        for code in ("DENIED","CANCELLED"):
            assert log.count("V5 decision "+code)==4
        for op in ops:
            assert log.count("V5 "+op+" NOT_DECLARED")==1
            assert host.count("lost before confirmation "+op)==1
            assert log.count("V5 native prompt "+op)==9
            for app in ("media","mediavue"):
                assert log.count(f"M55 isolated org.example.{app} {op} 20") >= 1
        for op in ("audio.status","audio.stop","network.snapshot","network.unwatch",
                   "network.cancel","files.read","storage.commit","files.release"):
            assert log.count("V5 "+op+" OK")==2
        assert log.count("V5 network.read OK")==16
        for app in ("React","Vue"):
            for stage in ("Preview","Review"):
                assert host.count(f"scanout {app}{stage} 8 bars")==1
        for name in ("Audio","Link","HTTPS","JPEG"):
            for app in ("React","Vue"):
                assert host.count(f"N6 test Media {app} {name} ")==1
            assert host.count("N6 test Media React Held "+name+" ")==4
        with wave.open(str(d/"tone.wav")) as w:
            assert (w.getnchannels(),w.getframerate(),w.getsampwidth())==(2,48000,2)
            samples=array.array("h",w.readframes(w.getnframes()))
            assert samples.count(1024)>40000 and samples.count(-1024)>40000
        digest=hashlib.sha256((d/"serial.log").read_bytes()).hexdigest()
        rows.append(f"{batch}/{n} frames={len(samples)//2} serial={digest} data="+(d/"data.sha256").read_text().split()[0])
        evidence.append(f"--- {batch}/{n}")
        for line in log.splitlines():
            event=re.search(r"(V5 (?:decision|cancelSession|native prompt|audio\.|network\.|camera\.|files\.|storage\.commit)|M55 |T2 trim=|M6 presented plane=locked|W1 group frozen=|V4 desktop (?:confirm|remove) |reboot: Power down).*",line)
            if event:
                evidence.append(event[0].strip())
        evidence.extend(line for line in host.splitlines() if line.startswith(("N6 test Media","lost before confirmation","scanout ","M55 PASS")))
        print("verified",batch,n)
assert len(rows)==10
dest.mkdir(exist_ok=True)
(dest/"events.txt").write_text("\n".join(evidence)+"\n")
(dest/"summary.txt").write_text("\n".join(inputs+rows)+"\n")
