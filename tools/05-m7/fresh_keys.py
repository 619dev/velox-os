"""Re-sign existing public fixtures with process-local diagnostic identities."""
import json
from pathlib import Path
import sys
import zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "03-m3"))
import vapp as v

src = Path("out/sim04/public")
dest = Path(sys.argv[1])
old_policy = json.loads((src / "base.json").read_bytes())
keys = [Ed25519PrivateKey.generate() for _ in range(2)]
first, second = [v.trust(k.public_key().public_bytes_raw(), "org.example.review")["keys"][0]
                 for k in keys]
assert len({first["public"], second["public"], old_policy["keys"][0]["public"]}) == 3
for version in (1, 2):
    source = src / f"K1R{version}.vapp"
    v.verify(source.read_bytes(), old_policy)
    with zipfile.ZipFile(source) as z:
        doc = json.loads(z.read(v.MAN))
        payload = [(name, z.read(name)) for name in z.namelist() if name.startswith("app/")]
    for n, key in enumerate(keys, 1):
        if n == 2 and version == 1:
            continue
        public = key.public_key().public_bytes_raw()
        raw = v.canonical(dict(doc, signerId=v.digest(public)))
        signed = v.archive([(v.MAN, raw), (v.SIG, v.sign(raw, key)), *payload], compressed=True)
        v.verify(signed, v.trust(public, doc["appId"]))
        (dest / f"K{n}R{version}.vapp").write_bytes(signed)
for name, entries in {"base": [first], "dual": [first, second],
                      "revoked": [dict(first, revoked=True)], "fresh": [second]}.items():
    (dest / f"{name}.json").write_bytes(v.canonical(dict(keys=entries, installed={})))
print("Two fresh signing identities, three signed fixtures, four public policies")
