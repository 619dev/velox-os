"""Build isolated offline test media. Never include a private key in a VAPP or guest."""

from pathlib import Path
import os
import sys
from PIL import Image, ImageDraw
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools/03-m3"))
import vapp as v  # noqa: E402

out = root / "out/03m6"
media = out / "public"
checks = out / "checks"
checks.mkdir(exist_ok=True)
media.mkdir(exist_ok=True)
secret = root / "out/.notes-signing.local"
if not secret.exists():
    with os.fdopen(
        os.open(secret, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
    ) as f:
        f.write(Ed25519PrivateKey.generate().private_bytes_raw())
key = Ed25519PrivateKey.from_private_bytes(secret.read_bytes())
pub = key.public_key().public_bytes_raw()
apps = ["org.example.notes", "org.example.notesvue"]
policy = v.trust(pub, apps[0])
policy["keys"][0]["apps"] = apps
(out / "developer.json").write_bytes(v.canonical(policy))
(out / "release.json").write_bytes(v.canonical(dict(keys=[], installed={})))
img = Image.new("RGB", (192, 128), "#b4dafc")
d = ImageDraw.Draw(img)
d.ellipse((122, 12, 162, 52), "#ffdf82")
d.polygon([(0, 94), (60, 32), (148, 128), (0, 128)], "#005bb8")
d.polygon([(30, 128), (124, 62), (192, 94), (192, 128)], "#107762")
img.save(out / "velox-test.jpg")
for dest in sorted((out / "dist").iterdir()):
    i = int(dest.name)
    vue = i in (4, 6)
    icon = Image.new("RGB", (512, 512), "#107762" if vue else "#005bb8")
    d = ImageDraw.Draw(icon)
    d.rounded_rectangle((112, 82, 400, 430), 36, "white")
    for j, y in enumerate((164, 232, 300)):
        d.rounded_rectangle((164, y, 340 - (50 if j == 2 else 0), y + 18), 8, "#005bb8")
    icon.save(dest / "icon.png")
    version = {7: 2, 8: 3}.get(i, i if i <= 3 else 1)
    meta = dict(
        formatVersion=1,
        appId=apps[int(vue)],
        name="Vue Notes" if vue else "Notes",
        versionName=f"{version}.0",
        versionCode=version,
        permissions=(["camera.capture"] if version != 3 else [])
        + (["files.pick"] if version != 1 or vue else []),
        origins=[],
        minApi=1,
        targetApi=1,
        entry="app/index.html",
        icon="app/icon.png",
    )
    raw = v.index(meta, dest, pub)
    package = v.pack(raw, v.sign(raw, key), pub, dest)
    (checks / f"{i}.vapp").write_bytes(package)
    if i <= 4:
        (media / f"{i}.vapp").write_bytes(package)
