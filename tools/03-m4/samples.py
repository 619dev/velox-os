"""Offline demo media. Only the public test policy goes on the system disk."""

import sys
import io
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / "tools/03-m3"))
import vapp as v  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402

out = root / "out/03m4"
media = out / "media"
media.mkdir()
key = Ed25519PrivateKey.generate()
pub = key.public_key().public_bytes_raw()
app = "org.example.notes"
policy = v.trust(pub, app)
(out / "developer.json").write_bytes(v.canonical(policy))
(out / "release.json").write_bytes(v.canonical(dict(keys=[], installed={})))
for version in (1, 2, 3):
    icon = Image.new("RGB", (512, 512), "#005bb8" if version == 1 else "#107762")
    d = ImageDraw.Draw(icon)
    d.rounded_rectangle((112, 82, 400, 430), 36, "white")
    for i in (168, 240, 312):
        d.rounded_rectangle((164, i, 340, i + 18), 8, "#005bb8")
    dest = out / str(version)
    dest.mkdir()
    icon.save(dest / "icon.png")
    (dest / "index.html").write_text(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Notes</title><link rel="stylesheet" href="./style.css"><div id="app"></div><script src="./app.js"></script>'
    )
    (dest / "style.css").write_text(
        "body{background:#e6f1fa;color:#15202b;font:16px system-ui;margin:16px}article{padding:16px;background:white;border-radius:16px}h1{font-size:24px}button{color:white;background:#005bb8;border:0;border-radius:16px;font:inherit;min-height:52px;width:100%}"
    )
    (dest / "app.js").write_text(
        'throw Error("bad entry")'
        if version == 3
        else f"""
const app=document.getElementById('app')
app.innerHTML='<h1>Notes · v{version}</h1><article><strong>Offline notebook</strong><p>今天去公园</p><button>Mark as read</button></article>'
const button=app.querySelector('button')
button.onclick=()=>button.textContent='Read'
"""
    )
    meta = dict(
        formatVersion=1,
        appId=app,
        name="Notes",
        versionName=f"{version}.0",
        versionCode=version,
        permissions=["camera.capture"] + (["files.pick"] if version > 1 else []),
        origins=[],
        minApi=1,
        targetApi=1,
        entry="app/index.html",
        icon="app/icon.png",
    )
    raw = v.index(meta, dest, pub)
    package = v.pack(raw, v.sign(raw, key), pub, dest)
    (media / f"{version}.vapp").write_bytes(package)
    if version == 1:
        with zipfile.ZipFile(io.BytesIO(package)) as z:
            rows = {k: z.read(k) for k in z.namelist()}
        for tag, k in [("4", "app/app.js"), ("5", v.SIG)]:
            clone = dict(rows)
            clone[k] = bytes([clone[k][0] ^ 1]) + clone[k][1:]
            (media / (tag + ".vapp")).write_bytes(v.archive(list(clone.items())))
