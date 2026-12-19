"""Verify the cached Rust sources as well as Cargo's per-crate manifests."""
import hashlib
import json
from pathlib import Path

files = 0
manifests = Path(__file__).with_name("vendor.sha256").read_text().splitlines()
for line in manifests:
    digest, path = line.split(maxsplit=1)
    manifest = Path(path)
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(path)
    for name, expected in json.loads(raw)["files"].items():
        source = manifest.parent / name
        if hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ValueError(source)
        files += 1
print(len(manifests), "manifests,", files, "files OK")
