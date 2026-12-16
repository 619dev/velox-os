"""Restore the exact APT-verified payloads without resolving newer versions."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import subprocess

config = Path(__file__).resolve().parent
cache = config.parents[1] / "out/m0/debs"
paths = dict(line.split() for line in (config / "paths.lock").read_text().splitlines())


def digest(path):
    hash_ = hashlib.sha256()
    with path.open("rb") as data:
        for block in iter(lambda: data.read(1024 * 1024), b""):
            hash_.update(block)
    return hash_.hexdigest()


def fetch(line):
    expected, name = line.split()
    dest = cache / name
    if dest.is_file() and digest(dest) == expected:
        return
    archive, suffix = paths[name].split("/", 1)
    urls = [
        f"https://deb.debian.org/{paths[name]}",
        f"https://snapshot.debian.org/archive/{archive}/20261216T210000Z/{suffix}",
    ]
    partial = dest.with_suffix(".part")
    for url in urls:
        result = subprocess.run(["curl", "-fsSL", "--retry", "2", "--max-time",
                                 "240", "-o", str(partial), url])
        if not result.returncode and digest(partial) == expected:
            partial.replace(dest)
            return
    raise RuntimeError(f"Cannot restore locked package {name}")


with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(fetch, (config / "debs.lock").read_text().splitlines()))
print("Verified locked ARM64 package cache")
