"""Compare two independent build manifests and identify every changed regular file."""
import json
from pathlib import Path
import sys


def hashes(path):
    rows = [line.split("  ", 1) for line in path.read_text().splitlines()]
    result = {name: digest for digest, name in rows}
    if len(result) != len(rows):
        raise ValueError("duplicate manifest entries")
    return result


left, right = map(Path, sys.argv[1:])


def compare(name):
    a, b = [hashes(directory / name) for directory in (left, right)]
    if a.keys() != b.keys():
        raise ValueError((name, a.keys() ^ b.keys()))
    changed = [k for k in a if a[k] != b[k]]
    print(name, len(a), "entries", len(changed), "differences")
    for key in changed:
        print(key, a[key], b[key])
    return set(changed)


if compare("inputs.sha256"):
    raise ValueError("build inputs changed")
outer = compare("SHA256SUMS")
inner = compare("files.sha256")
if outer - {"velox-0.1-arm64.raw", "initrd.img", "files.sha256"}:
    raise ValueError("unexpected bundle difference")
kernel = json.loads((left / "build-info.json").read_text())["kernel"]
if inner - {"./boot/initrd.img-" + kernel, "./var/log/dpkg.log", "./var/cache/ldconfig/aux-cache",
            "./var/log/apt/history.log", "./var/log/apt/term.log"}:
    raise ValueError("unexplained guest payload difference")
print("PASS equivalent input and runtime manifests")
