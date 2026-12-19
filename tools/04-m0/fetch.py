"""Fetch only pinned public AOSP research files into ignored local storage."""
import base64
import hashlib
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

here = Path(__file__).resolve().parent
tag = "android-16.0.0_r1"
refs = json.loads((here / (tag + ".json")).read_text())
cache = here.parents[1] / "out/04m0/aosp"


def fetch(line):
    digest, name = line.split()
    path = Path(name).relative_to(tag).as_posix()
    repo, = [r for r in refs if path.startswith(r + "/")]
    url = f"https://android.googlesource.com/platform/{repo}/+/{refs[repo]}/{path[len(repo)+1:]}?format=TEXT"
    dest = cache / name
    if dest.exists():
        data = dest.read_bytes()
    else:
        data = base64.b64decode(subprocess.check_output(
            ["curl", "-fsSL", "--retry", "2", "--max-time", "30", url]), validate=True)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(name)
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


with ThreadPoolExecutor(4) as pool:
    print("Verified", len(list(pool.map(fetch, (here / "aosp.sha256").read_text().splitlines()))))
