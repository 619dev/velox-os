"""Cross-check complete, powered-off guest results and host test cases."""

import hashlib
import re
from pathlib import Path
import sys


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


base = Path(__file__).resolve().parents[2] / "out/03m3"
source = base / sys.argv[1]
target = base / sys.argv[2]
cases = source / "cases"
first = (target / "first.log").read_text(errors="replace")
second = (target / "recheck.log").read_text(errors="replace")
for log in (first, second):
    assert "V3 arch=aarch64" in log
    assert not re.search(
        "V3 FAILED|Kernel panic|Segmentation fault|I/O error|EXT4-fs error|Out of memory:",
        log,
    )
assert "V3 CUT before-commit" in first and "sysrq: Resetting" in first
assert "V3 RESTART version=1 note=original grants=0" in second
assert "V3 PASS" in second and "reboot: Power down" in second
assert re.findall("V3 HANDOFF (.*)", first) == [
    "NO_SPACE",
    "CANCELLED",
    "ACTIVATION_FAILED",
]
print("SHA256")
for path in (base / "vapp-verify", target / "first.log", target / "recheck.log"):
    print(sha(path), path.name)
for name in ("react", "vue"):
    a, b = [sha(source / name / f"{n}.vapp") for n in (1, 2)]
    assert a == b == sha(cases / (name + ".vapp"))
    print("REPRO", name, a)
results = re.findall(r"^V3 CASE (.+)$", first, re.M)
items = (cases / "expect").read_text().splitlines()
assert len(results) == len(items) >= 58
print("CASE HOST GUEST BYTES SHA256")
names = set()
for line, actual in zip(items, results):
    tag, expected, digest = line.split()
    assert tag not in names
    names.add(tag)
    package = cases / (tag + ".vapp")
    assert sha(package) == digest
    assert actual == f"{tag} {expected}" + (" " + digest if expected == "OK" else ""), (
        tag
    )
    print(tag, expected, actual.split()[1], package.stat().st_size, digest)
for field in ["entries", "single", "total", "manifest", "archive"]:
    assert {field + "_max", field + "_plus"} <= names
for line in (first + second).splitlines():
    if line.startswith(("V3 HANDOFF", "V3 CUT", "V3 RESTART")):
        print(line)
print("03-03 PASS", len(names))
