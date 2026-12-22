"""Verify archived M10 records before producing an unsigned review receipt."""
import csv
import hashlib
import json
from pathlib import Path
import re
import sys

from diagnostics import validate
from report import campaign, require, STEPS
from manifest import receipt


def verify(root):
    docs = root / "docs"
    lab = docs / "06-m10"
    cycles = lab / "cycles.csv"
    summary = campaign(cycles, minimum=7200)
    require((lab / "soak.txt").read_text().strip() == summary, "two-hour campaign")
    with (lab / "diagnostics.csv").open(newline="") as stream:
        validate(list(csv.reader(stream)))
    require((lab / "results.txt").read_text().splitlines() == STEPS, "recovery")
    require((lab / "bus.txt").read_text().splitlines() ==
            (docs / "06-m9/bus-check.txt").read_text().splitlines() +
            ["private system GetAll reports absent, invalid queries denied"], "private bus")
    require((lab / "swtpm.txt").read_text().splitlines() == [
        "nv-index: 0x1500020",
        "swtpm NV verified restore and readback, denied two unpublished transitions, replay and changed head",
        "swtpm restart retained NV and verified recovered data in a new process"
    ], "software TPM")
    binaries = {}
    for line in (lab / "binaries.sha256").read_text().splitlines():
        digest, name = line.split()
        require(re.fullmatch("[a-f0-9]{64}", digest) and name not in binaries, "digest")
        binaries[name] = digest
    require(set(binaries) == {"web-host", "power-view"}, "lab binaries")
    review = docs / "05-review/policy-cycle.txt"
    require(review.read_text().splitlines() == [
        f"P05 {n} {event} clean shutdown, fsck and 10 records verified"
        for n, event in enumerate(("trusted note and JPEG read", "standard UNTRUSTED_SIGNER, no read",
                                   "trusted note and JPEG read"), 1)
    ], "0.5 policy cycle")
    return summary, binaries, [*sorted(lab.iterdir()), review, docs / "06-m10.md", docs / "en/06-m10.md"]


if __name__ == "__main__":
    root = Path.cwd()
    summary, binaries, paths = verify(root)
    if sys.argv[1:] == ["receipt"]:
        result = receipt(root.parent)
        result.update(kind="velox-0.6-m10-source-review", fault_campaign=summary,
                      tested_web_host_sha256=binaries["web-host"],
                      tested_power_view_sha256=binaries["power-view"], included_power_view=False,
                      trusted_storage="swtpm only", physical_power_cut="pending")
        print(json.dumps(result, indent=2))
    else:
        for path in paths:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
