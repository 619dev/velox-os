"""Require all M12 evidence in the archive without granting release approval."""
import csv
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from regression import expected, require, STEPS
from startup import validate
from quota_report import validate as validate_quota


def check(root):
    docs = root / "docs"
    lab = docs / "06-m12"
    timing = [docs / "05-review" / name for name in ("startup.csv", "startup-journal.csv")]
    for file in timing:
        with file.open(newline="") as stream:
            validate(list(csv.reader(stream)))
    quota = docs / "05-review/quota.csv"
    with quota.open(newline="") as stream:
        observations = list(csv.reader(stream))
    validate_quota(observations)
    require(all(row[5] == "timeout" for row in observations[6:]), "archived CPU pressure observation")
    with (lab / "regression.csv").open(newline="") as stream:
        require(list(csv.reader(stream)) == expected(), "regression matrix")
    require((lab / "results.csv").read_bytes() == (docs / "06-m5/results.csv").read_bytes(),
            "trial and recovery chain")
    require((lab / "readback.txt").read_text().splitlines() == STEPS, "recovery records")
    require((lab / "stock.txt").read_text().splitlines() == [
        "M612 cut stock signer denied forced stop",
        "M612 restart stock signer denied journal, data and fsck OK"], "stock policy")
    require((lab / "nv.txt").read_text().splitlines() ==
            (docs / "06-m11/nv.txt").read_text().splitlines() + [
                "nv-index: 0x1500021", "M612 counter lag denied",
                "M612 matching old head and NV digest rejected by counter",
                "M612 dual NV readback after abrupt restart"], "NV record")
    return [quota, *timing, *sorted(lab.iterdir()), docs / "06-m12.md", docs / "en/06-m12.md"]


if __name__ == "__main__":
    root = Path.cwd()
    for file in check(root):
        print(hashlib.sha256(file.read_bytes()).hexdigest(), " " + str(file.relative_to(root)))
