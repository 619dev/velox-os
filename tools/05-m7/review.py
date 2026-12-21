"""Check the local M7 baseline without modifying the delivery directory."""
import argparse
import csv
from pathlib import Path
from tempfile import TemporaryDirectory

from verify import verify

BASE = Path(__file__).resolve().parents[2] / "docs" / "05-review"
CASES = {f"{role}{i:02}" for role, count in
         (("D", 6), ("P", 4), ("K", 3), ("H", 2), ("A", 3))
         for i in range(1, count + 1)}


def check_cases(path):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != len(CASES) or {r["id"] for r in rows} != CASES:
        raise ValueError("missing, duplicate or unexpected review case")
    for row in rows:
        if (None in row or None in row.values() or not row["zh"] or not row["en"]
                or row["status"] != "pending"
                or any(row[k] for k in ("batch", "evidence", "reviewer", "utc"))):
            raise ValueError(f"invalid blank template at {row['id']}")


def check_delivery(root):
    manifest = root / "SHA256SUMS"
    baseline = (BASE / "inputs.sha256").read_bytes()
    if manifest.is_symlink() or manifest.read_bytes() != baseline:
        raise ValueError("manifest differs from the local M7 baseline")
    expected = dict(line.split("  ")[::-1] for line in baseline.decode().splitlines())
    with TemporaryDirectory() as tmp:
        actual = verify(root, Path(tmp) / "journal.json", set(expected))
    if actual != expected:
        raise ValueError("delivery differs from the local M7 baseline")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("delivery", type=Path)
    args = parser.parse_args()
    check_cases(BASE / "cases.csv")
    check_delivery(args.delivery)
    print("Local inputs verified. Independent review and approval remain pending.")
