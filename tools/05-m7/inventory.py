"""Pair binary versions with Debian source identifiers and installed notices."""
import csv
from email.parser import Parser
import hashlib
from pathlib import Path
import re
import sys


def inventory(root, baseline):
    installed = {}
    for paragraph in (root / "status").read_text().strip().split("\n\n"):
        entry = Parser().parsestr(paragraph)
        if entry["Status"] != "install ok installed":
            continue
        name, version, arch = entry["Package"], entry["Version"], entry["Architecture"]
        source = entry.get("Source", name)
        match = re.fullmatch(r"([\w.+-]+)(?: \(([^)]+)\))?", source)
        if not match or (name, version, arch) in installed:
            raise ValueError(name)
        installed[name, version, arch] = (match[1], match[2] or version)
    expected = [tuple(line.split()) for line in baseline.read_text().splitlines()]
    if set(expected) != set(installed) or len(expected) != len(installed):
        raise ValueError(f"package list differs: {list(set(expected)^set(installed))[:3]}")
    docs = (root / "doc").resolve()
    for key in expected:
        notice = (docs / key[0] / "copyright").resolve()
        if not notice.is_relative_to(docs) or not notice.is_file() or not notice.stat().st_size:
            yield (*key, *installed[key], "missing", "")
        else:
            yield (*key, *installed[key], str(notice.relative_to(docs)),
                   hashlib.sha256(notice.read_bytes()).hexdigest())


if __name__ == "__main__":
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("package version arch source source_version notice sha256".split())
    writer.writerows(inventory(Path(sys.argv[1]), Path("/baseline/packages.txt")))
