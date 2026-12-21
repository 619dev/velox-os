"""Cross-check finished, local M4 runs without publishing raw guest logs."""
import csv
from pathlib import Path
import re
import sys

from migrate import checksum, require


def report(root):
    prep = (root / "prepare.log").read_text()
    require("M64 backup and restore byte-identical 268435456" in prep, "backup")
    require("M64 validated work.raw 10 1 True" in prep, "candidate")
    require(checksum(root / "backup.raw") == checksum(root / "restore.raw"), "restore")
    rows = []
    indexes = set()
    for mode, version, migrated in [("current", "0.5", True), ("rollback", "0.3", True),
                                     ("restored", "0.3", False)]:
        folder = root / mode
        boot = (folder / "boot.log").read_text()
        host = (folder / "1/host.log").read_text()
        serial = (folder / "1/serial.log").read_text(errors="replace")
        require(boot.splitlines()[-1] == "PASS journey 1 exit=0", mode)
        require("root.raw: OK" in boot and "reboot: Power down" in serial, "boot")
        require(host.index("V5 storage.get OK") < host.index("V5 files.read OK"), "read")
        require(f"M64 validated data.raw 10 1 {migrated}" in boot, "schema")
        index, = re.findall(r"verified bodies and JPEG 10 ([0-9a-f]{64})", boot)
        indexes.add(index)
        rows.append([mode, version, 10, 10, int(migrated), "PASS", "PASS"])
    require(len(indexes) == 1, "legacy index changed")
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow("case system notes jpeg_refs v2_present ui_read fsck".split())
    writer.writerows(rows)


if __name__ == "__main__":
    report(Path(sys.argv[1]))
