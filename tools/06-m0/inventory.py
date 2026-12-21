"""Summarize guest boot logs and ext4 metadata. No device or disk writes."""
import argparse
from collections import Counter
from pathlib import Path
import re


def inventory(logs, filesystem):
    disks = Counter()
    events = Counter()
    for index in range(1, 43):
        text = (logs / f"{index}.log").read_text(errors="replace")
        if "reboot: Power down" not in text:
            raise ValueError(f"incomplete boot {index}")
        sizes = {}
        for disk, blocks, size in re.findall(
                r"virtio_blk .*?\[(vd[ab])\] (\d+) (\d+)-byte logical blocks", text):
            if disk in sizes:
                raise ValueError(f"duplicate disk record in boot {index}")
            sizes[disk] = int(blocks) * int(size)
        if sizes.keys() != {"vda", "vdb"}:
            raise ValueError(f"incomplete disk layout in boot {index}")
        disks[sizes["vda"], sizes["vdb"]] += 1
        events.update(set(re.findall(r"V42 event=(\w+) service=battery\b", text)))
    if len(disks) != 1:
        raise ValueError("inconsistent disk layouts")
    root, data = next(iter(disks))
    fields = dict(re.findall(r"^(Block count|Free blocks|Block size):\s+(\d+)$",
                             filesystem.read_text(), re.MULTILINE))
    block = int(fields["Block size"])
    if block * int(fields["Block count"]) != root:
        raise ValueError("root size mismatch")
    print("boots", sum(disks.values()))
    for event, n in sorted(events.items()):
        print("boots_with_battery_event", event, n)
    print("root_bytes", root)
    print("data_bytes", data)
    print("root_free_bytes_including_reserved", block * int(fields["Free blocks"]))
    print("two_root_slots_plus_data_and_data_backup_bytes", 2 * (root + data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", type=Path)
    parser.add_argument("filesystem", type=Path)
    args = parser.parse_args()
    inventory(args.logs, args.filesystem)
