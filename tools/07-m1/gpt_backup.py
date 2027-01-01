# SPDX-License-Identifier: AGPL-3.0-only
"""Private paired GPT metadata backup. Replay only in anonymous local files."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import tempfile

from boot_backup import ROOT, private_file
from cold_return import endpoint
from device import adb, require
from installed_firmware import inspect, links, LUNS, read_table, summarize
from rehearse import record
from ufs_snapshot import collect

UNITS = tuple(range(6))


def verified_mapping(root):
    disks = {}
    status = collect(root, disk_map=disks)
    require(status == dict(record("ufs-snapshot"), extra_units={}) and set(disks) == set(UNITS),
            "unexpected UFS configuration")
    nodes, selected = links(root, LUNS)
    require(all(disks[k] == disk for k, disk in selected.items()), "different boot disks")
    return disks, nodes, status['boot_lun_enabled']


def mapping(root):
    disks, nodes, _ = verified_mapping(root)
    return disks, nodes


def sample(root):
    disks, nodes = mapping(root)
    snapshots = {}
    tables = {}
    for unit in UNITS:
        disk = disks[unit]
        require(root(f"test -f /sys/class/block/{disk}1/partition && echo yes || echo no") == "yes",
                "partition evidence missing")
        snapshot = {}
        tables[unit] = read_table(root, disk, snapshot=snapshot)
        snapshots[unit] = snapshot
    require(mapping(root) == (disks, nodes), "mapping changed")
    boot = summarize({k: tables[k] for k in (1, 2, 4)}, nodes)
    require(boot["modeled_slot"] == "b", "unexpected GPT slot")
    return snapshots


def replay_unit(sector, last, chunks):
    require(type(sector) is int and sector in (512, 4096) and type(last) is int
            and 4 < last < 2**50//sector and len(chunks) == 4, "invalid snapshot")
    # Pack the four extents into scratch space, never seek to device offsets.
    with tempfile.TemporaryFile() as scratch:
        index = {}
        for lba, raw in chunks.items():
            require(type(lba) is int and 1 <= lba <= last and type(raw) is bytes
                    and 0 < len(raw) <= 32768 and len(raw) % sector == 0, "invalid extent")
            index[lba] = scratch.tell()
            require(scratch.write(raw) == len(raw), "short scratch write")
        scratch.flush()
        os.fsync(scratch.fileno())

        def read(lba, count):
            require(lba in index and len(chunks[lba]) == count*sector, "wrong extent")
            scratch.seek(index.pop(lba))
            raw = scratch.read(count*sector)
            require(raw == chunks[lba], "scratch mismatch")
            return raw

        table = inspect(read, sector, last)
        require(not index, "unused extent")
        return table


def encode(snapshots):
    require(set(snapshots) == set(UNITS), "incomplete unit set")
    data = {}
    for unit, item in snapshots.items():
        replay_unit(**item)
        data[str(unit)] = dict(item, chunks={str(k): base64.b64encode(v).decode()
                                             for k, v in item["chunks"].items()})
    return json.dumps(dict(version=1, slot="b", units=data), sort_keys=True).encode()


def load(folder):
    info = folder.lstat()
    require(folder.resolve() == folder and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, "not a private directory")
    path = folder / "metadata.json"
    check = folder / "metadata.sha256"
    require(private_file(path) < 1 << 20 and private_file(check) == 64, "invalid backup files")
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == check.read_text(), "metadata changed")
    data = json.loads(raw)
    require(set(data["units"]) == set(map(str, UNITS)), "missing unit")
    snapshots = {}
    for key, item in data["units"].items():
        chunks = {int(k): base64.b64decode(v, validate=True) for k, v in item["chunks"].items()}
        snapshots[int(key)] = dict(item, chunks=chunks)
    require(encode(snapshots) == raw, "noncanonical metadata")
    return snapshots


def replay(folder):
    snapshots = load(folder)
    return dict(units=len(snapshots), primary_and_backup_verified=True,
                local_replay_verified=True, device_restore_verified=False)


def store(snapshots):
    data = encode(snapshots)
    require(ROOT.resolve() == ROOT, "unexpected output location")
    folder = Path(tempfile.mkdtemp(prefix="private-gpt-b-", dir=ROOT))
    for name, raw in (("metadata.json", data), ("metadata.sha256", hashlib.sha256(data).hexdigest().encode())):
        with (folder/name).open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    replay(folder)
    return folder


def capture():
    before = endpoint()
    token = before.token.split(":")[1]

    def root(cmd):
        return adb("-t", token, "shell", "su -c " + shlex.quote(cmd)).strip()

    first = sample(root)
    require(first == sample(root) and endpoint() == before, "different GPT snapshots or device")
    return store(first)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true", help="only with explicit permission to save GPT")
    mode.add_argument("--replay", type=Path)
    args = parser.parse_args()
    folder = capture() if args.capture else args.replay.absolute()
    print(folder)
    print(json.dumps(replay(folder)))
