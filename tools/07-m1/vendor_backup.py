# SPDX-License-Identifier: AGPL-3.0-only
"""Private backup of one UFS candidate block. No on-device restore or writes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile

from boot_backup import ROOT, private_file
from device import adb, require
from rehearse import record
from vendor_buffer import UFS_BLOCK, replay
from vendor_sample import PART, session
from vendor_placement import placement


def metadata(data, capacity):
    size = len(data)
    require(size in (512, 4096) and type(capacity) is int and
            (UFS_BLOCK+1)*size <= capacity < 2**50 and capacity % size == 0, "invalid geometry")
    return dict(format=1, partition="oplusreserve1", block=UFS_BLOCK, size=size,
                capacity=capacity, slot="b", build=record("receipt")["build"],
                sha256=hashlib.sha256(data).hexdigest())


def verified_backup(folder):
    info = folder.lstat()
    require(folder.is_absolute() and folder.resolve() == folder and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077, "unsafe folder")
    manifest = folder / "manifest.json"
    block = folder / "candidate.bin"
    require(private_file(manifest) < 16384 and private_file(block) in (512, 4096), "invalid files")
    data = block.read_bytes()
    meta = json.loads(manifest.read_bytes())
    require(isinstance(meta, dict) and meta == metadata(data, meta.get("capacity")), "invalid backup")
    return data, meta


def historical_status(old, first, second):
    """Historical blocks are evidence only. Never infer permission to roll back."""
    require(all(type(x) is bytes and len(x) == len(old) for x in (old, first, second))
            and len(old) in (512, 4096), "incomplete candidate")
    if first != second:
        return "unstable"
    if first == old:
        return "no_change"
    if first == replay(len(old), old):
        return "consistent_with_prefix_update"
    return "unexplained_change"


def load(folder):
    return verified_backup(folder)[0]


def store(data, capacity):
    meta = metadata(data, capacity)
    require(ROOT.resolve() == ROOT, "unexpected backup root")
    folder = Path(tempfile.mkdtemp(prefix="private-vendor-b-", dir=ROOT))
    try:
        for name, content in (("candidate.bin", data), ("manifest.json", json.dumps(meta).encode())):
            with (folder / name).open("xb") as f:
                os.fchmod(f.fileno(), 0o600)
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
        require(verified_backup(folder) == (data, meta), "local verification failed")
    except BaseException:
        shutil.rmtree(folder)
        raise
    return folder


def capture(run=adb):
    root, check = session(run)
    before = check()
    path, _, size, capacity = before
    cmd = (f'set -o pipefail; test -b {path} && test "$(readlink -f {PART})" = {path} && '
           f'dd if={path} bs={size} skip={UFS_BLOCK} count=1 2>/dev/null | ')
    data = base64.b64decode("".join(root(cmd+"base64").split()), validate=True)
    require(len(data) == size, "short or extra block data")
    require(root(cmd+"sha256sum").split() == [hashlib.sha256(data).hexdigest(), "-"],
            "device readback mismatch")
    require(check() == before, "device changed")
    return store(data, capacity)


def rehearse(folder):
    data, meta = verified_backup(folder)
    size = len(data)
    # Anonymous local scratch file only. No caller-supplied destination.
    offset = UFS_BLOCK * size
    model = record("vendor-placement")
    destination = placement(size, size, meta["block"], meta["capacity"])
    require(destination == offset == model["modeled_sparse_byte_offsets"][str(size)] and
            model["ordinary_first_block"] != meta["block"] and
            model["skip_reaches_block_writer"] is False, "unexpected modeled write range")
    # Populate even the skipped blocks so zeroing them cannot pass unnoticed.
    left, right = bytes([0xa5])*offset, bytes([0x5a])*size
    trials = {"empty": 0, "partial": size//2, "full": size}
    changed = {}
    with tempfile.TemporaryFile(dir=folder) as scratch:
        for name, length in trials.items():
            prepared = replay(size, data[:length])
            changed[name] = prepared != data
            scratch.seek(0)
            scratch.write(left + prepared + right)
            scratch.seek(0)
            require(scratch.read() == left + prepared + right, "invalid local fixture")
            scratch.seek(destination)
            require(scratch.write(data) == size, "short local restore")
            scratch.flush()
            os.fsync(scratch.fileno())
            scratch.seek(0)
            require(scratch.read() == left + data + right, "incorrect restore or surrounding blocks changed")
    require(verified_backup(folder) == (data, meta), "backup changed during rehearsal")
    return dict(backup_verified=True, local_restore_verified=True, modeled_change=changed,
                historical_rollback_allowed=False,
                skipped_blocks_preserved=True, device_restore_verified=False,
                runtime_block_selection_verified=False, persistent_write_ruled_out=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--capture", action="store_true", help="requires separate root read and backup consent")
    mode.add_argument("--rehearse", type=Path, help="offline private folder")
    args = parser.parse_args()
    folder = capture() if args.capture else args.rehearse.absolute()
    print(folder)
    print(json.dumps(rehearse(folder), sort_keys=True))
