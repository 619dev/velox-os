# SPDX-License-Identifier: AGPL-3.0-only
"""Rebuild measured A-slot OTA extents in a private directory. No phone access."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

from boot_backup import PARTS, ROOT
from device import require
from extract import unpack
import gpt_backup
from layout import layout
from rehearse import record
from slot_compare import layout as geometry
from slot_extents import OLDER, plan, read_manifest


def sources(observed, samples):
    require(observed["active_slot"] == "b" and set(observed["pairs"]) == set(samples),
            "unexpected measurement set")
    selected = {}
    for part, (size, refs) in samples.items():
        pair = observed["pairs"][part]
        expected = "12.11" if part == "recovery" else "11.7"
        require(pair["a"] == expected and pair["b"] == ("neither" if part == "init_boot" else "12.11")
                and pair["equal"] is (part == "recovery") and pair["bytes"] == size, "profile changed: "+part)
        if part in PARTS:
            digest, = [h for h in refs if refs[h] == expected]
            selected[part] = dict(size=size, sha256=digest)
    require(set(selected) == set(PARTS), "incomplete reconstruction")
    return selected


def rebuild(gpt, current, older, images):
    tables = {u: gpt_backup.replay_unit(**s) for u, s in gpt_backup.load(gpt.resolve()).items()}
    sizes = geometry(tables)
    old = read_manifest(older, OLDER)
    samples = plan(read_manifest(current, record("receipt")["zip_sha256"]), old, sizes)
    selected = sources(record("slot-extents"), samples)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        folder = Path(tmp)/"images"
        folder.mkdir(mode=0o700)
        with zipfile.ZipFile(older) as archive:
            unpack(archive, old, folder)
        layout({"partitions": old}, folder)
        # Slot A already uses the newer recovery. Keep the older recovery separate.
        (folder/"recovery.img").rename(Path(tmp)/"unused-recovery.img")
        src = images/"recovery.img"
        require(not src.is_symlink() and src.is_file() and src.stat().st_size == selected["recovery"]["size"],
                "unexpected recovery")
        shutil.copyfile(src, folder/"recovery.img")
        headers = layout({"partitions": selected}, folder)
        tail = {name: sizes[name+"_a"][2]-selected[name]["size"] for name in PARTS}
        require({k: n for k, n in tail.items() if n} == {"vbmeta": 53248}, "unknown partition gap")
        manifest = dict(slot="a", images=selected, unobserved_tail_bytes=tail, device_restore_verified=False)
        (folder/"extents.json").write_text(json.dumps(manifest, indent=2)+"\n")
        for path in folder.iterdir():
            path.chmod(0o600)
        dest = ROOT/("private-ota-extents-a-"+Path(tmp).name)
        require(not dest.exists() and not dest.is_symlink(), "output exists")
        folder.rename(dest)
    return dest, dict(slot="a", headers=headers, unobserved_tail_bytes=tail, verified_extents=len(headers),
                      complete_partitions=sum(not n for n in tail.values()), device_restore_verified=False,
                      boot_verified=False, phone_contacted=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for key in ("gpt", "current", "older", "images"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    dest, report = rebuild(**vars(args))
    print(dest)
    print(json.dumps(report, indent=2))
