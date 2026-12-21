"""Offline copy-only migration for the synthetic Notes journey fixture."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SOURCE = Path("/source")
ROOT = Path("/proof")
BACKUP = ROOT / "backup.raw" if sys.argv[1:] == ["prepare"] else Path("/backup.raw")
V2 = "/notes-m4.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checksum(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def raw(disk, name):
    return subprocess.check_output(["debugfs", "-R", "cat " + name, disk],
                                   stderr=subprocess.DEVNULL)


def checked(disk, name):
    sha, data = raw(disk, name).split(b"\n", 1)
    require(digest(data).encode() == sha, "legacy checksum")
    return json.loads(data)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def export(disk):
    state = checked(disk, "/state")
    require(raw(disk, "/volume").decode() == state["volume"], "volume identity")
    app = state["apps"]["dev-org.example.notes"]
    prefix = f"/g{int(app['generation'])}/private/"
    index = checked(disk, prefix + "index")
    records = index["records"]
    rows = records["catalog"]["value"]["rows"]
    require(len(rows) == 10 and len(records) == 11, "unexpected fixture size")
    notes, objects = [], {}
    for row in rows:
        record = records["n." + row["id"]]
        require(record["value"]["id"] == row["id"], "catalog mismatch")
        photo, = record["attachments"]
        ref = photo["attachmentId"]
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", ref), "invalid attachment ID")
        blob = raw(disk, prefix + "blob-" + ref)
        require(len(blob) == photo["size"] and digest(blob) == photo["sha256"], "attachment")
        objects[photo["sha256"]] = base64.b64encode(blob).decode()
        notes.append({"id": row["id"], "revision": record["revision"],
                      "fields": record["value"], "media": record["attachments"]})
    return {"schema": 2, "origin": digest(encode(state)), "objects": objects,
            "notes": notes, "catalog": records["catalog"],
            "metadata": {k: v for k, v in index.items() if k != "records"}}


def validate(doc):
    require(doc["schema"] == 2, "unknown schema")
    rows = doc["catalog"]["value"]["rows"]
    require(len(rows) == len(doc["notes"]) == 10, "invalid count")
    ids, used = set(), set()
    for row, note in zip(rows, doc["notes"], strict=True):
        require(note["id"] == row["id"] == note["fields"]["id"], "wrong note")
        require(note["id"] not in ids, "duplicate note")
        ids.add(note["id"])
        photo, = note["media"]
        key = photo["sha256"]
        data = base64.b64decode(doc["objects"][key], validate=True)
        require(digest(data) == key and len(data) == photo["size"], "corrupt object")
        used.add(key)
    require(used == set(doc["objects"]), "unused object")


def publish(tmp, dest):
    with tmp.open("rb") as f:
        os.fsync(f.fileno())
    os.replace(tmp, dest)
    fd = os.open(dest.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_checked(source, dest, expected):
    tmp = dest.with_suffix(".partial")
    with source.open("rb") as src, tmp.open("xb") as out:
        try:
            shutil.copyfileobj(src, out, 1024 * 1024)
            out.flush()
            require(checksum(tmp) == expected, "disk digest mismatch")
            publish(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)


def verify(disk, migrated):
    expected = export(BACKUP)
    require(export(disk) == expected, "legacy data changed")
    if migrated:
        actual = json.loads(raw(disk, V2))
        validate(actual)
        require(actual == expected, "migration mismatch")
    else:
        require(not raw(disk, V2), "unexpected v2 content")
    print("M64 validated", disk.name, len(expected["notes"]), len(expected["objects"]), migrated)


def prepare():
    source_hash = checksum(SOURCE)
    require(SOURCE.stat().st_size == 256 * 1024**2, "wrong disk size")
    copy_checked(SOURCE, BACKUP, source_hash)
    BACKUP.chmod(0o400)
    doc = export(BACKUP)
    validate(doc)
    tmp = ROOT / "work.raw"
    copy_checked(BACKUP, tmp, source_hash)
    require(not raw(tmp, V2), "already migrated")
    with open("v2.json", "xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(encode(doc))
    subprocess.run(["debugfs", "-w", "-R", "write v2.json " + V2, tmp], check=True)
    subprocess.run(["e2fsck", "-fn", tmp], check=True)
    verify(tmp, True)
    publish(tmp, ROOT / "candidate.raw")
    # Recovery uses a separate destination, never an in-place overwrite.
    copy_checked(BACKUP, ROOT / "restore.raw", source_hash)
    require(checksum(SOURCE) == checksum(BACKUP) == checksum(ROOT / "restore.raw"), "restore")
    verify(ROOT / "restore.raw", False)
    print("M64 backup and restore byte-identical", SOURCE.stat().st_size)


if __name__ == "__main__":
    if sys.argv[1:] == ["prepare"]:
        prepare()
    elif sys.argv[1:] in (["migrated"], ["restored"]):
        verify(Path("data.raw"), sys.argv[1] == "migrated")
    else:
        raise SystemExit("expected prepare, migrated or restored")
