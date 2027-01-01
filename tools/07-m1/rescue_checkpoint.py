# SPDX-License-Identifier: AGPL-3.0-only
"""Private, opt-in recovery continuity on the same Mac. Never stores consent."""
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from pathlib import Path

from boot_backup import ROOT, private_file
from cold_return import Endpoint
from device import require
from gpt_backup import encode

READY = "ready.json"
SPENT = "spent.json"


def sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def binding(folder, before, old, images, salt):
    info = folder.lstat()
    require(folder.resolve() == folder and folder.parent == ROOT and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "unsafe rescue folder")
    require(isinstance(salt, str) and re.fullmatch("[a-f0-9]{64}", salt)
            and re.fullmatch("[A-Za-z0-9._-]{1,128}", before.serial)
            and type(before.port) is int and before.port > 0
            and type(before.instance) is int and before.instance > 0
            and isinstance(before.token, str) and re.fullmatch("transport_id:[0-9]+", before.token),
            "invalid session identity")
    public = dict(version=1, salt=salt, port=before.port, instance=before.instance, token=before.token)
    # Local consistency only. A party able to rewrite the folder is not trusted by this check.
    material = json.dumps([public, str(folder), info.st_ino, before.serial, images], sort_keys=True).encode()
    tag = hashlib.sha256(material+b"\0"+encode(old)).hexdigest()
    return json.dumps(dict(public, binding=tag), sort_keys=True).encode()


def save(before, old, images):
    folder = Path(tempfile.mkdtemp(prefix="private-rescue-", dir=ROOT))
    raw = binding(folder, before, old, images, secrets.token_hex(32))
    with (folder/READY).open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        require(stream.write(raw) == len(raw), "short checkpoint")
        stream.flush()
        os.fsync(stream.fileno())
    sync(folder)
    sync(ROOT)
    return folder, raw


def read(folder, spent):
    name = SPENT if spent else READY
    require(folder.parent == ROOT and folder.resolve() == folder and
            {p.name for p in folder.iterdir()} == {name}, "not in expected rescue state")
    path = folder/name
    require(0 < private_file(path) < 1024, "unexpected checkpoint size")
    return path.read_bytes()


def reopen(folder, serial, port, old, images, *, spent=False):
    raw = read(folder, spent)
    state = json.loads(raw)
    before = Endpoint(serial, port, state["instance"], state["token"])
    require(raw == binding(folder, before, old, images, state["salt"]), "different rescue baseline")
    return before, raw


def consume(folder, raw):
    require(read(folder, False) == raw, "checkpoint changed")
    # Two fresh processes may both have checked the same record. Only one
    # can move the sole source name. No send until the rename is durable.
    (folder/READY).rename(folder/SPENT)
    sync(folder)
    require(read(folder, True) == raw, "checkpoint changed during claim")
