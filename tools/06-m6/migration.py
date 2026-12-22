"""Restartable migration of a quiescent M4 fixture in a private lab directory."""
import os
from pathlib import Path
import subprocess
import tempfile

import migrate as m


def fsck(image):
    subprocess.run(["e2fsck", "-fn", image], check=True, stdout=subprocess.DEVNULL)


def inject(image, name, content):
    with tempfile.NamedTemporaryFile(dir=".") as src:
        src.write(content)
        src.flush()
        subprocess.run(["debugfs", "-w", "-R", f"write {src.name} {name}", image],
                       check=True, stdout=subprocess.DEVNULL)
    m.require(m.raw(image, name) == content, "injection mismatch")


def migrate(backup, trusted, dest, hook=lambda stage, *args: None):
    tmp = dest.with_suffix(".migrating")
    m.require(len({p.resolve() for p in (backup, tmp, dest)}) == 3, "alias")
    m.require(m.checksum(backup) == trusted, "backup changed")
    doc = m.export(backup)
    m.validate(doc)
    encoded = m.encode(doc)
    tmp.unlink(missing_ok=True)
    if dest.exists() and m.checksum(dest) != trusted:
        # An interrupted commit may have completed. Never replace later user writes.
        fsck(dest)
        m.require(m.raw(dest, m.V2) == encoded and m.export(dest) == doc, "live conflict")
        return
    with backup.open("rb") as src, tmp.open("xb") as out:
        while chunk := src.read(1048576):
            out.write(chunk)
            hook("copy")
    m.require(m.checksum(tmp) == trusted and not m.raw(tmp, m.V2), "wrong source")
    hook("partial-v2", tmp, encoded)
    inject(tmp, m.V2, encoded)
    fsck(tmp)
    m.require(m.export(tmp) == doc, "legacy changed")
    with tmp.open("rb") as f:
        os.fsync(f.fileno())
    hook("synced")
    m.publish(tmp, dest)
    hook("published")
