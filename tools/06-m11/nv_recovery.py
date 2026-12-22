"""Single-writer recovery of interrupted head publication against a pinned TPM NV digest."""
import argparse
import hashlib
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m10"))
from nv_guard import GuardedVault, read_nv
from vault import sync_dir


def select(directory, pin):
    for name in ("head", "previous"):
        path = directory / name
        if path.is_symlink():
            raise ValueError("unexpected link")
        if path.is_file() and hashlib.sha256(path.read_bytes()).digest() == pin:
            return path
    raise ValueError("no matching head")


def reconcile(store):
    # Never write the NV index on recovery. A lost publication may be retried
    # only from the last independently committed state.
    directory = store.head.parent
    source = select(directory, store.read_pin())
    if source != store.head:
        os.replace(source, store.head)
        sync_dir(directory)
    return store.read()


def transition(store, operation, publish, hook=lambda point: None):
    directory = store.head.parent
    reconcile(store)
    previous = directory / "previous"
    previous.unlink(missing_ok=True)
    os.link(store.head, previous)
    sync_dir(directory)
    hook("saved")
    operation()
    hook("replaced")
    publish(hashlib.sha256(store.head.read_bytes()).digest())
    hook("published")
    store.read()
    previous.unlink()
    sync_dir(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read-only hardware review")
    parser.add_argument("name")
    parser.add_argument("media", type=Path)
    parser.add_argument("authority", type=Path)
    parser.add_argument("generation", type=int)
    args = parser.parse_args()
    pin = read_nv(args.name)
    selected = select(args.authority, pin)
    store = GuardedVault(args.media, args.authority, lambda: read_nv(args.name))
    store.head = selected
    head, record = store.checked(args.generation)
    if head["status"] == "consumed":
        store.ready(args.generation)
    elif head["status"] not in ("sealed", "restoring"):
        raise ValueError("unexpected recovery phase")
    print(selected.name, head["status"], "generation", args.generation)
