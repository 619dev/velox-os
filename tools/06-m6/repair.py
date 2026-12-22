"""Explicit offline rescue. Pin the last confirmed checkpoint outside the slot store."""
from selector import Selector, State
import hashlib


def pin(selector):
    state = selector.read()
    if state != State(state.active) or not selector.valid(state.active):
        raise ValueError("unconfirmed or invalid root")
    return hashlib.sha256((selector.base / "state").read_bytes()).hexdigest()


def repair(selector, checkpoint, trusted):
    # Both directories are private, quiescent and single-writer.
    backup = Selector(checkpoint, selector.digests)
    if hashlib.sha256((backup.base / "state").read_bytes()).hexdigest() != trusted:
        raise ValueError("unexpected checkpoint")
    state = backup.read()
    if state != State(state.active) or not selector.valid(state.active):
        raise ValueError("unsafe repair")
    try:
        current = selector.read()
    except (FileNotFoundError, ValueError, TypeError):
        selector.save(state)
    else:
        if current != state:
            raise ValueError("live state conflict")
    if selector.read() != state:
        raise ValueError("repair readback")
    return state.active
