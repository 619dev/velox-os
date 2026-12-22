"""Run one continuous campaign with a fresh worker for every forced stop."""
import os
from pathlib import Path
import signal
import sys
import time

from migrate import checksum, require
from selector import Selector, State
from vault import Vault

POINTS = ("volume", "partial", "synced", "renamed", "repaired", "committed")


def stop(vault, generation, point):
    def interrupt(stage):
        if stage == point:
            os.kill(os.getpid(), signal.SIGKILL)

    pid = os.fork()
    if not pid:
        vault.recover(generation, interrupt)
        os._exit(1)
    result = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    require(result == -signal.SIGKILL, "missed fault " + point)


def run(seconds):
    require(seconds > 0 and os.path.ismount("/anchor") and os.path.ismount("/media"), "mounts")
    media = Path("/media")
    trusted = Path("/anchor/store")
    vault = Vault(media, trusted)
    vault.provision()
    vault.base.write_bytes(bytes(1024 * 1024))
    root = media / "B.raw"
    root.write_bytes(b"synthetic root")
    hashes = {"B": checksum(root)}
    Selector(media, hashes).save(State("B"))
    start = time.monotonic()
    previous = start
    generation = 0
    print("generation,elapsed_s,stops,replay_denials")
    while time.monotonic() - start < seconds:
        generation += 1
        vault.live.write_bytes(generation.to_bytes(8, "big") + bytes(1024*1024 - 8))
        target = checksum(vault.live)
        vault.seal(generation, hashes, None, {})
        (media / "state").write_bytes(b"torn")
        with vault.live.open("r+b") as f:
            f.truncate(4096)
        vault.authorize(generation)
        for point in POINTS:
            stop(Vault(media, trusted), generation, point)
        vault = Vault(media, trusted)
        require(vault.ready(generation)["target"] == target, "wrong target")
        for old, reason in [(generation-1, "stale generation"), (generation, "recovery not authorized")]:
            try:
                vault.recover(old)
            except ValueError as exc:
                require(str(exc) == reason, "unexpected rejection")
            else:
                raise AssertionError("accepted replay")
        # Pace writes to the local Docker disk. No pause or resume between generations.
        time.sleep(max(0, previous + 1 - time.monotonic()))
        now = time.monotonic()
        require(now - previous < 30, "interrupted campaign")
        previous = now
        print(f"{generation},{now-start:.3f},{len(POINTS)},2")


if __name__ == "__main__":
    run(int(sys.argv[1]))
