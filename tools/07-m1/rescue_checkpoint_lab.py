# SPDX-License-Identifier: AGPL-3.0-only
"""Restart the host around one localhost-only original restore, with no USB commands."""
import argparse
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from boot_restore_loopback import exercise
from cold_return import Endpoint
from device import require
import init_restore_session as session
from init_restore import SIZE, QUERIES
from init_restore_session_lab import simulated_usb
from rehearse import record
import rescue_checkpoint as checkpoint
from restore_geometry import BLOCK, read_at, receive

BEFORE = Endpoint("simulated", 12, 1, "transport_id:1")
AFTER = Endpoint("simulated", 12, 3, "transport_id:3")


def worker(root, backup, gpt, step, interrupt):
    # Keep crash debris inside the parent's private temporary directory.
    tempfile.tempdir = str(root)
    checkpoint.ROOT = root
    command, scan = simulated_usb(())
    with patch.object(session, "sdk", command), patch.object(session, "registry", scan), \
         patch.object(session, "endpoint", return_value=BEFORE if step == "arm" else AFTER), \
         patch.object(session, "observe", return_value=record("return-baseline")):
        if step == "arm":
            trial = session.RescueSession(backup, gpt)
            folder = trial.save_checkpoint()
            require(BEFORE.serial.encode() not in checkpoint.read(folder, False), "serial in checkpoint")
            return
        folder, = root.glob("private-rescue-*")
        if step == "read":
            try:
                session.RescueSession.resume(folder, backup, gpt)
            except ValueError as exc:
                require(str(exc) == "not in expected rescue state", "unexpected refusal")
            else:
                raise ValueError("retry permitted")
            trial = session.RescueSession.resume(folder, backup, gpt, readback=True)
            require(trial._before == BEFORE and trial._state == "uncertain", "not readback-only")
            with (root/"model").open("rb") as disk:
                exact = read_at(disk, BLOCK, SIZE) == trial._raw
                require(exact != interrupt, "unexpected recovery bytes")
            return
        require(step == "send", "invalid restart phase")
        trial = session.RescueSession.resume(folder, backup, gpt)
        entry = trial._images["init_boot"]
        with (root/"model").open("xb+") as disk:
            disk.write(bytes(BLOCK)+trial._raw.translate(bytes(reversed(range(256))))+bytes(BLOCK))

            def write(name, payload):
                require(name == "init_boot" and payload == trial._raw, "different staged image")
                receive(disk, (BLOCK, SIZE), entry["sha256"], payload, interrupt=interrupt)
                return True  # Also exercise a false positive from the simulated target.

            def send(serial, path):
                require(serial == BEFORE.serial, "unexpected selector")
                checkpoint.read(folder, True)
                trace, result = exercise(path.parent, "init_boot", entry, receiver=write, receipt=True)
                require(trace == ["getvar:"+key for key in QUERIES] and session.acknowledged(result),
                        "unexpected SDK status")
                if interrupt:
                    os._exit(73)  # Lost host after OKAY, before the session sees it.
                return result

            result = trial._restore("RESTORE ORIGINAL init_boot_b ONCE", command, scan, send)
            require(result["readback_pending"], "missing readback requirement")


def run(backup, gpt):
    context = multiprocessing.get_context("spawn")
    for interrupt in (False, True):
        with tempfile.TemporaryDirectory(dir=checkpoint.ROOT) as tmp:
            for step in ("arm", "send", "read"):
                proc = context.Process(target=worker, args=(Path(tmp), backup, gpt, step, interrupt))
                proc.start()
                proc.join(90)
                if proc.is_alive():
                    proc.kill()
                    proc.join()
                    raise ValueError("restart test timed out")
                require(proc.exitcode == (73 if interrupt and step == "send" else 0), "restart phase failed")
                proc.close()
    return dict(host_processes=6, forced_exits=1, interrupted_readback_detected=True,
                exact_readbacks=1, blocked_retries=2, android_simulated=True, usb_simulated=True,
                storage_simulated=True, phone_contacted=False, physical_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup.resolve(), args.gpt.resolve()), indent=2))
