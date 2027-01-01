# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only identity handoff across independent cold rescue workers, with one authorized return."""
import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile

from cold_return import Endpoint, endpoint
from device import require
from fastboot_rejoin import identify
from init_rescue import sdk
from init_rescue_check import after_return, pinned_reader
from rehearse import record
from rescue_checkpoint import ROOT, binding
from rescue_visit import prepare, visit, wait_android
from return_audit import observe
from usb_watch import registry


def seal(folder, before, old, images, salt):
    # This record cannot be accepted as a write-capable recovery checkpoint.
    return binding(folder, before, old, {"visit_only": images}, salt)


def match(raw, folder, identity, old, images, instance):
    serial, port, current = identity
    state = json.loads(raw)
    before = Endpoint(serial, port, state["instance"], state["token"])
    require(current == instance and before.instance != current and
            raw == seal(folder, before, old, images, state["salt"]), "different rescue visit")


def anonymous(stream):
    info = os.fstat(stream.fileno())
    require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o077 and info.st_uid == os.getuid()
            and info.st_nlink == 0, "expected private anonymous file")


def worker(mode, folder, backup, gpt, instance):
    anonymous(sys.stdout if mode.endswith("baseline") else sys.stdin)
    old, images = prepare(backup, gpt)
    if mode == "baseline":
        before = endpoint()
        require(observe(old, images, pinned_reader(before)) == record("return-baseline")
                and endpoint() == before, "different original Android")
    elif mode == "model-baseline":
        before = Endpoint("simulated", 12, 1, "transport_id:1")
    else:
        raw = sys.stdin.buffer.read(1025)
        require(0 < len(raw) <= 1024, "unexpected visit size")
        if mode == "model-bootloader":
            identity = ("simulated", 12, 2)
        else:
            require(mode == "bootloader", "unknown worker")
            identity = identify(sdk, registry)
        match(raw, folder, identity, old, images, instance)
        sys.stdout.buffer.write(b"match")
        return
    sys.stdout.buffer.write(seal(folder, before, old, images, secrets.token_hex(32)))


def invoke(mode, folder, backup, gpt, instance, *, input_file, output_file):
    cmd = [sys.executable, "-B", str(Path(__file__).resolve()), str(backup), str(gpt),
           "--worker", mode, "--folder", str(folder), "--instance", str(instance)]
    result = subprocess.run(cmd, stdin=input_file, stdout=output_file, stderr=subprocess.DEVNULL,
                            timeout=40, check=True)
    return result.stdout


def run(backup, gpt, notify, *, model):
    old, images = prepare(backup, gpt)
    version = sdk("--version")
    require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
            [record("fastboot-loopback")["client"]], "different SDK")
    before = Endpoint("simulated", 12, 1, "transport_id:1") if model else endpoint()
    prefix = "model-" if model else ""
    with tempfile.TemporaryDirectory(dir=ROOT) as directory:
        folder = Path(directory)
        with tempfile.TemporaryFile(dir=folder) as stream:
            anonymous(stream)
            invoke(prefix+"baseline", folder, backup, gpt, 0,
                   input_file=subprocess.DEVNULL, output_file=stream)
            stream.seek(0)
            raw = stream.read(1025)
            require(0 < len(raw) <= 1024 and raw == seal(folder, before, old, images, json.loads(raw)["salt"]),
                    "baseline worker mismatch")

            def witness(instance):
                stream.seek(0)
                return invoke(prefix+"bootloader", folder, backup, gpt, instance,
                              input_file=stream, output_file=subprocess.PIPE) == b"match"

            if model:
                from rescue_visit_loopback import simulate
                count = simulate((), witness=witness)
                result = dict(simulated_getvars=count, simulated_reboots=1, restarted_worker_matches=True,
                              android_simulated=True, usb_simulated=True, phone_contacted=False,
                              physical_restore_verified=False)
            else:
                require(endpoint() == before, "Android changed before cold entry")
                notify("ready")
                result = visit(before, witness=witness)
                notify("return accepted")
    require(not folder.exists(), "temporary directory remains")
    if not model:
        wait_android(before)
        result["android"] = after_return(before, old, images)
        result["profile_verified"] = result["usb_queries"] is not None
    require(prepare(backup, gpt) == (old, images), "backups changed")
    return dict(result, anonymous_record_closed=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--simulate", action="store_true")
    mode.add_argument("--cold-entry-and-return", action="store_true")
    mode.add_argument("--worker", choices=("baseline", "bootloader", "model-baseline", "model-bootloader"),
                      help=argparse.SUPPRESS)
    parser.add_argument("--folder", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--instance", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.worker:
            worker(args.worker, args.folder, args.backup, args.gpt, args.instance)
        else:
            result = run(args.backup.resolve(), args.gpt.resolve(), lambda s: print(s, flush=True),
                         model=args.simulate)
            print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        parser.exit(1, "Visit incomplete. Check the current state before any further action.\n")
