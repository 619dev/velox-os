# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise cold-entry checks against the actual SDK using a synthetic USB registry and localhost."""
import argparse
import json
from pathlib import Path
import socket
import subprocess

from cold_return import Endpoint
from device import require
from entry import KEYS
from fastboot_loopback import CLIENT, exact, frame, reply
from init_restore import PROFILES, QUERIES, SIZE, replay
from rehearse import record
from rescue_visit import prepare, visit


def exchange(args, response):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        selector = "tcp:127.0.0.1:"+str(listener.getsockname()[1])
        with subprocess.Popen([CLIENT, "-s", selector, *args], env={"PATH": "/usr/bin:/bin"},
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as client:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(8)
                    require(exact(peer, 4) == b"FB01", "wrong SDK protocol")
                    peer.sendall(b"FB01")
                    require(frame(peer, 64) == ":".join(args).encode("ascii"), "unexpected SDK command")
                    reply(peer, response)
                stdout, stderr = client.communicate(timeout=8)
                return subprocess.CompletedProcess(args, client.returncode, stdout, stderr)
            finally:
                if client.poll() is None:
                    client.kill()


def getvar(request, missing):
    values = dict(record("recovery-entry"))
    values.update({"has-slot:init_boot_b": "no", "is-logical:init_boot_b": "no",
                   "partition-size:init_boot_b": hex(SIZE)})

    require(len(request) == 2 and request[0] == "getvar" and request[1] in KEYS+QUERIES,
            "unexpected simulated command")
    key = request[1]
    if values[key] is None or key.split(":")[0] in missing:
        return exchange(request, b"FAILGetVar Variable Not found")
    return exchange(request, b"OKAY"+values[key].encode("ascii"))


def simulate(missing, *, witness=None):
    before = Endpoint("simulated", 12, 1, "transport_id:1")
    now = 0
    commands = []

    def command(*args):
        if args == ("devices",):
            return subprocess.CompletedProcess(args, 0, "simulated fastboot\n", "")
        require(args[:2] == ("-s", before.serial), "wrong simulated selector")
        request = args[2:]
        commands.append(request)
        if request == ("reboot",):
            return exchange(request, b"OKAY")
        return getvar(request, missing)

    def scan():
        return [] if now < 0.5 else [{"USB Serial Number": before.serial, "locationID": before.port,
            "IORegistryEntryID": 2, "IORegistryEntryChildren": [
                {"bInterfaceClass": 255, "bInterfaceSubClass": 66, "bInterfaceProtocol": 3}]}]

    def pause(seconds):
        nonlocal now
        now += seconds

    result = visit(before, command, scan, lambda: now, pause, witness=witness)
    expected = KEYS*2+(KEYS+QUERIES)*2+KEYS*2
    require(commands == [("getvar", key) for key in expected]+[("reboot",)] and
            result["usb_queries"] and result["usb_queries"]["missing"] == list(missing)
            and result["reboot_accepted"], "SDK drill mismatch")
    if witness is not None:
        require(result['restarted_worker_matches'], 'restarted witness failed')
    return len(expected)


def run(backup, gpt):
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "different SDK")
    old, images = prepare(backup, gpt)
    results = []
    for missing in PROFILES:
        count = simulate(missing)
        checks = replay(backup, images["init_boot"], missing)
        require(checks == [False, False, True], "unexpected modeled restore")
        results.append(dict(missing=missing, getvar_requests=count, simulated_reboots=1,
                            explicit_failure_detected=True, false_ok_detected=True, restored=True))
    require(prepare(backup, gpt) == (old, images), "backup changed")
    return dict(client=version, cases=results, modeled_usb=True, modeled_storage=True,
                phone_contacted=False, physical_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup.resolve(), args.gpt.resolve()), indent=2))
