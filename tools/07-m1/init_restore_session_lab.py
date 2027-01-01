# SPDX-License-Identifier: AGPL-3.0-only
"""Loopback-only restore drill with simulated Android baseline and no USB access."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

from boot_restore_loopback import exercise
from cold_return import Endpoint
from device import require
import init_restore_session as session
from init_restore import PROFILES, QUERIES, SIZE
from rehearse import record
from rescue_visit_loopback import getvar
from restore_geometry import BLOCK, read_at, receive


def simulated_usb(missing):
    version_query = session.sdk

    def command(*args):
        if args == ("--version",):
            return version_query(*args)
        if args == ("devices",):
            return subprocess.CompletedProcess(args, 0, "simulated fastboot\n", "")
        require(args[:3] == ("-s", "simulated", "getvar"), "unexpected simulated request")
        return getvar(args[2:], missing)

    def scan():
        return [{"USB Serial Number": "simulated", "locationID": 12, "IORegistryEntryID": 2,
                 "IORegistryEntryChildren": [{"bInterfaceClass": 255, "bInterfaceSubClass": 66,
                                               "bInterfaceProtocol": 3}]}]

    return command, scan


def run(backup, gpt):
    before = Endpoint("simulated", 12, 1, "transport_id:1")
    cases = []
    for missing in PROFILES:
        command, scan = simulated_usb(missing)
        for mode in ("failed", "false_ok", "complete"):
            with patch.object(session, "endpoint", return_value=before), \
                 patch.object(session, "observe", return_value=record("return-baseline")):
                trial = session.RescueSession(backup, gpt)
            original = trial._raw
            entry = trial._images["init_boot"]
            sent = []
            with tempfile.TemporaryFile() as disk:
                disk.write(bytes(BLOCK)+original.translate(bytes(reversed(range(256))))+bytes(BLOCK))

                def write(name, payload):
                    require(name == "init_boot" and payload == original, "wrong simulated payload")
                    matched = receive(disk, (BLOCK, SIZE), entry["sha256"], payload,
                                      interrupt=mode != "complete")
                    return mode == "false_ok" or matched

                def send(selector, path):
                    require(selector == before.serial and not sent, "unexpected second write")
                    sent.append(path)
                    trace, result = exercise(path.parent, "init_boot", entry, missing=missing,
                                             receiver=write, receipt=True, expect_failure=mode == "failed")
                    require(trace == ["getvar:"+key for key in QUERIES], "different SDK queries")
                    return result

                def attempt():
                    return trial._restore("RESTORE ORIGINAL init_boot_b ONCE", command, scan, send)

                try:
                    report = attempt()
                except ValueError:
                    require(mode == "failed" and trial._state == "uncertain", "unexpected write failure")
                else:
                    require(mode != "failed" and report["readback_pending"] and not report["restore_verified"]
                            and report["missing"] == list(missing), "premature success")
                try:
                    attempt()
                except ValueError:
                    pass
                else:
                    raise ValueError("second write permitted")
                require(len(sent) == 1 and not sent[0].exists(), "unexpected staging lifetime")
                exact = read_at(disk, BLOCK, SIZE) == original
                require(exact == (mode == "complete"), "incorrect modeled readback")
        cases.append(dict(missing=missing, transfers=3, rejected_retries=3, staged_files_removed=3,
                          incomplete_readbacks=2, exact_readbacks=1))
    return dict(cases=cases, client=record("fastboot-loopback")["client"], android_simulated=True,
                usb_simulated=True, storage_simulated=True, phone_contacted=False,
                physical_restore_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("gpt", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.backup.resolve(), args.gpt.resolve()), indent=2))
