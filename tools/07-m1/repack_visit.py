# SPDX-License-Identifier: AGPL-3.0-only
"""Two distinct, owner-approved cold visits. No CLI or retries."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from boot_backup import private_file
from cold_entry import wait_entry
from cold_return import endpoint
from device import require
from entry import KEYS
from fastboot_rejoin import identify
from init_repack import manifest_for, repack, verify
from init_rescue import inspect, sdk
from init_rescue_check import after_return
from init_restore import CLIENT, SIZE
from init_restore_session import RescueSession, acknowledged, device_profile, original_roundtrip
from rehearse import record
import rescue_checkpoint as checkpoint
from rescue_visit import wait_android
from usb_watch import registry


def enter(before, command=sdk, scan=registry):
    pins = []

    def readonly(*args):
        if args != ("devices",):
            require(len(args) == 4 and args[:3] == ("-s", before.serial, "getvar")
                    and args[3] in KEYS, "unexpected cold request")
            current = identify(command, scan)
            require(current[:2] == (before.serial, before.port) and current[2] != before.instance
                    and (not pins or current == pins[0]), "changed connection")
            pins.append(current)
        return command(*args)

    arrival = wait_entry(before.port, before.instance, command=readonly, scan=scan)
    require(arrival["fastboot_exchange_verified"] and arrival["slot"] == "b" and
            arrival["query_rounds"] == 2 and len(pins) == 2*len(KEYS), "no independent arrival")
    pin = pins[0]
    require(inspect(command, scan, expected=pin) == device_profile(), "different rescue profile")
    return pin, arrival


def return_once(pin, command=sdk, scan=registry):
    require(inspect(command, scan, expected=pin) == device_profile() and
            identify(command, scan) == pin, "changed Bootloader after transfer")
    reply = command("-s", pin[0], "reboot")
    text = reply.stdout+"\n"+reply.stderr
    require(reply.returncode == 0 and len(re.findall(r"\bOKAY\b", text)) == 1
            and "FAILED" not in text, "return not acknowledged")


class RepackVisit:
    def __init__(self, backup, gpt):
        original_roundtrip(record("init-original-device"))
        version = sdk("--version")
        require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
                [record("fastboot-loopback")["client"]], "different SDK")
        self.rescue = RescueSession(backup, gpt)
        original = self.rescue._raw
        self._data = repack(original)
        report = verify(original, self._data)
        require(self._data == repack(original) and record("init-repack-lab") ==
                dict(report, incomplete_writes_detected=2, exact_full_readbacks=2,
                     outside_unchanged=True, reproducible=True, phone_contacted=False,
                     physical_restore_verified=False), "untested repack")
        self._middle = manifest_for(self.rescue._images, self._data)
        self.folder = self.rescue.save_checkpoint()
        self.phase = "ready"

    def send_once(self, pin, *, authorization):
        with self.rescue._lock:
            require(self.phase == "ready" and self.rescue._state == "armed" and
                    authorization == "REPACK init_boot_b ONCE", "not authorized or already attempted")
            self.phase = "consumed"
        before = self.rescue._before
        require(pin[:2] == (before.serial, before.port) and pin[2] != before.instance
                and inspect(sdk, registry, expected=pin) == device_profile(), "different trial device")
        original = self.rescue._raw
        verify(original, self._data)
        require(hashlib.sha256(original).hexdigest() == self.rescue._images["init_boot"]["sha256"]
                and self._middle == manifest_for(self.rescue._images, self._data), "different bytes")
        restored, saved = checkpoint.reopen(self.folder, pin[0], pin[1], self.rescue._old, self.rescue._images)
        require(restored == before and (self.folder, saved) == self.rescue._checkpoint, "rescue changed")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"init_boot.img"
            with path.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                require(stream.write(self._data) == SIZE, "short staging")
                stream.flush()
                os.fsync(stream.fileno())
            require(private_file(path) == SIZE and path.read_bytes() == self._data and
                    identify(sdk, registry) == pin, "changed trial staging or device")
            self.phase = "uncertain"
            result = subprocess.run([CLIENT, "-s", pin[0], "flash", "init_boot_b", path],
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                    env={"PATH": "/usr/bin:/bin"}, timeout=60)
            require(acknowledged(result) and identify(sdk, registry) == pin, "unknown repack result")
            self.phase = "acknowledged"

    def check_middle(self):
        require(self.phase == "acknowledged", "unconfirmed transfer")
        before = self.rescue._before
        current = endpoint()
        result = after_return(before, self.rescue._old, self._middle)
        require(endpoint() == current, "intermediate Android changed")
        result["repacked_b_state_verified"] = result.pop("original_b_state_verified")
        self.phase = "verified"
        return current, result

    def finish(self, middle):
        require(self.phase == "verified", "missing changed-content readback")
        result = self.rescue.verify_return()
        final = endpoint()
        require(final.serial == middle.serial and final.port == middle.port and
                final.instance != middle.instance and final.token != middle.token, "missing second return")
        require(checkpoint.read(self.folder, True) == self.rescue._checkpoint[1], "unexpected record")
        (self.folder/checkpoint.SPENT).unlink()
        self.folder.rmdir()
        checkpoint.sync(checkpoint.ROOT)
        self.phase = "done"
        return result


def checked_roundtrip(proof):
    """Evidence for changing compressed bytes, not a different init or failed boot."""
    original_roundtrip(record("init-original-device"))
    arrival = record("rescue-continuity-device")["entry"]
    baseline = dict(record("return-baseline"), same_android_device=True, new_android_transport=True)
    expected = dict(intermediate=dict(baseline, repacked_b_state_verified=True),
                    final=dict(baseline, original_b_state_verified=True), acknowledged_transfers=2,
                    repacked_then_original=True, different_content_readback=True, original_readback=True,
                    temporary_record_removed=True, velox_flashed=False, damaged_media_restore_verified=False)
    for step in ("first", "second"):
        samples = proof.get(step, {}).get("absent_samples")
        require(type(samples) is int and samples >= 2, "missing second cold visit or invalid disconnect")
        expected[step] = dict(arrival, absent_samples=samples)
    require(json.dumps(proof, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "incomplete repack readback")
    return dict(different_compressed_content_restored=True, different_executable_restored=False,
                failed_boot_recovery_verified=False, velox_boot_verified=False)
