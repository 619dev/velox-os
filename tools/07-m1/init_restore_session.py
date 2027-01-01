# SPDX-License-Identifier: AGPL-3.0-only
"""Single-use original init_boot_b restoration. No CLI, automatic retry, or reboot."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Lock

import rescue_checkpoint as checkpoint
from boot_backup import private_file
from cold_return import endpoint
from device import require
from fastboot_rejoin import identify
from init_rescue import inspect, sdk, source
from init_rescue_check import after_return, pinned_reader
from init_restore import CLIENT, SIZE
from rehearse import record
from rescue_visit import prepare
from return_audit import observe
from usb_watch import registry


def acknowledged(result):
    # SDK 36 reports status on stderr. An OKAY is not a storage readback.
    return result.returncode == 0 and not result.stdout and bool(re.fullmatch(
        r"Sending 'init_boot_b' \(8192 KB\) +OKAY \[ *[0-9]+\.[0-9]+s\]\r?\n"
        r"Writing 'init_boot_b' +OKAY \[ *[0-9]+\.[0-9]+s\]\r?\n"
        r"Finished\. Total time: [0-9]+\.[0-9]+s\r?\n?", result.stderr))


def device_profile():
    proof = record("rescue-continuity-device")
    expected = dict(target="init_boot_b", capacity=SIZE, missing=["has-slot", "is-logical"],
                    rounds=2, write_verified=False, restore_verified=False)
    require(proof["usb_queries"] == expected and proof["profile_verified"] is True and
            proof["same_selector_across_modes"] is True and proof["restarted_worker_matches"] is True
            and proof["entry"]["fastboot_exchange_verified"] is True and proof["entry"]["slot"] == "b"
            and proof["reboot_accepted"] is True and proof["android"] == dict(record("return-baseline"),
                same_android_device=True, new_android_transport=True, original_b_state_verified=True),
            "unverified cold rescue profile")
    return expected


class RescueSession:
    """Keep the verified original and Android identity in RAM across the trial."""

    def __init__(self, backup, gpt):
        old, images = prepare(backup, gpt)
        raw, entry = source(backup)
        require(images["init_boot"] == entry, "different backup")
        before = endpoint()
        require(observe(old, images, pinned_reader(before)) == record("return-baseline") and endpoint() == before,
                "unverified Android baseline")
        self._initialize(before, old, images, raw)

    def _initialize(self, before, old, images, raw):
        self._checkpoint = None
        self._before, self._old, self._images = before, old, images
        self._raw = raw
        self._lock = Lock()
        self._state = "armed"

    def save_checkpoint(self):
        """Optional private binding. Must be created before leaving the original OS."""
        with self._lock:
            require(self._state == "armed" and self._checkpoint is None, "cannot checkpoint")
            self._checkpoint = checkpoint.save(self._before, self._old, self._images)
            return self._checkpoint[0]

    @classmethod
    def resume(cls, folder, backup, gpt, *, readback=False):
        """Reacquire a matching live identity. Never sends an image or reboots."""
        old, images = prepare(backup, gpt)
        raw, entry = source(backup)
        require(images["init_boot"] == entry, "different backup")
        if readback:
            current = endpoint()
            serial, port = current.serial, current.port
        else:
            serial, port, _ = identify(sdk, registry)
        before, saved = checkpoint.reopen(folder, serial, port, old, images, spent=readback)
        trial = cls.__new__(cls)
        trial._initialize(before, old, images, raw)
        trial._checkpoint = (folder, saved)
        if readback:
            trial._state = "uncertain"
        return trial

    def restore_once(self, *, authorization, connection=None):
        """Only call following separate approval to overwrite the B entry."""
        def _send(serial, path):
            return subprocess.run([CLIENT, "-s", serial, "flash", "init_boot_b", path],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin"}, timeout=60)

        return self._restore(authorization, sdk, registry, _send, expected=device_profile(), connection=connection)

    def _restore(self, authorization, command, scan, send, *, expected=None, connection=None):
        with self._lock:
            require(self._state == "armed" and authorization == "RESTORE ORIGINAL init_boot_b ONCE",
                    "missing single-use restore approval")
            self._state = "consumed"
        version = command("--version")
        require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
                [record("fastboot-loopback")["client"]], "different Fastboot SDK")
        identity = identify(command, scan)
        require(connection is None or connection == identity, "different cold entry instance")
        require(identity[:2] == (self._before.serial, self._before.port) and
                identity[2] != self._before.instance, "wrong rescue phone or port")
        profile = inspect(command, scan, expected=identity)
        require(expected is None or profile == expected, "different cold rescue profile")
        raw = self._raw
        require(len(raw) == SIZE and hashlib.sha256(raw).hexdigest() == self._images["init_boot"]["sha256"],
                "rescue data changed")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"init_boot.img"
            with path.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                require(stream.write(raw) == SIZE, "short rescue staging")
                stream.flush()
                os.fsync(stream.fileno())
            require(private_file(path) == SIZE and path.read_bytes() == raw, "different staged bytes")
            require(identify(command, scan) == identity, "USB changed before restore")
            if self._checkpoint is not None:
                checkpoint.consume(*self._checkpoint)
                require(identify(command, scan) == identity, "USB changed during claim")
            self._state = "uncertain"
            try:
                result = send(identity[0], path)
            except (OSError, subprocess.SubprocessError, UnicodeError):
                raise ValueError("unknown restore result, do not retry") from None
            require(acknowledged(result) and identify(command, scan) == identity,
                    "unknown restore result, do not retry")
            self._state = "acknowledged"
        return dict(profile, sdk_acknowledged=True, readback_pending=True)

    def verify_return(self):
        """Read only after a separately authorized return and Shell check."""
        require(self._state in ("acknowledged", "uncertain"), "no restore attempted")
        result = after_return(self._before, self._old, self._images)
        require(result["original_b_state_verified"] is True, "restore unconfirmed")
        self._state = "checked"
        return result


def original_roundtrip(proof):
    """Recognize the observed same-content transfer only, never a damaged-media restore."""
    arrival = record("rescue-continuity-device")["entry"]
    missing = proof.get("entry", {}).get("absent_samples")
    require(type(missing) is int and missing >= 2, "missing independent USB entry")
    expected = dict(entry=dict(arrival, absent_samples=missing), profile=device_profile(),
                    original_init_boot_b_bytes=SIZE, sdk_acknowledged=True, original_write_attempts=1,
                    bootloader_after_matches=True, reboot_accepted=True,
                    android=dict(record("return-baseline"), same_android_device=True,
                                 new_android_transport=True, original_b_state_verified=True),
                    identical_before_and_after=True, damaged_media_restore_verified=False,
                    velox_flashed=False)
    require(json.dumps(proof, sort_keys=True) == json.dumps(expected, sort_keys=True),
            "different original write or return evidence")
    return dict(original_transfer_acknowledged=True, original_after_return_matches=True,
                different_content_restore_verified=False, native_boot_verified=False)
