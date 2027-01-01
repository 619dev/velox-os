# SPDX-License-Identifier: AGPL-3.0-only
"""Single-use original init_boot_b restoration. No CLI, automatic retry, or reboot."""
import hashlib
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

    def restore_once(self, *, authorization):
        """Only call following separate approval to overwrite the B entry."""
        def _send(serial, path):
            return subprocess.run([CLIENT, "-s", serial, "flash", "init_boot_b", path],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin"}, timeout=60)

        return self._restore(authorization, sdk, registry, _send)

    def _restore(self, authorization, command, scan, send):
        with self._lock:
            require(self._state == "armed" and authorization == "RESTORE ORIGINAL init_boot_b ONCE",
                    "missing single-use restore approval")
            self._state = "consumed"
        version = command("--version")
        require(version.returncode == 0 and version.stdout.splitlines()[:1] ==
                [record("fastboot-loopback")["client"]], "different Fastboot SDK")
        identity = identify(command, scan)
        require(identity[:2] == (self._before.serial, self._before.port) and
                identity[2] != self._before.instance, "wrong rescue phone or port")
        profile = inspect(command, scan, expected=identity)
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
