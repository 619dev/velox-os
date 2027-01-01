# SPDX-License-Identifier: AGPL-3.0-only
"""Test the installed SDK against an IPv4 loopback mock with synthetic bytes only."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile

from device import require
from fastboot_loopback import CLIENT, exact, frame, reply
from rehearse import record
from vendor_buffer import UFS_BLOCK
from vendor_placement import placement

BLOCK = 4096
CAPACITY = 8 << 20
PART = b"oplusreserve1"
ANSWERS = {
    b"getvar:has-slot:" + PART: b"no",
    b"getvar:is-logical:" + PART: b"no",
    b"getvar:partition-size:" + PART: hex(CAPACITY).encode(),
    b"getvar:partition-type:" + PART: b"raw",
    b"getvar:max-download-size": b"805306368",
    b"getvar:is-userspace": b"no",
    b"getvar:current-slot": b"b",
    b"getvar:logical-block-size": b"0x1000",
}


def fixture():
    require(placement(BLOCK, BLOCK, UFS_BLOCK, CAPACITY) == UFS_BLOCK*BLOCK, "wrong offset")
    header = struct.pack("<I4H4I", 0xed26ff3a, 1, 0, 28, 12, BLOCK, UFS_BLOCK+1, 2, 0)
    skip = struct.pack("<HHII", 0xcac3, 0, UFS_BLOCK, 12)
    raw = struct.pack("<HHII", 0xcac1, 0, 1, 12+BLOCK)
    return header + skip + raw + bytes(range(256)) * (BLOCK//256)


def exchange(peer, failure, missing=False):
    require(failure in ("none", "download", "flash"), "unexpected scenario")
    require(exact(peer, 4) == b"FB01", "wrong version")
    peer.sendall(b"FB01")
    expected = fixture()
    size = b"%08x" % len(expected)
    commands = []
    downloaded = False
    for _ in range(24):
        cmd = frame(peer, 64)
        commands.append(cmd.decode("ascii"))
        if cmd in ANSWERS:
            if missing and cmd.startswith((b"getvar:has-slot:", b"getvar:is-logical:")):
                reply(peer, b"FAILVariable not found")
            else:
                reply(peer, b"OKAY" + ANSWERS[cmd])
        elif not downloaded and cmd == b"download:" + size:
            reply(peer, b"DATA" + size)
            data = bytearray()
            while len(data) < len(expected):
                data.extend(frame(peer, len(expected)-len(data)))
            require(data == expected, "sparse stream changed")
            downloaded = True
            if failure == "download":
                reply(peer, b"FAILmock transfer failure")
                break
            reply(peer, b"OKAY")
        elif downloaded and cmd == b"flash:" + PART:
            reply(peer, b"FAILmock write failure" if failure == "flash" else b"OKAY")
            break
        else:
            raise ValueError("unexpected mock request " + repr(cmd))
    else:
        raise ValueError("too many requests")
    require(not peer.recv(1), "client continued after terminal reply")
    return commands


def capture(failure, missing=False):
    with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        path = Path(folder, "fixture.sparse")
        path.write_bytes(fixture())
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(5)
        target = "tcp:127.0.0.1:" + str(server.getsockname()[1])
        args = [CLIENT, "-s", target, "flash", PART.decode(), path]
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"}) as proc:
            try:
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(5)
                    commands = exchange(peer, failure, missing)
                code = proc.wait(timeout=5)
                require(code >= 0 and (code == 0) == (failure == "none"), "wrong client status")
                return commands
            finally:
                if proc.poll() is None:
                    proc.kill()


def evidence():
    version = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unreviewed SDK client")
    require(ANSWERS[b"getvar:max-download-size"].decode() == record("recovery-entry")["max-download-size"],
            "download limit changed")
    results = {}
    for missing in (False, True):
        label = "missing" if missing else "negative"
        results[label] = {}
        for failure in ("none", "download", "flash"):
            commands = capture(failure, missing)
            results[label][failure] = dict(
                sparse_bytes_unchanged=True,
                flash_requested="flash:oplusreserve1" in commands,
                erase_requested=any(cmd.startswith("erase:") for cmd in commands),
                queries=sum(cmd.startswith("getvar:") for cmd in commands))
    return dict(client=version, synthetic_bytes=len(fixture()), simulations=results,
                device_restore_verified=False, firmware_erase_excluded=False)


if __name__ == "__main__":
    print(json.dumps(evidence(), indent=2, sort_keys=True))
