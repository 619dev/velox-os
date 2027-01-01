# SPDX-License-Identifier: AGPL-3.0-only
"""Check the SDK's restore stream against private files on loopback only."""
import argparse
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess

from boot_backup import PARTS, read_manifest, rehearse, private_file, capacity
from device import require
from fastboot_loopback import CLIENT, exact, frame, reply
from rehearse import record


def partition(name, slot):
    require(name in PARTS, "unreviewed partition")
    require(slot == "b" or (slot == "a" and name == "boot"), "unreviewed slot")
    return name + "_" + slot


def transfer(peer, name, size, expected, *, receiver=None, slot="b", missing=()):
    target = partition(name, slot).encode("ascii")
    require(set(missing) <= {"has-slot", "is-logical"}, "unexpected missing variable")
    unavailable = {b"getvar:" + key.encode() + b":" + target for key in missing}
    trace = []
    length = b"%08x" % size
    require(exact(peer, 4) == b"FB01", "unexpected protocol")
    peer.sendall(b"FB01")
    answers = {
        b"getvar:max-download-size": record("fastboot")["max-download-size"].encode(),
        b"getvar:current-slot": b"b",
        b"getvar:is-userspace": b"no",
        b"getvar:partition-size:" + target: hex(size).encode(),
        b"getvar:partition-type:" + target: b"raw",
        b"getvar:is-logical:" + target: b"no",
        b"getvar:has-slot:" + target: b"no",
        b"getvar:has-slot:" + name.encode(): b"yes",
    }
    payload = bytearray() if receiver is not None else None
    downloaded = False
    for _ in range(24):
        cmd = frame(peer, 64)
        if cmd in unavailable:
            trace.append(cmd.decode())
            reply(peer, b"FAILGetVar Variable Not found")
        elif cmd in answers:
            trace.append(cmd.decode())
            reply(peer, b"OKAY" + answers[cmd])
        elif cmd == b"download:" + length and not downloaded:
            reply(peer, b"DATA" + length)
            remain = size
            h = hashlib.sha256()
            while remain:
                count, = struct.unpack(">Q", exact(peer, 8))
                require(0 < count <= remain, "unexpected transfer size")
                remain -= count
                while count:
                    piece = exact(peer, min(count, 1 << 20))
                    h.update(piece)
                    if payload is not None:
                        payload.extend(piece)
                    count -= len(piece)
            require(h.hexdigest() == expected, "SDK changed " + name)
            downloaded = True
            reply(peer, b"OKAY")
        elif downloaded and cmd == b"flash:" + target:
            accepted = True if receiver is None else receiver(name, payload)
            require(type(accepted) is bool, "invalid simulated write status")
            reply(peer, b"OKAY" if accepted else b"FAILsimulated incomplete write")
            require(not peer.recv(1), "unexpected follow-up command")
            return trace
        else:
            raise ValueError("unexpected SDK command " + repr(cmd))
    raise ValueError("too many SDK commands")


def exercise(folder, name, entry, *, receiver=None, expect_failure=False, slot="b", missing=(), receipt=False):
    target = partition(name, slot)
    require(not expect_failure or receiver is not None, "missing simulated target")
    path = folder / (name + ".img")
    size = private_file(path)
    capacity(name, size)
    require(entry["size"] == size, "changed backup length")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(8)
        selector = "tcp:127.0.0.1:" + str(server.getsockname()[1])
        args = [CLIENT, "-s", selector, "flash", target, path]
        with subprocess.Popen(args, env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
            try:
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(8)
                    trace = transfer(peer, name, size, entry["sha256"], receiver=receiver,
                                     slot=slot, missing=missing)
                stdout, stderr = proc.communicate(timeout=8)
                code = proc.returncode
                require(code > 0 if expect_failure else code == 0, "unexpected SDK exit")
                if receipt:
                    return trace, subprocess.CompletedProcess(args, code, stdout, stderr)
                return trace
            finally:
                if proc.poll() is None:
                    proc.kill()


def verify(folder):
    require(folder.resolve() == folder, "unexpected backup path")
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unreviewed SDK version")
    manifest = read_manifest(folder)
    require(rehearse(folder) == record("boot-backup") and manifest == read_manifest(folder),
            "different backup profile")
    for name in PARTS:
        exercise(folder, name, manifest["images"][name])
    return dict(client=version, targets=[n+"_b" for n in PARTS], all_downloads_match=True,
                extra_commands=False, device_restore_verified=False, phone_contacted=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(verify(parser.parse_args().folder.absolute()), indent=2, sort_keys=True))
