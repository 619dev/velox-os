# SPDX-License-Identifier: AGPL-3.0-only
"""Use an isolated SDK smart socket to exercise sideload-host block delivery, never USB."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile

from recovery_witness import expected_bundle
from recovery_check import OUT, NAME, RECOVERY, read_partition, require
from trust import verify_regions
from images import digest

ADB = Path.home() / "Library/Android/sdk/platform-tools/adb"
BLOCK = 65536


def receive(peer, size):
    output = bytearray()
    while len(output) < size:
        data = peer.recv(size-len(output))
        require(data, "short SDK response")
        output.extend(data)
    return bytes(output)


def request(peer, expected):
    require(receive(peer, 4).lower() == b"%04x" % len(expected)
            and receive(peer, len(expected)) == expected, "unexpected SDK request")


def transfer(peer, source, dest):
    size = os.fstat(source.fileno()).st_size
    require(BLOCK < size < (1 << 32), "package size")
    request(peer, b"sideload-host:%d:%d" % (size, BLOCK))
    peer.sendall(b"OKAY")
    count = (size + BLOCK - 1) // BLOCK
    total = 0
    # ZIP footer first, then all blocks in order, including a repeated final request.
    for index in (count-1, *range(count)):
        pos = index*BLOCK
        length = min(BLOCK, size-pos)
        peer.sendall(b"%08d" % index)
        chunk = receive(peer, length)
        source.seek(pos)
        require(chunk == source.read(length), "sideload block mismatch")
        dest.seek(pos)
        require(dest.write(chunk) == length, "short receive file write")
        total += length
    dest.flush()
    peer.sendall(b"DONEDONE")
    return dict(unique_blocks=count, block_bytes=BLOCK, final_bytes=length,
                received_bytes=total, package_bytes=size, repeated_blocks=1)


def run_sdk(package, received):
    selector = "velox-virtual-" + secrets.token_hex(12)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        args = [ADB, "-H", "127.0.0.1", "-P", str(listener.getsockname()[1]),
                "-s", selector, "sideload", package]
        with subprocess.Popen(args, env={"PATH": "/usr/bin:/bin", "HOME": str(received.parent)},
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                with listener.accept()[0] as peer:
                    peer.settimeout(10)
                    request(peer, b"host:version")
                    peer.sendall(b"OKAY00040029")
                with listener.accept()[0] as peer:
                    peer.settimeout(10)
                    request(peer, b"host:tport:serial:" + selector.encode())
                    peer.sendall(b"OKAY" + (1).to_bytes(8, "little"))
                    with package.open("rb") as src, received.open("xb") as dst:
                        result = transfer(peer, src, dst)
                require(proc.wait(timeout=15) == 0, "SDK failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
    return result


def verify(original):
    expected_bundle(original)
    package = OUT / NAME
    before = digest(package)
    with tempfile.TemporaryDirectory(dir=OUT) as folder:
        received = Path(folder)/"received.zip"
        result = run_sdk(package, received)
        require(digest(received) == before == digest(package), "package changed")
        require(read_partition(received, "recovery", 100 << 20) == (OUT/RECOVERY).read_bytes(),
                "received Recovery changed")
        signatures = verify_regions(received, (OUT/"keys/ota.crt").read_bytes())
        require(all(signatures.values()), "received signature mismatch")
        return dict(result, sdk_loopback=True, byte_match=True, offline_signatures=signatures,
                    physical_usb_transfer=False, recovery_acceptance_verified=False, installable=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    print(json.dumps(verify(parser.parse_args().original), indent=2))
