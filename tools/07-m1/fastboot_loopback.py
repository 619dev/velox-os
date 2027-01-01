# SPDX-License-Identifier: AGPL-3.0-only
"""Inspect the local SDK client's boot request on a private IPv4 loopback listener."""
import argparse
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile

from boot_selection import application
from builtin.check import digest
from device import require
from rehearse import record
from target import cmdline, download, loaded_images
from target.check import kernel_inputs
from target.entry_check import check_usb_binary
from target.entry_payload import pack
from target.image_v4 import trial_payload
from usb_receive import CAPS, inspect, replay

CLIENT = Path.home() / "Library/Android/sdk/platform-tools/fastboot"


def exact(peer, count):
    data = bytearray()
    while len(data) < count:
        chunk = peer.recv(min(count-len(data), 1 << 20))
        require(chunk, "premature end of transfer")
        data.extend(chunk)
    return bytes(data)


def frame(peer, limit):
    length, = struct.unpack(">Q", exact(peer, 8))
    require(0 < length <= limit, "unexpected frame length")
    return exact(peer, length)


def reply(peer, data):
    peer.sendall(struct.pack(">Q", len(data)) + data)


def receive(peer, length, outcome):
    require(outcome in ("accepted", "download_failed", "boot_failed", "boot_disconnected"),
            "unknown response")
    require(exact(peer, 4) == b"FB01", "wrong fastboot version")
    peer.sendall(b"FB01")
    size = b"%08x" % length
    require(frame(peer, 64) == b"download:" + size, "wrong download command")
    reply(peer, b"DATA" + size)
    data = bytearray()
    while len(data) < length:
        data += frame(peer, length-len(data))
    if outcome == "download_failed":
        reply(peer, b"FAILtest download failure")
        require(not peer.recv(1), "client continued after failed download")
    else:
        reply(peer, b"OKAY")
        require(frame(peer, 64) == b"boot", "unexpected boot request")
        if outcome != "boot_disconnected":
            reply(peer, b"OKAY" if outcome == "accepted" else b"FAILtest boot failure")
            require(not peer.recv(1), "client continued after boot")
    return bytes(data)


def capture(path, length, line, outcome, *, explicit=False):
    options = ["--header-version", "4"] if explicit else []
    if line:
        options += ["--cmdline", line]
    # The destination is always the listener we just created, never a USB selector.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        target = "tcp:127.0.0.1:" + str(listener.getsockname()[1])
        args = [CLIENT, "-s", target, *options, "boot", path]
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"}) as proc:
            try:
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(5)
                    raw = receive(peer, length, outcome)
                code = proc.wait(timeout=5)
                require(code >= 0, "SDK client terminated by signal")
                return raw, code
            finally:
                if proc.poll() is None:
                    proc.kill()


def simulate(token, captured, target, images, *, strict=False, warm=False, panel=False, synthetic=False, rebind=False,
             memory=False, local_init=False, retained=False):
    require(not retained or local_init, "retained replay requires private archive")
    require(not local_init or memory, "private archive requires memory replay")
    require(not memory or rebind, "memory lab needs rebind")
    require(not rebind or (panel and not synthetic), "rebind requires measured panel capture")
    require(not synthetic or panel, "synthetic position requires panel capture")
    require(not panel or not (strict or warm), "incompatible replay profiles")
    cmd = ["docker", "run", "-i", "--rm", "--network", "none", "--pull", "never",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-w", "/tmp",
           "-e", "PYTHONPATH=/project/tools/07-m1"]
    for source, dest in ((images/"vendor_boot.img", "/vendor_boot.img"), (images/"dtbo.img", "/dtbo.img"),
                         (target/"derived.config", "/strict/derived.config" if panel else "/derived.config"),
                         (Path("docs/07-m1"), "/record"),
                         (Path("platform/oneplus12"), "/project/platform/oneplus12"),
                         (Path("tools/07-m1"), "/project/tools/07-m1")):
        cmd += ["-v", f"{source.resolve()}:{dest}:ro"]
    if strict or panel:
        cmd += ["-v", f"{(images/'boot.img').resolve()}:/boot.img:ro"]
    extra = b""
    if local_init:
        import local_generic
        local_generic.isolate(cmd)
        extra = local_generic.read(images)
    cmd += [Path("out/07m1/target/builder.id").read_text().strip(), "python3", "-B",
            "/project/tools/07-m1/target/" + ("panel_capture.py" if panel else "strict_capture.py" if strict else "received_boot.py")]
    if local_init:
        cmd.append("--retained-local" if retained else "--local-init-boot")
    elif rebind:
        cmd.append("--rebind-memory" if memory else "--rebind")
    if synthetic:
        cmd.append("--synthetic")
    if warm:
        require(strict, "warm capture requires the strict entry")
        cmd.append("--warm")
    proc = subprocess.run(cmd, input=token.encode("ascii")+captured+extra, stdout=subprocess.PIPE,
                          check=True, timeout=220)
    return json.loads(proc.stdout)


def run(target, images, firmware):
    version = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(version.startswith("fastboot version "), "unknown SDK client")
    sample = record("usb-entry")
    parts = record("receipt")["partitions"]
    fast = record("fastboot")
    image = (target/"Image").read_bytes()
    binary = (target/"velox-init").read_bytes()
    config = (target/"derived.config").read_bytes()
    require(digest(binary) == sample["init_sha256"] and digest(config) == sample["config_sha256"],
            "different USB entry build")
    check_usb_binary(binary)
    kernel_inputs(image, config, (target/"initramfs_data.cpio").read_bytes(), binary,
                  (target/"initramfs_inc_data").read_bytes())
    payload, info = pack((images/"boot.img").read_bytes(), image, sample, fast, parts["boot"])
    require(info["untagged_sha256"] == sample["transport"]["untagged_sha256"], "wrong payload")
    cases = {}
    accepted = None
    with tempfile.TemporaryDirectory() as folder:
        # Only the untagged reference is a file. The SDK injects the command line.
        path = Path(folder)/"plain.img"
        path.write_bytes(payload)
        for case in ("plain", "explicit_v4", "download_failed", "boot_failed", "boot_disconnected", "accepted"):
            outcome = "accepted" if case in ("plain", "explicit_v4") else case
            token = secrets.token_hex(16)
            expected = payload if case == "plain" else trial_payload(payload, token, usb_id=token, return_id=token)
            line = expected[44:1580].split(b"\0", 1)[0].decode("ascii")
            captured, code = capture(path, len(payload), line, outcome, explicit=case == "explicit_v4")
            require(captured == expected, "SDK changed the v4 payload")
            require((code == 0) == (outcome == "accepted"), "unexpected client result")
            if case == "accepted":
                accepted = token, captured
            cases[case] = dict(client_exit=code, bytes_match=True, boot_requested=case != "download_failed")
    require(accepted is not None, "missing accepted capture")
    token, captured = accepted
    abl = firmware.read_bytes()
    pe = application(abl)
    inspect(pe)
    cmdline.audit(abl)
    checked = download.check(abl, captured, fast)
    table = loaded_images.audit(pe, checked, parts)
    require(all(v["first_length"] == len(captured) for v in table["cases"].values()), "descriptor changed")
    transfers = {str(cap): dict(full=replay(captured, cap), short_first=replay(captured, cap, short=4096))
                 for cap in CAPS}
    require(transfers == record("usb-receive")["cases"], "different USB transfer sizes")
    return dict(client=version, loopback=cases, payload_bytes=len(captured), untagged_sha256=digest(payload),
                modeled_descriptor_cases=len(table["cases"]), modeled_usb=transfers,
                virtual_boot=simulate(token, captured, target, images), physical_usb_verified=False,
                bootloader_acceptance_verified=False, persistent_write_ruled_out=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("target", "images", "abl"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.target, args.images, args.abl), indent=2, sort_keys=True))
