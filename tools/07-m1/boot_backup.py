"""Read six fixed B-slot images into a private local directory. No device writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

from device import adb, require, usb_transport
from initrd_range import check_identity
from rehearse import record
from layout import parse

PARTS = ("init_boot", "vbmeta", "dtbo", "recovery", "boot", "vendor_boot")
ROOT = Path(__file__).resolve().parents[2] / "out/07m1"
OTA = record("receipt")["partitions"]


def capacity(name, size):
    expected = 65536 if name == "vbmeta" else OTA[name]["size"]
    require(size == expected and size % 4096 == 0, "unexpected capacity: " + name)


def connect():
    # Reuse the same transport for text checks and binary exec-out.
    transport = usb_transport(adb)

    def shell(*args):
        return adb("-t", transport, "shell", *args).strip()

    check_identity(shell)
    require(shell("getprop", "ro.bootmode") in ("normal", "reboot"), "unexpected boot mode")
    return shell, transport


def root(shell, cmd):
    return shell("su -c " + shlex.quote(cmd))


def inventory(shell):
    result = {}
    for name in PARTS:
        path = "/dev/block/by-name/" + name + "_b"
        node = shell("readlink", "-f", path)
        require(re.fullmatch(r"/dev/block/sd[a-z][1-9][0-9]*", node), "bad link: " + name)
        size = int(root(shell, "blockdev --getsize64 " + node))
        capacity(name, size)
        result[name] = node, size
    require(len({v[0] for v in result.values()}) == len(PARTS), "duplicate partition")
    check_identity(shell)
    return result


def digest(path, length=None):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while length is None or length > 0:
            chunk = f.read(1048576 if length is None else min(length, 1048576))
            if not chunk:
                break
            h.update(chunk)
            if length is not None:
                length -= len(chunk)
    require(not length, "short image")
    return h.hexdigest()


def capture():
    shell, transport = connect()
    parts = inventory(shell)
    require(ROOT.resolve() == ROOT, "unexpected output link")
    folder = Path(tempfile.mkdtemp(prefix="private-boot-b-", dir=ROOT))
    print(folder, flush=True)
    exe = os.getenv("ADB") or shutil.which("adb") or Path.home() / "Library/Android/sdk/platform-tools/adb"
    entries = {}
    for name, (node, size) in parts.items():
        check_identity(shell)
        path = folder / (name + ".img")
        cmd = f"dd if={node} bs=4096 count={size//4096} 2>/dev/null"
        with path.open("xb") as out:
            os.fchmod(out.fileno(), 0o600)
            subprocess.run([exe, "-t", transport, "exec-out", "su -c " + shlex.quote(cmd)],
                           stdout=out, stderr=subprocess.DEVNULL, timeout=150, check=True)
            os.fsync(out.fileno())
        require(path.stat().st_size == size, "transfer length mismatch: " + name)
        checksum = digest(path)
        require(root(shell, "sha256sum " + node).split() == [checksum, node],
                "device checksum mismatch: " + name)
        entries[name] = dict(size=size, sha256=checksum)
        print(name, "verified", flush=True)
    require(inventory(shell) == parts, "partition map changed")
    with (folder / "manifest.json").open("x") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(dict(slot="b", build=record("receipt")["build"], images=entries), f)
        f.flush()
        os.fsync(f.fileno())
    return folder


def private_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
            info.st_nlink == 1 and not info.st_mode & 0o077, "not a private file")
    return info.st_size


def read_manifest(folder):
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and
            not info.st_mode & 0o077, "not a private directory")
    manifest = folder / "manifest.json"
    require(private_file(manifest) < 16384, "unexpected manifest length")
    data = json.loads(manifest.read_text())
    require(data["slot"] == "b" and data["build"] == record("receipt")["build"]
            and set(data["images"]) == set(PARTS), "wrong backup set")
    return data


def rehearse(folder):
    """Recreate each image in a fresh private directory, without ADB or block devices."""
    data = read_manifest(folder)
    results = {}
    with tempfile.TemporaryDirectory(prefix="replay-", dir=folder) as tmp:
        for name in PARTS:
            entry = data["images"][name]
            source = folder / (name + ".img")
            size = private_file(source)
            capacity(name, size)
            require(size == entry["size"] and digest(source) == entry["sha256"],
                    "backup mismatch: " + name)
            target = Path(tmp) / (name + ".img")
            with source.open("rb") as src, target.open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                shutil.copyfileobj(src, dst, 1048576)
                dst.flush()
                os.fsync(dst.fileno())
            require(private_file(target) == size and digest(target) == entry["sha256"],
                    "replay failed: " + name)
            expected = record("modified-init")["header"] if name == "init_boot" else record("layout")[name]
            with target.open("rb") as f:
                require(parse(name, f.read(4096), size) == expected, "unexpected boot layout: " + name)
            length = OTA[name]["size"]
            item = dict(bytes=size, ota_range_matches=digest(target, length) == OTA[name]["sha256"])
            if size > length:
                with target.open("rb") as f:
                    f.seek(length)
                    item.update(extra_bytes=size-length, extra_zero=not any(f.read()))
            results[name] = item
    return dict(slot="b", partitions=results, file_replay_verified=True, headers_match_profile=True,
                device_restore_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--capture", action="store_true", help="requires explicit device backup consent")
    action.add_argument("--replay", type=Path, help="offline verification only")
    args = parser.parse_args()
    print(json.dumps(rehearse(capture() if args.capture else args.replay), indent=2))
