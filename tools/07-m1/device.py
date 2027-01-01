"""Read an allowlist from one USB transport. Never persist its serial number."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

PROFILE = json.loads((Path(__file__).resolve().parents[2] / "platform/oneplus12/waffle.json").read_text())
PROPS = """ro.product.device ro.product.model ro.product.vendor.model ro.product.cpu.abi
ro.product.vendor.device ro.product.odm.device ro.crdroid.device ro.lineage.device
ro.crdroid.display.version ro.build.date.utc ro.board.platform
ro.soc.model ro.build.fingerprint ro.vendor.build.fingerprint ro.build.version.incremental
ro.build.version.release ro.build.version.sdk ro.build.version.security_patch
ro.vendor.build.security_patch ro.crdroid.version ro.crdroid.build.version
ro.boot.slot_suffix ro.boot.flash.locked ro.boot.vbmeta.device_state
ro.boot.verifiedbootstate ro.virtual_ab.enabled ro.build.ab_update""".split()
PARTS = {p + suffix for p in PROFILE["support"] for suffix in ("_a", "_b")} | {"super"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(data):
    require(set(data) == {"properties", "partitions", "kernel", "selinux"}, "unexpected fields")
    props = data["properties"]
    require(set(props) == set(PROPS) and all(isinstance(v, str) and len(v) <= 512 and
            v.isascii() and v.isprintable() for v in props.values()), "invalid property set")
    require(props["ro.product.model"] == PROFILE["model"] and
            props["ro.product.device"] == props["ro.product.odm.device"] == PROFILE["product"] and
            props["ro.product.vendor.device"] == PROFILE["vendor_device"] and
            props["ro.crdroid.device"] == props["ro.lineage.device"] == PROFILE["device"] and
            props["ro.soc.model"] == PROFILE["soc"] and
            props["ro.product.cpu.abi"] == PROFILE["abi"], "expected waffle SM8650 arm64")
    require(props["ro.build.fingerprint"] and props["ro.build.version.incremental"], "missing build")
    require(props["ro.crdroid.version"] or props["ro.crdroid.build.version"], "crDroid version unknown")
    require(props["ro.boot.slot_suffix"] in ("_a", "_b"), "unknown slot")
    require(props["ro.build.date.utc"].isdigit() and props["ro.build.version.sdk"].isdigit()
            and props["ro.build.version.security_patch"], "missing build metadata")
    require(props["ro.build.ab_update"] == props["ro.virtual_ab.enabled"] == "true", "expected Virtual A/B")
    require(sorted(PARTS) == data["partitions"], "incomplete partition inventory")
    return props


def lock_report(props):
    flags = tuple(props[k] for k in ("ro.boot.flash.locked", "ro.boot.vbmeta.device_state",
                                     "ro.boot.verifiedbootstate"))
    return {("1", "locked", "green"): "android-reports-locked",
            ("0", "unlocked", "orange"): "android-reports-unlocked"}.get(flags, "unresolved")


def usb_transport(run):
    # Pin the USB transport ID across calls. Never silently reconnect to another device.
    rows = [r.split() for r in run("devices", "-l").splitlines() if "usb:" in r]
    require(len(rows) == 1 and rows[0][1:2] == ["device"], "need exactly one authorized USB phone")
    ids = [s[13:] for s in rows[0] if re.fullmatch(r"transport_id:[0-9]+", s)]
    require(len(ids) == 1, "missing transport ID")

    return ids[0]


def usb_shell(run):
    transport = usb_transport(run)

    def shell(*args):
        return run("-t", transport, "shell", *args).strip()

    return shell


def capture(run):
    shell = usb_shell(run)
    props = {key: shell("getprop", key) for key in PROPS}
    partitions = sorted(PARTS.intersection(shell("ls", "-1", "/dev/block/by-name").splitlines()))
    require(shell("getprop", "ro.boot.slot_suffix") == props["ro.boot.slot_suffix"], "slot changed")
    return dict(properties=props, partitions=partitions, kernel=shell("uname", "-r"),
                selinux=shell("getenforce"))


def adb(*args):
    exe = os.getenv("ADB") or shutil.which("adb") or Path.home() / "Library/Android/sdk/platform-tools/adb"
    result = subprocess.run([exe, *args], capture_output=True, text=True, timeout=10)
    require(result.returncode == 0, "ADB read failed")
    return result.stdout


if __name__ == "__main__":
    try:
        observation = capture(adb)
        print(json.dumps(observation, indent=2, sort_keys=True))
        print(lock_report(check(observation)), "bootloader unverified", file=sys.stderr)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
