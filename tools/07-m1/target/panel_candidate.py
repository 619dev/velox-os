# SPDX-License-Identifier: AGPL-3.0-only
"""Publish only a private, untagged RAM diagnostic after replaying its own kernel."""
import gzip
import hashlib
import json
import os
from pathlib import Path

from builtin.check import digest
from device import require
from modified_init import entries
from target.image_v4 import decode
from target.iris import FILES
from target.usb_entry import record

NAME = "PJD110-panel-untagged.bin"
RETAINED_NAME = "PJD110-retained-untagged.bin"
REBIND_NAME = "PJD110-rebind-untagged.bin"


def profile(key, rebind, retained):
    require(not retained or rebind, "retained build needs rebind")
    require(not rebind or key, "rebind needs GPIO cancellation")
    if retained:
        return "panel-retained", RETAINED_NAME
    if rebind:
        return "panel-rebind", REBIND_NAME
    return ("panel-key" if key else "panel"), NAME


def rebind_program(init, enabled):
    require((b"VXPANEL exact mode rebind\n" in init) == enabled, "wrong display commit profile")


def check_program(program):
    require(program.startswith(b"\x7fELF") and program[18:20] == b"\xb7\0" and
            all(s in program for s in (b"VELOX_PANEL\0", b"panel committed\0", b"qcom,pineapple",
                                        b"/proc/oplusVersion/prjName", b"reject split inputs")) and
            not any(s in program for s in (b"linux,dummy-virt", b"VELOX07 pid1 warm-check",
                                           b"/vkms.ko", b"/iris_probe.ko", b"/run/pmsg0")),
            "unexpected panel PID 1")


def archive(raw, program, module, firmware):
    check_program(program)
    meta = {}
    actual = entries(raw, metadata=meta)
    empty = hashlib.sha256(b"").digest()
    expected = {k: (0o40755, 0, empty) for k in (b"dev", b"sys", b"lib", b"lib/firmware")}
    owners = {k: (0, 0, 2, 0, 0) for k in expected}
    for k, major, minor in ((b"dev/console", 5, 1), (b"dev/kmsg", 1, 11)):
        expected[k] = (0o20600, 0, empty)
        owners[k] = (0, 0, 1, major, minor)
    for k, mode, data in ((b"velox-init", 0o100500, program), (b"panel.ko", 0o100400, module)):
        expected[k] = (mode, len(data), hashlib.sha256(data).digest())
        owners[k] = (0, 0, 1, 0, 0)
    require(set(firmware) == set(FILES), "unexpected firmware list")
    for name, size in FILES.items():
        k = b"lib/firmware/" + name.encode()
        expected[k] = (0o100400, size, bytes.fromhex(firmware[name]))
        owners[k] = (0, 0, 1, 0, 0)
    require(actual == expected and meta == owners,
            "unexpected embedded display archive")
    return dict(entries=len(actual), firmware=len(FILES), pid1_sha256=digest(program),
                module_sha256=digest(module), archive_sha256=digest(raw))


def replay_check(report, reference):
    expected = reference["cases"]
    if "gpio_stop" in report:
        expected = {k: dict(v, loaded=67) if v.get("loaded") == 64 else v for k, v in expected.items()}
    require(report["cases"] == expected and len(report["cases"]) == 11 and
            report["virtual_hardware"] is True and report["synthetic_generic"] is True and
            report["external_test_overlay"] is False and report["native_boot_verified"] is False and
            report["display_verified"] is False and report["kernel_sha256"] != reference["kernel_sha256"] and
            report["transport"]["gaps"]["kernel_headroom_bytes"] > 0 and
            report["transport"]["gaps"]["dtb_headroom_bytes"] > 0, "unexpected board replay")


def key_check(report):
    for name, count, expected in (
        ("gpio_stop", 67, "stop volume down"), ("gpio_stall", 56, "stop volume down"),
        ("clock_stall", 56, "reject driver timeout"), ("gpio_wrong", 67, "reject panel suppliers")
    ):
        require(report.get(name) == dict(outcome=expected, loaded=count,
                display_committed=False, terminal_psci_smc=True, qmp_reason="guest-shutdown"),
                "missing GPIO cancellation evidence for " + name)


def key_program(init, key):
    markers = (b"stop volume down\0", b"/sys/class/input\0", b"gpio-keys/input0", b"VXPANEL key early")
    require(all((s in init) == key for s in markers) and b"key-stop" not in init,
            "wrong key profile or synthetic trigger")


def export(report, payload):
    replay_check(report, record("panel-board"))
    key = os.environ.get("PANEL_KEY_CANDIDATE") == "1"
    if key:
        key_check(report)
    transport = report["transport"]
    with Path("/boot.img").open("rb") as original:
        image = decode(payload, original.read(4096), report["kernel_sha256"], transport["limit_bytes"])
    require(not any(payload[44:1580]) and len(payload) == transport["payload_bytes"] and
            digest(payload) == transport["untagged_sha256"], "modified base payload")
    usr = Path("/work/target/usr")
    compressed = (usr/"initramfs_inc_data").read_bytes()
    raw = (usr/"initramfs_data.cpio").read_bytes()
    require(image.count(compressed) == 1 and gzip.decompress(compressed) == raw and
            b"Velox PID 1 unavailable, refusing fallback" in image, "missing strict archive")
    lines = Path(__file__).with_name("iris.sha256").read_text().splitlines()
    firmware = {name: value for value, name in (line.split() for line in lines)}
    init = Path("velox-init").read_bytes()
    key_program(init, key)
    rebind = os.environ.get("PANEL_REBIND") == "1"
    require(not rebind or key, "rebind needs GPIO cancellation")
    rebind_program(init, rebind)
    retained = os.environ.get("PANEL_RETAINED") == "1"
    _, name = profile(key, rebind, retained)
    if retained:
        from target.retain_splash import check_embedded
        check_embedded(Path("panel.ko").read_bytes(), record("panel-retained-lab"))
    info = archive(raw, init, Path("panel.ko").read_bytes(), firmware)
    info.update(kernel_offset=image.index(compressed), compressed_bytes=len(compressed))
    if retained:
        previous = record("panel-rebind-candidate")["embedded"]
        require(info["pid1_sha256"] == previous["pid1_sha256"] and
                info["module_sha256"] != previous["module_sha256"], "unexpected retained archive")
    proof = Path("/proof")
    temp = proof/(name+".partial")
    os.umask(0o077)
    with temp.open("xb") as output:
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())
    require(temp.read_bytes() == payload, "candidate readback failed")
    summary = dict(report, embedded=info, profile="PJD110-panel", request_present=False,
                   flashable=False, physical_recovery_verified=False)
    if key:
        summary.update(profile="PJD110-panel-key", physical_key_verified=False)
    if rebind:
        summary.update(profile="PJD110-panel-rebind", allow_modeset=True, physical_handoff_verified=False)
    if retained:
        summary.update(profile="PJD110-panel-retained", retain_splash=True)
    with (proof/"candidate.json").open("x") as stream:
        json.dump(summary, stream, indent=2, sort_keys=True)
        stream.write("\n")
    temp.rename(proof/name)
