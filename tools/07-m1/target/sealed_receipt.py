# SPDX-License-Identifier: AGPL-3.0-only
"""Diskless guest with a pinned PID 1, firmware guard and simulated USB devices."""
import json
from pathlib import Path
import subprocess
import sys

from acm.board_guest import usb_modules
from builtin.check import digest
from device import require
from rehearse import record
from target import adsp_embedded, entry_files, loader_lab, poweroff, receipt_lab


def stage():
    subprocess.run(["bsdtar", "-xf", "-"], input=usb_modules(), check=True)
    Path("lib/firmware/velox-fixture.bin").write_bytes(bytes([7]))


CASES = ("device", "cut_release", "missing_ack", "wrong_close")
REPLACED = {"changed-init": "velox-init", "changed-controller": "dummy_hcd.ko",
            "changed-firmware": "lib/firmware/adsp.b41"}


def check_gate(text, damaged=False):
    poweroff.check_start(text)
    guard = "PHY /adsp_guard.ko errno=" + ("74" if damaged else "0")
    expected = ["VXFILES matched 97", "Run /velox-init as init process", loader_lab.READY,
                "VXFW reject adsp.b41 -74" if damaged else "VXFW matched 56", guard,
                "reboot: Power down" if damaged else "PHY /remote_fixture.ko errno=0"]
    require(all(text.count(s) == 1 for s in expected) and text.count("VXFILES ") == text.count("VXFW ") == 1
            and [text.index(s) for s in expected] == sorted(text.index(s) for s in expected)
            and not any(s in text for s in ("Kernel panic", "WARNING:", "Oops:", "BUG:", "Decoding failed")),
            "missing or out-of-order input verification")
    if damaged:
        require(text.count("PHY ") == 1 and not any(s in text for s in ("VXRP ", "VXLD ", "VXUSB ", "ACM endpoint")),
                "firmware rejection did not stop loading")
    return text.replace(guard+"\n", "", 1)


def validate(text, case):
    if case in REPLACED and case != "changed-firmware":
        return entry_files.check_rejected(text, REPLACED[case].encode(), fixture=True)
    text = check_gate(text, case == "changed-firmware")
    if case == "changed-firmware":
        return dict(firmware_rejected=True, vendor_modules=0, pid1_executed=True)
    handoff = ("VXLD queued", "VXOWN worker acquired", "VXOWN pid1 received", "VXLD running",
               "VXOBS write acknowledged", "VXLD scoped 0", "VXLD offline")
    require(text.count("VXOWN ") == 2 and all(text.count(event) == 1 for event in handoff)
            and [text.index(k) for k in handoff] == sorted(text.index(k) for k in handoff),
            "processor descriptor handoff failed")
    result = receipt_lab.verify(text, case, detached=True, drain=True, observer=True)
    result.update(worker_handoff=True, driver_result=receipt_lab.observer_result(text, case),
                  callback_overlap=receipt_lab.rx_overlap(text, case, delay=False), rx_drained=True,
                  missing_charger_topics=text.count("topic is NULL"),
                  feedback_null="feedback: cmd pointer is null" in text)
    return result


def damaged_overlay(name):
    root = Path("damage")
    path = root/name
    path.parent.mkdir(parents=True, exist_ok=True)
    data = Path(name).read_bytes()
    path.write_bytes(data[:-1]+bytes([data[-1]^1]))
    path.chmod(0o500 if name == "velox-init" else 0o400)
    return subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", name], cwd=root)


def run():
    image = Path("/work/target/arch/arm64/boot/Image")
    kernel = image.read_bytes()
    extra = (*entry_files.FIXTURE, "velox_ucsi_status.ko", "pmic_glink.ko", "ucsi_glink.ko")
    archive = adsp_embedded.embedded(kernel, "adsp_guard.ko", extra, fixture=True)
    require(b"VXRX callback" not in Path("ucsi_glink.ko").read_bytes(), "delay injection enabled")
    ram = Path("/strict/normal.initrd")
    require(digest(ram.read_bytes()) == record("strict-target")["external_initrd_sha256"], "wrong external archive")
    results = {}
    for case in (*CASES, *REPLACED):
        initrd = ram
        if case in REPLACED:
            initrd = Path("damaged.initrd")
            initrd.write_bytes(damaged_overlay(REPLACED[case])+ram.read_bytes())
        cmd = poweroff.command()+["-dtb", "fixture.dtb", "-kernel", str(image), "-initrd", str(initrd),
                                  "-append", "console=ttyAMA0 loglevel=7 ro panic=1"]
        log = Path("/proof", case+".log")
        host = receipt_lab.transport(cmd, log, case)
        results[case] = dict(validate(log.read_text(errors="replace"), case), **host)
    report = dict(virtual_hardware=True, virtual_uart_relay=True, physical_handshake_verified=False,
                  native_boot_verified=False, adsp_started=False, image_exported=False, external_test_init=False,
                  verified_files=len(entry_files.paths(fixture=True)), unchanged_initrd_cases=list(CASES),
                  embedded_kernel_sha256=digest(kernel), archive=archive, cases=results)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    {"stage": stage, "run": run}[sys.argv[1]]()
