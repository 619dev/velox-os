# SPDX-License-Identifier: AGPL-3.0-only
"""Project selected 11.7 identity fields onto virt and exercise a separate A-only PID 1."""
import json
import os
from pathlib import Path
import subprocess

from builtin.check import digest
from target.slot_identity import resolve
from device import require
from target.check import kernel_inputs
from target.fixture import CASES, COMMAND, project_identity, slot_config, verify_board
from target.image_v4 import decode, encode, split


def run():
    src = Path("/a")
    pins = json.loads(os.environ["OTA_PINS"])
    for name in ("boot", "vendor_boot", "init_boot", "dtbo"):
        raw = (src/(name+".img")).read_bytes()
        require(pins[name] == dict(size=len(raw), sha256=digest(raw)), "changed A input")
    kernel = Path("Image").read_bytes()
    kernel_inputs(kernel, Path("derived.config").read_bytes(), Path("initramfs_data.cpio").read_bytes(),
                  Path("velox-init").read_bytes(), Path("initramfs_inc_data").read_bytes())
    with (src/"boot.img").open("rb") as fp:
        page = fp.read(4096)
    trial = encode(kernel, int.from_bytes(page[16:20], "little"))
    Path("decoded").write_bytes(decode(trial, page, digest(kernel), pins["boot"]["size"]))
    vendor = (src/"vendor_boot.img").read_bytes()
    original, config = split(vendor, (src/"init_boot.img").read_bytes())
    headers = json.loads(Path("/record/slot-rebuild.json").read_text())["headers"]
    merged, identity, mapping = resolve(pins)
    require(merged.strings(0, "compatible") == ["qcom,pineapple"] and
            merged.cells(0, "qcom,msm-id") == [557, 131072], "different A SoC")
    project_identity(merged)
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " console=ttyAMA0 ro panic=1"
    require("init=" not in args, "entry must come from kernel")
    boundary = headers["vendor_boot"]["ramdisk_bytes"]
    cases = dict(CASES, vendor="reject vendor", **{"missing-init": "reject missing init"})
    cases["b-index"] = "reject overlay"
    for mode in cases:
        data = {"vendor": original[boundary:], "missing-init": original[:boundary]}.get(mode, original)
        setup = mode if mode in CASES else "board"
        values = dict(identity, reported_overlay=mapping["b_index"]) if mode == "b-index" else identity
        Path("board.initrd").write_bytes(data + slot_config(setup, config, values, "a"))
        log = Path(mode+".log")
        subprocess.run(COMMAND + ["-kernel", "decoded", "-dtb", "other.dtb" if mode == "wrong-soc" else "board.dtb",
                                  "-initrd", "board.initrd", "-serial", "file:"+str(log),
                                  "-append", args], check=True, timeout=90)
        verify_board("wrong-overlay" if mode == "b-index" else mode, log.read_text(errors="replace"))
    result = dict(slot="a", simulated_identity=identity, mapping=mapping, kernel_sha256=digest(kernel),
                  payload_bytes=len(trial), cases=cases, phone_contacted=False, device_boot_verified=False)
    Path("slot-a-lab.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    run()
