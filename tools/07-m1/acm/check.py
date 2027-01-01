# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise both CDC ACM endpoints inside QEMU. Never opens a host USB port."""
import hashlib
import json
from pathlib import Path
import secrets
import subprocess

INPUTS = {
    "normal": "f7abb1b455badc8f8f1750cc103fd36c54e5103293230e3c675441d88af1eb56",
    "no-config": "1f5b96b7cb22036881f7c50ffb8ae2c2e658c9427b2f451c9b593ce5a90e314a",
}
CASES = {"normal": "acm verified", "invalid": "reject request",
         "partial": "reject request timeout", "stale": "reject response",
         "badack": "reject ack", "no-config": "reject split inputs",
         "missing": "reject exec"}


def validate(log, mode, nonce):
    if any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "Decoding failed", "WARNING:")):
        raise ValueError("kernel fault")
    markers = ["Machine model: linux,dummy-virt",
               "no bootconfig found" if mode == "no-config" else "Load bootconfig: 232 bytes",
               "Run /velox-init as init process"]
    connected = mode not in ("no-config", "missing")
    usb = ["new high-speed USB device number 2 using dummy_hcd", "ttyACM0: USB ACM device"]
    if connected:
        markers.extend(usb)
        busy = "UDC configured busy"
        before = "HOST ttyACM0" if mode == "normal" else "USB disconnect"
        if log.count(busy) != 1 or not log.index(usb[0]) < log.index(busy) < log.index(before):
            raise ValueError("invalid UDC state")
    elif any(x in log for x in (*usb, "USB disconnect", "ttyACM", "UDC ")):
        raise ValueError("premature USB publication")
    if mode == "normal":
        markers.append(f"HOST ttyACM0 VELOX07 worker-ready {nonce}\n")
    if connected:
        markers.extend(["USB disconnect, device number 2", "UDC released"])
    markers.extend(["VELOX07 " + CASES[mode] + "\n", "reboot: Power down"])
    if (log.count(" as init process") != 1 or log.count("HOST ") != (mode == "normal")
            or log.count("VELOX07 ") != 1 + (mode == "normal")
            or any(log.count(m) != 1 for m in markers)
            or [log.index(m) for m in markers] != sorted(log.index(m) for m in markers)):
        raise ValueError(f"unexpected startup in {mode}.log")


def run():
    target = Path("/target/derived.config").read_bytes()
    if hashlib.sha256(target).hexdigest() != "999883a401cad4e0be993fedd79d5e087c4627098cebbb68a56a9cd062d32fcb":
        raise ValueError("unexpected target kernel configuration")
    shared = ["CONFIGFS_FS", "USB_GADGET", "USB_LIBCOMPOSITE", "USB_U_SERIAL",
              "USB_F_ACM", "USB_CONFIGFS", "USB_CONFIGFS_ACM"]
    common = set(target.decode().splitlines()) & set(Path("acm.config").read_text().splitlines())
    if any(f"CONFIG_{key}=y" not in common for key in shared):
        raise ValueError("missing built-in ACM support")
    if not {"CONFIG_USB_DWC3_MSM=m", "# CONFIG_USB_DUMMY_HCD is not set"} <= set(target.decode().splitlines()):
        raise ValueError("unexpected board controller configuration")
    for name, digest in INPUTS.items():
        if hashlib.sha256(Path(f"/target/{name}.initrd").read_bytes()).hexdigest() != digest:
            raise ValueError("unexpected initrd")
    for mode, result in CASES.items():
        nonce = secrets.token_hex(16)
        initrd = "no-config" if mode == "no-config" else "normal"
        output = Path(mode + ".log")
        subprocess.run(["qemu-system-aarch64", "-nodefaults", "-no-reboot", "-machine",
                        "virt-9.2,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
                        "-smp", "4", "-m", "2048", "-nic", "none", "-monitor", "none",
                        "-display", "none", "-kernel", "Image", "-initrd", f"/target/{initrd}.initrd",
                        "-serial", "file:" + str(output), "-append",
                        f"console=ttyAMA0 ro panic=1 init=/init CASE={mode} NONCE={nonce}"],
                       timeout=60, check=True)
        validate(output.read_text(errors="replace"), mode, nonce)
        print(mode, result, flush=True)
    report = dict(shared_builtins=shared, cases=CASES, initrd_sha256=INPUTS, native_boot_verified=False,
                  physical_usb_verified=False, controller="dummy_udc.0",
                  kernel_sha256=hashlib.sha256(Path("Image").read_bytes()).hexdigest())
    Path("report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
