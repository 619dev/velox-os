# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the embedded PID 1 without a test overlay or USB emulation."""
import json
import re
from pathlib import Path
import secrets

from boot_identity import properties
from builtin.check import digest
from layout import aligned
from ram.start import bootconfig
from ram.verify import require
from ram.warm import reserve
from target import poweroff, entry_payload
from target.quiet import capture_console
from target.cmdline import vendor_args
from target.direct import addresses, boot_tree, STUB, trampoline
from target.fixture import merged_board, config_for
from target.measured_initrd import fixture
from target.entry_ram import inert_archive, legacy_block
from target.placement_replay import expand_tree
from target.usb_entry import record


def evidence(log, token, expected, modules):
    poweroff.check_start(log)
    loads = [f"PHY /lib/modules/{m}.ko errno=0" for m in modules]
    status = "root-ro worker-ready" if expected == "board checks complete" else expected
    markers = [f"VELOX07 {expected}"]
    if expected != "reject log device":
        markers.insert(0, f"VELOX07 waffle pid1 {status} run={token}")
    events = [line[line.index("VELOX07 "):] if "VELOX07 " in line else line
              for line in log.splitlines() if "PHY " in line or "VELOX07 " in line]
    require(log.count(" as init process") == 1 and "Decoding failed" not in log
            and events == loads + markers and log.index(markers[-1]) < log.index("reboot: Power down"),
            "unexpected USB entry sequence")
    require(not any(x in log for x in ("Kernel panic", "BUG:", "Oops:", "WARNING:", "VXUART ",
                                       "VXUSB ", "dummy_hcd", "oplus_chg_modules_init",
                                       "kernel_fw_update_init")), "fault or unexpected late driver")


def timeout_evidence(text, event="VELOX07 waffle pid1 reject driver timeout", seconds=30):
    def timestamp(event):
        stamps = [re.match(r"^\[\s*(\d+)\.(\d{6})\]", line)
                  for line in text.splitlines() if event in line]
        require(len(stamps) == 1 and stamps[0], "missing or ambiguous kernel timestamp")
        return int(stamps[0][1])*1000000 + int(stamps[0][2])

    elapsed = timestamp(event) - timestamp("Run /velox-init as init process")
    require(seconds*1000000 <= elapsed < (seconds+10)*1000000, "driver timeout outside expected window")


def exercise(mode, vendor, ram, expected, payload, builtin, transport, *, verify=None):
    token = secrets.token_hex(16)
    other = ("1" if token[0] == "0" else "0") + token[1:]
    silent = mode == "silent"
    usb = None if mode in ("baseline", "missing-usb") else other if mode == "wrong-usb" else token
    request = None if mode == "baseline" else other if mode == "wrong-return" else token
    suffix = "loglevel=6 init=/init ro panic=1" if silent else "loglevel=7 init=/init ro panic=1 console=ttyAMA0"
    image, args = entry_payload.extract(payload, token, vendor_args(vendor), suffix, usb, request)
    return boot(mode, vendor, ram, expected, image, args, token, builtin, transport, verify=verify)


def boot(mode, vendor, ram, expected, image, args, token, builtin, transport, *, verify=None):
    silent = mode == "silent"
    Path("entry.Image").write_bytes(image)
    config = config_for("wrong-slot" if mode == "wrong-slot" else "board",
                        bootconfig(vendor), record("boot-path"))
    window, data, _ = fixture(record("window"), record("initrd-range"), ram, config)
    Path("test.initrd").write_bytes(data)
    kernel, dtb, start, end = addresses(window)
    raw = boot_tree(args, start, end, properties())
    tree = expand_tree(reserve(raw) if silent else raw, record("boot-placement")["fdt_bytes"])
    gaps = entry_payload.headroom(kernel, transport["runtime_bytes"], dtb, len(tree), start)
    require(transport.setdefault("gaps", gaps) == gaps, "placement changed between cases")
    Path("board.dtb").write_bytes(tree)
    Path("entry.bin").write_bytes(trampoline(kernel, dtb))
    log = Path(f"entry-{mode}.log")
    cmd = []
    if mode == "storage":
        cmd += ["-blockdev", "driver=null-co,node-name=sentinel,size=16777216,read-only=on",
                "-device", "nvme,drive=sentinel,serial=velox-test"]
    for name, addr in (("entry.Image", kernel), ("board.dtb", dtb), ("test.initrd", start), ("entry.bin", STUB)):
        cpu = ",cpu-num=0" if addr == STUB else ""
        cmd += ["-device", f"loader,file={name},addr={addr:#x},force-raw=on{cpu}"]
    if silent:
        console, result = capture_console(cmd, smc=True)
        text = console.decode(errors="replace")
        # At loglevel 6 the RAM console lacks the informational EL2 and
        # module traces. Only claim the command, PID 1 decision and shutdown.
        require(text.count("reboot: Power down") == 1 and not any(x in text for x in
                ("Kernel panic", "Oops:", "BUG:", "WARNING:", "Decoding failed")), "silent boot fault")
        marker = f"VELOX07 waffle pid1 {expected} run={token}"
        entry_payload.check_command(text, builtin, args)
        messages = [line[line.index("VELOX07 "):] for line in text.splitlines() if "VELOX07 " in line]
        require(messages == [marker] and text.index("Kernel command line: ") < text.index(marker)
                < text.index("reboot: Power down"), "lost or ambiguous silent marker")
        return dict(result, outcome=expected, serial=False)
    result = poweroff.observe(poweroff.command() + ["-serial", "file:" + str(log)] + cmd)
    text = log.read_text(errors="replace")
    entry_payload.check_command(text, builtin, args)
    if verify:
        return dict(result, outcome=expected, **verify(text, token, mode, expected))
    modules = []
    if mode in ("board", "wrong-minor"):
        modules = record("phy")["early_order"] + ["nvmem_qcom-spmi-sdam", "eud"]
    elif mode == "driver-stall":
        require(record("phy")["early_order"][:2] == ["repeater", "gh_arm_drv"], "changed stall target")
        modules = ["repeater"]
        timeout_evidence(text)
        result["driver_deadline_ms"] = 30000
    evidence(text, token, expected, modules)
    return dict(result, modules=len(modules), outcome=expected)


def ramdisk(vendor, mode, *, replacement=None):
    size = int.from_bytes(vendor[24:28], "little")
    overlay = record("boot-overlay")
    sample = record("modified-init")
    length = sample["header"]["ramdisk_bytes"]
    require(overlay["generic_compressed_bytes"] == length and overlay["generic_blocks"] == 1,
            "unexpected generic geometry")
    raw = inert_archive(overlay["generic_unpacked_bytes"], sample["init_bytes"] + (mode == "wrong-init"),
                        log_node={"wrong-kmsg": "regular", "wrong-minor": "wrong-minor"}.get(mode, "normal"),
                        stall_driver=mode == "driver-stall", stall_clock=mode == "clock-stall",
                        damaged_firmware=mode == "damaged-firmware", replacement=replacement)
    generic = legacy_block(raw, length)
    return vendor[4096:4096+size] + generic.ljust(aligned(length), b"\0")


def check_usb_binary(binary):
    required = (b"reject USB suppliers", b"VX1 CLOSED %s %s\n", b"VX1 RELEASE ")
    forbidden = (b"dummy_udc.0", b"VXUART", b"VXCUT ", b"soft_connect", b"/sys/kernel/boot_adsp/boot")
    require(all(marker in binary for marker in required) and
            not any(marker in binary for marker in forbidden), "unexpected USB diagnostic profile")


def run():
    report = json.loads(Path("report.json").read_text())
    vendor = Path("/vendor_boot.img").read_bytes()
    binary = Path("velox-init").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"]
            and digest(Path("Image").read_bytes()) == report["kernel_sha256"]
            and digest(binary) == report["init_sha256"], "wrong entry inputs")
    check_usb_binary(binary)
    config = Path("derived.config").read_bytes()
    require(digest(config) == report["config_sha256"], "unexpected kernel configuration")
    builtin, = [json.loads(line.split("=", 1)[1]) for line in config.decode().splitlines()
                if line.startswith("CONFIG_CMDLINE=")]
    payload, transport = entry_payload.pack(Path("/boot.img").read_bytes(), Path("Image").read_bytes(),
                                           report, record("fastboot"), record("receipt")["partitions"]["boot"])
    poweroff.prepare(merged_board(record("boot-path")))
    overlay = record("boot-overlay")
    length = record("modified-init")["header"]["ramdisk_bytes"]
    cases = {"silent": "reject USB suppliers", "board": "reject USB suppliers", "baseline": "board checks complete",
             "missing-usb": "reject USB request", "wrong-usb": "reject USB request",
             "wrong-return": "reject USB request", "wrong-slot": "reject slot", "storage": "reject storage",
             "wrong-minor": "reject USB suppliers", "wrong-kmsg": "reject log device", "wrong-init": "reject split inputs",
             "driver-stall": "reject driver timeout"}
    proof = {k: report[k] for k in ("kernel_sha256", "kernel_bytes", "init_sha256", "config_sha256")}
    results = {k: exercise(k, vendor, ramdisk(vendor, k), v, payload, builtin, transport) for k, v in cases.items()}
    proof.update(native_boot_verified=False, physical_usb_verified=False,
                 transport=transport, guest_commands_verified=True, cases=results,
                 synthetic_generic=dict(compressed_bytes=length, unpacked_bytes=overlay["generic_unpacked_bytes"],
                                        device_nodes=overlay["matched_devices"]))
    Path("usb-entry.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
