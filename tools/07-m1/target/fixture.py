"""Exercise the board predicates on virt, never boot a phone DT on virtual hardware."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from ram.start import bootconfig
from ram.verify import require
from target.outcomes import PREFIX, verify_status

COMMAND = ["qemu-system-aarch64", "-nodefaults", "-no-reboot", "-machine",
           "virt-9.2,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
           "-smp", "4", "-m", "2048", "-nic", "none", "-monitor", "none", "-display", "none"]
CASES = {"board": "board checks complete", "wrong-slot": "reject slot",
         "wrong-overlay": "reject overlay", "wrong-soc": "reject platform",
         "missing-identity": "reject missing key"}


def merged_board(record):
    from controller.stage import trees
    from controller.tree import Tree
    from builtin.check import digest

    headers = json.loads(Path("/record/layout.json").read_text())
    parts = json.loads(Path("/record/receipt.json").read_text())["partitions"]
    require(digest(Path("/dtbo.img").read_bytes()) == parts["dtbo"]["sha256"], "wrong dtbo")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        trees(Path("/"), folder, headers)
        merged = Tree(folder / f"base{record['reported_base']}.dtb")
        merged.apply(Tree(folder / f"board{record['reported_overlay']}.dtbo"))
    require(merged.strings(0, "compatible") == ["qcom,pineapple"] and
            merged.cells(0, "qcom,msm-id") == [557, 131072], "unexpected SoC")
    return merged


def identity_tree(record):
    merged = merged_board(record)
    return project_identity(merged)


def project_identity(merged):
    from controller.tree import Tree, checked, lib
    subprocess.run(COMMAND + ["-machine", "dumpdtb=virt.dtb"], check=True, timeout=30)
    # Preserve virt's model, memory, CPUs, interrupts and peripherals.
    for wrong in (False, True):
        dt = Tree("virt.dtb")
        for prop in ("compatible", "qcom,msm-id"):
            value = merged.prop(0, prop)
            if wrong and prop == "qcom,msm-id":
                value = struct.pack(">II", 557, 65536)
            checked(lib.fdt_setprop(dt.buf, 0, prop.encode(), value, len(value)))
        dt.validate()
        size = struct.unpack_from(">I", dt.buf, 4)[0]
        Path("other.dtb" if wrong else "board.dtb").write_bytes(dt.buf.raw[:size])
    merged.validate()
    return merged


def config_for(mode, vendor_config, record):
    require(mode in CASES and record["slot"] == "b", "incorrect fixture")
    return slot_config(mode, vendor_config, record, "b")


def slot_config(mode, vendor_config, record, slot):
    require(mode in CASES and slot in ("a", "b"), "invalid lab configuration")
    if mode == "missing-identity":
        return vendor_config
    keys = {"dtb_idx": record["reported_base"], "dtbo_idx": record["reported_overlay"],
            "prjname": record["reported_project"], "slot_suffix": "_" + slot}
    if mode == "wrong-slot":
        keys["slot_suffix"] = "_a" if slot == "b" else "_b"
    elif mode == "wrong-overlay":
        keys["dtbo_idx"] = 7
    extra = "".join(f"androidboot.{k}={v}\n" for k, v in keys.items()).encode("ascii")
    data = vendor_config[:-20] + extra
    return data + struct.pack("<II", len(data), sum(data)) + b"#BOOTCONFIG\n"


def verify_board(mode, log, *, entry="/velox-init"):
    require(entry in ("/init", "/velox-init"), "unknown PID 1")
    launch = "Run " + entry + " as init process"
    # Missing init_boot is a separate delivery test, not an identity variant.
    extra = {"missing-init": "reject missing init", "storage": "reject storage", "vendor": "reject vendor"}
    result = "VELOX07 " + (extra[mode] if mode in extra else CASES[mode])
    verify_status(log, mode)
    require(log.count(" as init process") == 1 and log.count(launch) == 1
            and log.count("reboot: Power down") == 1, "entry or shutdown")
    require([s for s in log.splitlines() if s.startswith("VELOX07 ")] == [result],
            "unexpected PID 1 response for " + mode)
    if mode != "wrong-soc":
        require(log.index(launch) < log.index(PREFIX) < log.index(result),
                "PID 1 outcome out of order")
    require(log.index(launch) < log.index(result) <
            log.index("reboot: Power down"), "wrong sequence")
    require(not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "kernel fault")


def exercise(vendor, original, args, image="Image"):
    record = json.loads(Path("/record/boot-path.json").read_text())
    identity_tree(record)
    for mode in CASES:
        Path("board.initrd").write_bytes(original + config_for(mode, bootconfig(vendor), record))
        log = Path(mode + ".log")
        subprocess.run(COMMAND + ["-kernel", image, "-dtb", "other.dtb" if mode == "wrong-soc" else "board.dtb",
                                  "-initrd", "board.initrd", "-serial", "file:" + str(log),
                                  "-append", args], check=True, timeout=90)
        verify_board(mode, log.read_text(errors="replace"))
    return CASES
