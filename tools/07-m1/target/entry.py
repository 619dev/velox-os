"""Replay observed init= alongside the kernel's built-in rdinit= under QEMU."""
from pathlib import Path
import json
import subprocess

from builtin.check import digest
from ram.verify import require
from ram.start import bootconfig
from target.fixture import COMMAND, config_for, verify_board
from target.check import STOCK_RAM, RELEASE


def validate(log, level):
    require(level in (6, 7), "unreviewed log level")
    command = [line.partition("Kernel command line: ")[2].split() for line in log.splitlines()
               if "Kernel command line: " in line]
    require(len(command) == 1, "ambiguous kernel command line")
    args = command[0]
    for key, value in (("rdinit", "/velox-init"), ("init", "/init"), ("loglevel", str(level))):
        require([arg for arg in args if arg.startswith(key + "=")] == [key + "=" + value],
                "wrong " + key)
    require(args.count("bootconfig") == 2 and "console=ttynull" in args, "different command line")
    require("Linux version " + RELEASE + " " in log and "Failed to execute" not in log,
            "unexpected kernel or entry failure")
    if level == 7:
        verify_board("board", log)
    else:
        # pr_info is filtered at loglevel 6. Require independent kmsg and
        # stdout evidence here; the companion level 7 run checks the exec line.
        markers = ["Kernel command line:", "VELOX07 waffle pid1 root-ro worker-ready",
                   "VELOX07 board checks complete", "reboot: Power down"]
        require(all(log.count(m) == 1 for m in markers) and log.count("VELOX07 ") == 2,
                "incomplete quiet boot")
        positions = [log.index(m) for m in markers]
        require(positions == sorted(positions) and not any(m in log for m in
                (" as init process", "Kernel panic", "Oops:", "BUG:", "Decoding failed")), "quiet failure")
    return [a for a in args if not a.startswith("loglevel=")]


def run():
    root = Path("/record")
    args = json.loads((root / "early-args.json").read_text())
    receipt = json.loads((root / "target.json").read_text())
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == json.loads((root / "receipt.json").read_text())["partitions"]["vendor_boot"]["sha256"],
            "vendor mismatch")
    require(args["init"] == "/init" and not args["rdinit_present"] and args["loglevel"] == 6,
            "unreviewed boot arguments")
    require(digest(Path("/target/Image").read_bytes()) == receipt["kernel_sha256"], "kernel mismatch")
    stock = Path("/target/normal.initrd").read_bytes()
    config = bootconfig(vendor)
    require(digest(stock) == STOCK_RAM and stock.endswith(config), "external ramdisk mismatch")
    board = json.loads((root / "boot-path.json").read_text())
    Path("replay.initrd").write_bytes(stock[:-len(config)] + config_for("board", config, board))
    cmd = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " loglevel=6 init=/init console=ttyAMA0 ro panic=1"
    require("rdinit=" not in cmd, "rdinit must come from the kernel")
    arguments = []
    for level in (6, 7):
        output = Path(f"entry-{level}.log")
        subprocess.run(COMMAND + ["-kernel", "/target/Image", "-initrd", "replay.initrd",
                                  "-dtb", "/target/board.dtb", "-serial", "file:" + str(output),
                                  "-append", cmd.replace("loglevel=6", f"loglevel={level}")],
                       timeout=90, check=True)
        log = output.read_text(errors="replace")
        arguments.append(validate(log, level))
        print("\n".join(s for s in log.splitlines() if any(m in s for m in
              ("Kernel command line: ", " as init process", "VELOX07 ", "reboot: Power down"))))
    require(arguments[0] == arguments[1], "other boot arguments changed")
    from target.quiet import quiet
    silent = cmd.replace(" console=ttyAMA0", "")
    result = {"matched": quiet("replay.initrd", silent, "board"),
              "invalid_run": quiet("replay.initrd", silent + " VELOX_RUN=invalid", "invalid-run"),
              "missing_identity": quiet("/target/normal.initrd", silent, "missing-identity")}
    Path("quiet.json").write_text(json.dumps(result, indent=2) + "\n")
    print(result)


if __name__ == "__main__":
    run()
