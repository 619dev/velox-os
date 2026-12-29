"""Two consecutive PID 1 entries on diskless QEMU, never an Android return claim."""
import json
from pathlib import Path
import secrets
import subprocess

from ram.verify import require
from ram.warm import device_tree
from target.fixture import COMMAND
from target.phy import prepare, validate

RESULTS = {"ready": "worker complete", "fifo": "reject readiness", "missing": "reject exec",
           "stall": "reject worker timeout", "wait-board": "stopped before charger"}
ENTRY = "Run /velox-init as init process"


def evidence(log, name, mode, token):
    result = RESULTS[mode]
    require(log.count(ENTRY) == log.count(" as init process") == 2 and
            log.count("reboot: Power down") == log.count("reboot: Restarting system") == 1 and
            not any(x in log for x in ("Kernel panic", "Oops:", "BUG:", "WARNING:", "Unknown symbol")),
            "unexpected boot or shutdown")
    release = {"target": "6.1.174-velox-target", "stock": "6.1.174-gf870a38a2536"}[name]
    require(all(log.count(x) == 2 for x in ("Linux version " + release + " ",
            "Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes")),
            "unexpected kernel, platform or boot configuration")
    first, second = log.rsplit("Linux version " + release + " ", 1)
    require(first.count(ENTRY) == second.count(ENTRY) == 1, "wrong entry count per boot")
    events = ["VELOX07 " + result, f"VXRETURN {token} {result}", "VELOX07 restart requested",
              "reboot: Restarting system"]
    require(all(first.count(x) == 1 for x in events) and first.count("VXRETURN ") == 1 and
            first.count("VELOX07 ") == 2 and first.index(ENTRY) < first.index(events[0]) and
            [first.index(x) for x in events] == sorted(first.index(x) for x in events),
            "wrong result before restart")
    require("reboot: Power down" not in first and "reboot: Power down" in second and
            second.count("VELOX07 ") == second.count("VELOX07 previous result confirmed") == 1
            and second.index(ENTRY) < second.index("VELOX07 previous result confirmed") < second.index("reboot: Power down")
            and not any(x in second for x in ("VXRETURN ", "PHY ", "WAIT ", "TEST worker")),
            "unexpected second entry")
    require(first.count("TEST worker stalled") == int(mode == "stall"), "stall not exercised")
    if mode == "stall":
        require(first.index(ENTRY) < first.index("TEST worker stalled") < first.index(events[0]),
                "stall after timeout")
    if mode == "wait-board":
        validate(first.split(events[2])[0], name, mode, end=events[1])
    else:
        require("PHY " not in first and "WAIT " not in first, "unexpected module load")
    return result


def run(smc=False):
    inputs = prepare(restart=True)
    command = COMMAND.copy()
    command.remove("-no-reboot")
    if smc:
        command[command.index("-machine") + 1] += ",virtualization=on"
    device_tree(command)
    if smc:
        from target.smc import check_trees
        comparison = check_trees(inputs["early_order"])
    cases = {}
    for name, kernel, args in (("target", "/target/Image", ""),
                               ("stock", "stock", "bootconfig rdinit=/velox-init")):
        for mode in RESULTS:
            token = secrets.token_hex(16)
            output = Path(f"{name}-{mode}.log")
            subprocess.run(command + ["-kernel", kernel, "-dtb", "warm.dtb", "-initrd", "test.initrd",
                           "-serial", "file:" + str(output), "-append",
                           f"console=ttyAMA0 ro panic=0 {args} CASE={mode} RETURN_ID={token}"],
                           timeout=55, check=True)
            log = output.read_text(errors="replace")
            cases[output.stem] = evidence(log, name, mode, token)
            if smc:
                from target.smc import check_boot
                check_boot(log)
            print(output.stem, cases[output.stem], flush=True)
    report = dict(cases=cases, resets_per_case=1, native_boot_verified=False,
                  android_return_verified=False, independent_recovery_verified=False)
    if smc:
        report["psci"] = comparison
    Path("report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    run()
