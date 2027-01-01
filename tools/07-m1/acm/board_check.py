"""External host handshake against the target kernel with a test PID 1 overlay."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import time

if __package__:
    from .live import Stream, exchange
else:
    from live import Stream, exchange


def supplier_events(text, mode):
    baseline = json.loads(Path("docs/07-m1/phy.json").read_text())
    order = baseline["early_order"]
    if (len(order) != 63 or len(set(order)) != 63
            or set(order).intersection(baseline["controller_modules"])):
        raise ValueError("invalid supplier baseline")
    modules = order if mode == "board" else []
    nodes = "pdc tlmm gcc tcsr smmu gpi qup i2c pmic ucsi repeater hs ss".split() if modules else []
    expected = [f"PHY /lib/modules/{m}.ko errno=0" for m in modules] + ["WAIT " + k for k in nodes]
    if modules:
        expected.extend(["ACM controller absent", "ACM partial setup released", "ACM port 0 unbound released", "ACM port 0 reused released"])
    if ([line for line in text.splitlines() if "PHY /lib/modules/" in line or line.startswith(("PHY ", "WAIT ", "ACM "))] != expected
            or any(x in text for x in ("Unknown symbol", "oplus_chg_modules_init", "kernel_fw_update_init",
                                       "board checks complete", "WARNING:", "Restarting system"))):
        raise ValueError("unexpected supplier activity")
    return expected, dict(loaded=len(modules), unbound=nodes, partial_cleanup=bool(modules),
                          controller_absent_verified=bool(modules),
                          unbound_acm_cycles=2 if modules else 0)


def run(target, images, proof, mode, suppliers=False):
    token = secrets.token_hex(16)
    cmd = ["docker", "run", "-i", "--rm", "--network", "none", "--pull", "never",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-e", "PYTHONPATH=/project/tools/07-m1", "-w", "/tmp"]
    for path, dest in ((target/"Image", "/Image"), (images/"vendor_boot.img", "/vendor_boot.img"),
                       (proof/"smc.dtb", "/tmp/smc.dtb"), (Path("docs/07-m1"), "/record"),
                       (Path("platform/oneplus12"), "/project/platform/oneplus12"),
                       (Path("tools/07-m1"), "/project/tools/07-m1")):
        cmd += ["-v", f"{path.resolve()}:{dest}:ro"]
    cmd += [Path("out/07m1/target/builder.id").read_text().strip(), "timeout", "45",
            "python3", "-B", "/project/tools/07-m1/acm/board_guest.py", mode, token,
            "suppliers" if suppliers else "uart"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        wire = Stream(child.stdout.fileno(), child.stdin.fileno())
        log = bytearray()
        deadline = time.monotonic()+50
        try:
            if mode == "board" and not suppliers:
                while b"VELOX07 board checks complete" not in log:
                    log.extend(wire.line(deadline, 4096))
                    if len(log) > 131072:
                        raise ValueError("excessive startup output")
                result = exchange(wire, token, min(deadline, time.monotonic()+5))
                log.extend(wire.pending)
            else:
                result = dict(receipt_sent=False)
            log.extend(child.communicate(timeout=50)[0])
            if child.returncode:
                raise ValueError("board fixture failed")
        except BaseException:
            child.kill()
            raise
    text = log.decode(errors="replace")
    outcome = {"board": "stopped before charger" if suppliers else "root-ro worker-ready",
               "wrong-slot": "reject slot", "storage": "reject storage",
               "wrong-model": "reject supplier model"}[mode]
    steps = []
    if suppliers:
        steps, counts = supplier_events(text, mode)
        result.update(counts)
    events = ["Linux version 6.1.174-velox-target ", "Run /velox-init as init process",
              *steps, f"VELOX07 waffle pid1 {outcome} run={token}"]
    if mode == "board" and not suppliers:
        events += ["VELOX07 board checks complete", "VXUART complete"]
    elif "VXUART" in text or "worker-ready" in text:
        raise ValueError("unexpected readiness")
    events.append("reboot: Power down")
    if (any(text.count(e) != 1 for e in events)
            or [text.index(e) for e in events] != sorted(text.index(e) for e in events)
            or any(e in text for e in ("VX1 ", "VXUART failed", "Kernel panic", "Oops:", "BUG:"))):
        raise ValueError("unexpected board sequence")
    return dict(result, outcome=outcome)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("target", "images", "proof"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--suppliers", action="store_true")
    args = parser.parse_args()
    modes = ["board", "wrong-slot", "storage"]
    if args.suppliers:
        modes.append("wrong-model")
    cases = {mode: run(args.target, args.images, args.proof, mode, args.suppliers) for mode in modes}
    report = dict(cases=cases, uart_overlay=True, external_host=True, physical_usb_verified=False,
                  native_boot_verified=False)
    if args.suppliers:
        report["supplier_overlay"] = True
    print(json.dumps(report, indent=2))
