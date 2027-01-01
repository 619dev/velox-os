"""External host handshake against the target kernel with a test PID 1 overlay."""
import argparse
import json
from pathlib import Path
import secrets
import subprocess
import time

if __package__:
    from .host_check import finish_console, negative
    from .live import Stream, exchange, open_usb
else:
    from host_check import finish_console, negative
    from live import Stream, exchange, open_usb


def supplier_events(text, mode, measured=False):
    baseline = json.loads(Path("docs/07-m1/phy.json").read_text())
    order = baseline["early_order"]
    if (len(order) != 63 or len(set(order)) != 63
            or set(order).intersection(baseline["controller_modules"])):
        raise ValueError("invalid supplier baseline")
    if measured:
        order = order + ["nvmem_qcom-spmi-sdam", "eud"]
    modules = order if mode == "board" else []
    nodes = "pdc tlmm gcc tcsr smmu gpi qup i2c pmic ucsi repeater hs ss".split() if modules else []
    if measured and modules:
        nodes.extend(["sdam", "eud"])
    expected = [f"PHY /lib/modules/{m}.ko errno=0" for m in modules] + ["WAIT " + k for k in nodes]
    if measured and modules:
        expected.insert(len(modules), "PHY SDAM and EUD registered")
        expected.append("PHY USB rails 0/7 bound")
    if modules:
        expected.extend(["ACM controller absent", "ACM partial setup released", "ACM port 0 unbound released", "ACM port 0 reused released"])
    if ([line for line in text.splitlines() if "PHY /lib/modules/" in line or line.startswith(("PHY ", "WAIT ", "ACM "))] != expected
            or any(x in text for x in ("Unknown symbol", "oplus_chg_modules_init", "kernel_fw_update_init",
                                       "board checks complete", "WARNING:", "Restarting system"))):
        raise ValueError("unexpected supplier activity")
    return expected, dict(loaded=len(modules), unbound=nodes, partial_cleanup=bool(modules),
                          controller_absent_verified=bool(modules),
                          unbound_acm_cycles=2 if modules else 0)


def usb_events(text, handshake, rejected):
    if text.count("USB close confirmed") != int(handshake and not rejected):
        raise ValueError("unexpected USB close status")
    if not handshake:
        if any(x in text for x in ("PHY ", "VXUSB ", "UDC ", "ttyACM", "dummy_hcd", "cdc_acm")):
            raise ValueError("USB activity before board approval")
        return []
    start = "new high-speed USB device number 2 using dummy_hcd"
    stop = "USB disconnect, device number 2"
    busy = "UDC configured busy"
    if (text.count(busy) != 1 or not text.find(start) < text.index(busy) < text.find(stop)
            or text.count("VXUSB ") != 1 or text.count("PHY ") != 2
            or "WARNING:" in text or "Unknown symbol" in text):
        raise ValueError("unexpected virtual controller activity")
    # The host driver may probe before or after the gadget sees SET_CONFIGURATION.
    return ["PHY /cdc-acm.ko errno=0", "PHY /dummy_hcd.ko errno=0", start,
            "ttyACM0: USB ACM device", "ACM endpoint verified", *([] if rejected else ["USB close confirmed"]),
            stop, "UDC released",
            "VXUSB reject live receipt" if rejected else "VXUSB live acm verified"]


def run(target, images, proof, mode, suppliers=False, strict=False, usb=None):
    # Docker -v would create a directory in place of a missing fixture.
    for source in (target/"Image", images/"vendor_boot.img", proof/"smc.dtb"):
        if not source.is_file():
            raise ValueError(f"missing board input file: {source}")
    bad_open = mode in ("wrong-open", "missing-open")
    rejected = bad_open or mode in ("wrong-ack", "missing-ack", "wrong-close", "missing-close", "wrong-release", "missing-release")
    handshake = (rejected or mode in ("board", "wrong-return")) and not suppliers
    reset = strict and handshake and mode == "board"
    token = secrets.token_hex(16)
    cmd = ["docker", "run", "-i", "--rm", "--network", "none", "--pull", "never",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-e", "PYTHONPATH=/project/tools/07-m1", "-w", "/tmp"]
    for path, dest in ((target/"Image", "/Image"), (images/"vendor_boot.img", "/vendor_boot.img"),
                       (proof/"smc.dtb", "/tmp/smc.dtb"), (Path("docs/07-m1"), "/record"),
                       (Path("platform/oneplus12"), "/project/platform/oneplus12"),
                       (Path("tools/07-m1"), "/project/tools/07-m1")):
        cmd += ["-v", f"{path.resolve()}:{dest}:ro"]
    profile = "strict-return" if strict else "uart"
    if suppliers:
        profile = "strict-suppliers" if strict else "suppliers"
    if usb:
        profile = "strict-usb"
        cmd += ["-v", f"{usb.resolve()}:/modules:ro"]
    cmd += [Path("out/07m1/target/builder.id").read_text().strip(), "timeout", "45",
            "python3", "-B", "/project/tools/07-m1/acm/board_guest.py", mode, token, profile]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        wire = Stream(child.stdout.fileno(), child.stdin.fileno())
        log = bytearray()
        deadline = time.monotonic()+50
        try:
            if handshake:
                while (b"VELOX07 board checks complete" not in log or
                       (usb and (b"ttyACM0: USB ACM device" not in log or b"ACM endpoint verified" not in log))):
                    log.extend(wire.line(deadline, 4096))
                    if len(log) > 131072:
                        raise ValueError("excessive startup output")
                end = min(deadline, time.monotonic()+5)
                if usb and not bad_open:
                    open_usb(wire, token, end)
                    finish_console(wire, end)
                if bad_open:
                    if mode == "wrong-open":
                        other = ("0" if token[0] != "0" else "1") + token[1:]
                        open_usb(wire, other, end)
                    # Keep stdin open through the guest deadline. An early
                    # HELLO or another protocol frame fails the log check.
                    while b"UDC released" not in log:
                        log.extend(wire.line(deadline, 4096))
                        if len(log) > 131072:
                            raise ValueError("excessive USB output")
                    result = dict(rejected=True, ack_confirmed=False)
                elif rejected:
                    result = negative(wire, token, end, mode.replace("-", "_"))
                    # Keep stdin open through the guest timeout so EOF cannot
                    # substitute for an absent ACK.
                    log.extend(wire.line(deadline, 4096))
                    result.setdefault("ack_confirmed", False)
                else:
                    result = exchange(wire, token, end, confirm_close=bool(usb))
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
               "wrong-model": "reject USB model" if usb else "reject supplier model"}["board" if handshake else mode]
    steps = []
    if suppliers:
        steps, counts = supplier_events(text, mode, strict)
        result.update(counts)
        if strict:
            if counts["loaded"]:
                result["regulators"] = dict(expected=7, bound=0)
            result["additional_registered"] = ["qcom,spmi-sdam", "msm-eud"] if counts["loaded"] else []
    events = ["Linux version 6.1.174-velox-target ", "Run /velox-init as init process",
              *steps, f"VELOX07 waffle pid1 {outcome} run={token}"]
    if handshake:
        events.append("VELOX07 board checks complete")
    elif "VXUART" in text or "worker-ready" in text:
        raise ValueError("unexpected readiness")
    if usb:
        events.extend(usb_events(text, handshake, rejected))
        result.update(virtual_usb_enumerated=handshake, udc_released=handshake,
                      endpoint_verified=handshake, descriptor_matched=handshake,
                      open_confirmed=handshake and not bad_open,
                      close_confirmed=handshake and not rejected)
    if handshake:
        events.append("VXUART failed" if rejected else "VXUART complete")
    events.append("reboot: Restarting system" if reset else "reboot: Power down")
    if strict:
        reason = "guest-reset" if reset else "guest-shutdown"
        events.append("VXEXIT " + reason)
        result.update(qmp_reason=reason, terminal_psci_smc=True)
    if (text.count("VXUART ") != int(handshake) or text.count("VXEXIT ") != int(strict)
            or ("reboot: Power down" if reset else "reboot: Restarting system") in text):
        raise ValueError("conflicting board outcome")
    if (any(text.count(e) != 1 for e in events)
            or [text.index(e) for e in events] != sorted(text.index(e) for e in events)
            or any(e in text for e in ("VX1 ", "Kernel panic", "Oops:", "BUG:"))):
        raise ValueError("unexpected board sequence")
    return dict(result, outcome=outcome)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("target", "images", "proof"):
        parser.add_argument(arg, type=Path)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--strict-return", action="store_true")
    profiles.add_argument("--suppliers", action="store_true")
    profiles.add_argument("--strict-suppliers", action="store_true")
    profiles.add_argument("--strict-usb", type=Path)
    args = parser.parse_args()
    suppliers = args.suppliers or args.strict_suppliers
    strict = args.strict_return or args.strict_suppliers or bool(args.strict_usb)
    modes = ["board", "wrong-slot", "storage"]
    if suppliers or args.strict_usb:
        modes.append("wrong-model")
    if args.strict_return or args.strict_usb:
        modes.extend(["wrong-ack", "missing-ack", "wrong-return"])
    if args.strict_usb:
        modes.extend(["wrong-open", "missing-open", "wrong-close", "missing-close", "wrong-release", "missing-release"])
    cases = {mode: run(args.target, args.images, args.proof, mode, suppliers, strict, args.strict_usb)
             for mode in modes}
    report = dict(cases=cases, uart_overlay=True, external_host=True, physical_usb_verified=False,
                  native_boot_verified=False)
    if suppliers:
        report["supplier_overlay"] = True
    if args.strict_return:
        report["strict_return"] = True
    if args.strict_suppliers:
        report["strict_suppliers"] = True
    if args.strict_usb:
        report["strict_usb"] = True
    print(json.dumps(report, indent=2))
