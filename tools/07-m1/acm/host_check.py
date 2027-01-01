"""Run on the host outside Docker. Only the guest's virtual UART reaches stdio."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import time

if __package__:
    from .check import INPUTS
    from .live import Stream, exchange
else:
    from check import INPUTS
    from live import Stream, exchange


def finish_console(wire, deadline):
    # QEMU shares the boot console and the relay. Allow one trailing CRLF
    # before handing the first complete line to the strict frame parser.
    first = wire.line(deadline)
    if first != b"\r\n":
        wire.pending[:0] = first


def negative(wire, token, deadline, case):
    run_id = token.encode()
    if wire.line(deadline) != b"VX1 HELLO " + run_id + b"\n" or wire.pending:
        raise ValueError("invalid test greeting")
    if case == "partial":
        wire.send(b"VX1 PI", deadline)
    elif case == "echo_run":
        wire.send(b"VX1 PING " + run_id + b"\n", deadline)
    elif case in ("wrong_ack", "missing_ack", "wrong_close", "missing_close",
                  "wrong_release", "missing_release"):
        challenge = secrets.token_hex(16).encode()
        wire.send(b"VX1 PING " + challenge + b"\n", deadline)
        if wire.line(deadline) != b"VX1 READY " + run_id + b" " + challenge + b"\n":
            raise ValueError("missing test response")
        if case == "wrong_ack":
            wire.send(b"VX1 ACK " + run_id + b"\n", deadline)
        elif case.endswith(("_close", "_release")):
            wire.send(b"VX1 ACK " + challenge + b"\n", deadline)
            if wire.line(deadline) != b"VX1 DONE " + challenge + b"\n" or wire.pending:
                raise ValueError("missing USB completion")
            if case.endswith("_release"):
                wire.send(b"VX1 CLOSE " + run_id + b" " + challenge + b"\n", deadline)
                if wire.line(deadline) != b"VX1 CLOSED " + run_id + b" " + challenge + b"\n" or wire.pending:
                    raise ValueError("missing close acceptance")
                if case == "wrong_release":
                    wire.send(b"VX1 RELEASE " + run_id + b"\n", deadline)
                return dict(rejected=True, ack_confirmed=True, close_sent=True,
                            close_accepted=True, release_sent=case == "wrong_release")
            if case == "wrong_close":
                wire.send(b"VX1 CLOSE " + challenge + b" " + run_id + b"\n", deadline)
            return dict(rejected=True, ack_confirmed=True, close_sent=case == "wrong_close")
    else:
        raise ValueError("unknown test case")
    return dict(rejected=True)


def run(image, target, case):
    token = secrets.token_hex(16)
    cmd = ["docker", "run", "-i", "--rm", "--network", "none", "--pull", "never",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
           "-v", f"{image.resolve()}:/Image:ro", "-v", f"{target.resolve()}:/initrd:ro",
           Path("out/07m1/target/builder.id").read_text().strip(), "timeout", "45",
           "qemu-system-aarch64", "-nodefaults", "-no-reboot", "-machine",
           "virt-9.2,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
           "-smp", "4", "-m", "2048", "-nic", "none", "-monitor", "none",
           "-display", "none", "-kernel", "/Image", "-initrd", "/initrd",
           "-serial", "stdio", "-append",
           f"console=ttyAMA0 ro panic=0 init=/init CASE=live VELOX_RUN={token}"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        wire = Stream(child.stdout.fileno(), child.stdin.fileno())
        end = time.monotonic() + 50
        log = bytearray()
        try:
            if case == "no_config":
                result = dict(enumerated=False)
            else:
                while b"ttyACM0: USB ACM device" not in log or b"UDC configured busy" not in log:
                    log.extend(wire.line(end, 4096))
                    if len(log) > 131072:
                        raise ValueError("unexpected boot output")
                deadline = min(end, time.monotonic()+5)
                finish_console(wire, deadline)
                result = (exchange(wire, token, deadline) if case == "normal"
                          else negative(wire, token, deadline, case))
            log.extend(wire.pending)
            log.extend(child.communicate(timeout=15)[0])
            if child.returncode:
                raise ValueError("virtual machine did not shut down")
        except BaseException:
            child.kill()
            raise
    lines = log.decode("ascii", errors="replace").replace("\r\n", "\n")
    usb = ["new high-speed USB device number 2 using dummy_hcd", "ttyACM0: USB ACM device",
           "USB disconnect, device number 2"]
    if case == "no_config":
        if any(m in lines for m in (*usb, "ttyACM", "USB disconnect", "UDC ")):
            raise ValueError("premature USB publication")
        events = ["no bootconfig found", "Run /velox-init as init process", "VELOX07 reject split inputs"]
    else:
        busy = "UDC configured busy"
        if lines.count(busy) != 1 or not lines.index(usb[0]) < lines.index(busy) < lines.index(usb[2]):
            raise ValueError("invalid UDC state")
        outcome = "live acm verified" if case == "normal" else "reject live receipt"
        events = ["Load bootconfig: 232 bytes", "Run /velox-init as init process", *usb, "UDC released", "VELOX07 " + outcome]
    events.append("reboot: Power down")
    if (lines.count("VELOX07 ") != 1 or any(lines.count(m) != 1 for m in events)
            or [lines.index(m) for m in events] != sorted(lines.index(m) for m in events)
            or any(m in lines for m in ("VX1 ", "Kernel panic", "BUG:", "Oops:", "WARNING:"))):
        raise ValueError("invalid USB lifecycle")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    image = args.lab / "Image"
    target = args.target / "normal.initrd"
    known = json.loads((args.lab / "report.json").read_text())
    if (hashlib.sha256(image.read_bytes()).hexdigest() != known["kernel_sha256"]
            or hashlib.sha256(target.read_bytes()).hexdigest() != INPUTS["normal"]):
        raise ValueError("unexpected ACM inputs")
    missing = args.target / "no-config.initrd"
    if hashlib.sha256(missing.read_bytes()).hexdigest() != INPUTS["no-config"]:
        raise ValueError("unexpected control initrd")
    cases = {case: run(image, missing if case == "no_config" else target, case)
             for case in ("normal", "echo_run", "partial", "wrong_ack", "no_config")}
    print(json.dumps(dict(cases=cases, kernel_sha256=known["kernel_sha256"], external_host=True,
                          physical_usb_verified=False, native_boot_verified=False), indent=2))
