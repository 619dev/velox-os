# SPDX-License-Identifier: AGPL-3.0-only
"""Keep the virtual remote processor running across a complete ACM exchange."""
import json
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time

from acm.board_check import usb_events
from acm.board_guest import usb_modules
from acm.host_check import finish_console, negative
from acm.live import Stream, exchange, open_usb
from device import require
from target import loader_lab, poweroff, remote_lab, role_lab

REJECTED = {kind+"_"+frame for kind in ("cut", "wrong", "missing") for frame in ("ack", "close", "release")}
CASES = dict(delayed_status=(13, 0), **role_lab.CASES,
             **{case: role_lab.CASES["device"] for case in sorted(REJECTED)})
ACTIVE = {"delayed_status", "device", "late"} | REJECTED


def transport(cmd, log, case):
    token = secrets.token_hex(16)
    cmd[cmd.index("-append")+1] += " VELOX_RUN="+token
    monitor, endpoint = socket.socketpair()
    trace = Path("exceptions")
    data = bytearray()
    result = {}
    with monitor, endpoint:
        fd = endpoint.fileno()
        cmd += ["-serial", "stdio", "-chardev", f"socket,id=qmp,fd={fd}", "-mon",
                "chardev=qmp,mode=control", "-d", "int", "-D", str(trace)]
        monitor.sendall(b'{"execute":"qmp_capabilities"}\n')
        with subprocess.Popen(cmd, pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              bufsize=0) as proc:
            wire = Stream(proc.stdout.fileno(), proc.stdin.fileno())
            try:
                if case in ACTIVE:
                    deadline = time.monotonic()+60
                    while b"ACM endpoint verified" not in data:
                        data.extend(wire.line(deadline, 4096))
                        require(len(data) < 262144, "excessive startup output")
                    end = time.monotonic()+5
                    open_usb(wire, token, end)
                    finish_console(wire, end)
                    if case in REJECTED:
                        result = negative(wire, token, end, case.replace("cut_", "missing_"))
                        if case.startswith("cut_"):
                            wire.send(b"!", end)
                        data.extend(wire.line(deadline, 4096))
                    else:
                        result = exchange(wire, token, end, confirm_close=True)
                    data.extend(wire.pending)
                data.extend(proc.communicate(timeout=60)[0])
                require(proc.returncode == 0, "guest failed")
            except BaseException:
                proc.kill()
                raise
            finally:
                log.write_bytes(data)
        endpoint.close()
        with monitor.makefile("rb") as stream:
            messages = stream.read(8192)
    with trace.open("rb") as f:
        f.seek(max(0, f.seek(0, 2)-4096))
        return dict(poweroff.check_exit(messages, f.read().decode(errors="replace")), exchange=result)


def check_timeout(segment, *, disconnected=False):
    # Kernel messages may share a line with a partial serial print.
    def timestamp(event):
        stamps = re.findall(r"\[\s*(\d+)\.(\d{6})\]\[[^\]\n]+\] [^\n\[]*" + re.escape(event), segment)
        require(len(stamps) == 1, "missing or ambiguous USB timestamp")
        return int(stamps[0][0])*1000000 + int(stamps[0][1])
    elapsed = timestamp("USB disconnect, device number 2") - timestamp("ttyACM0: USB ACM device")
    if disconnected:
        cleanup = timestamp("VXLD scoped 0") - timestamp("USB disconnect, device number 2")
        require(0 < elapsed < 5500000 and 0 < cleanup < 1000000, "delayed USB disconnect cleanup")
    else:
        require(5500000 <= elapsed < 10000000, "unexpected USB timeout window")


def verify(log, case):
    role = "device" if case in REJECTED or case == "delayed_status" else case
    start = log.index("VXROLE ")
    stop = log.index("VXQUIET consumers gone")
    require(log.count("VXQUIET ") == 1, "unsafe processor release")
    segment = log[start:stop]
    cut = case.startswith("cut_")
    require(log.count("VXCUT ") == log.count("UDC had already stopped") == int(cut),
            "unexpected controller disconnect")
    require(log.index("VXLD running") < start < stop < log.index("VXLD scoped 0") < log.index("VXCH removed") <
            log.index("VXRP stop") < log.index("VXLD offline") and
            log.count("VXCH removed") == 1 and "VX1 " not in log and log.count("VXUSB ") == 1,
            "wrong receipt lifetime")
    if case == "delayed_status":
        require(log.count("VXCH status held") == 1 and
                log.index("VXCH status held") < log.index("VXWAIT port without device role", log.index("VXCH status held")) <
                log.index("VXCH command 18") < log.index("VXSW role 2") < start, "unobserved role delay")
    if case in REJECTED and case.startswith("missing_"):
        check_timeout(segment)
    if case in ACTIVE:
        expected = usb_events(segment, True, case in REJECTED)
        if cut:
            check_timeout(log, disconnected=True)
            frame = {"cut_ack": 3, "cut_close": 5, "cut_release": 7}[case]
            expected.insert(-3, f"VXCUT before {frame}")
            expected.insert(-2, "udc dummy_udc.0: UDC had already stopped")
            expected[-1] = "VXUSB reject lost endpoint"
        require(all(log.count(key) == 1 for key in expected) and
                [segment.index(k) for k in expected] == sorted(segment.index(k) for k in expected),
                "wrong virtual USB order")
        # The lower-level verifier expects the original 81 vendor modules only.
        for line in expected[:2]:
            log = log.replace(line+"\n", "", 1)
    else:
        require("VXUSB role unavailable" in segment and not any(k in log for k in
                ("dummy_hcd", "ttyACM", "ACM endpoint", "UDC ", "USB close confirmed")), "unexpected USB")
    result = dict(role_lab.verify(log, role), usb_closed=case in ("device", "late", "delayed_status"))
    result["consumers_quiescent"] = True
    if cut:
        result.update(disconnected_before=case[4:].upper(), cleanup_within_one_second=True)
    if case == "delayed_status":
        result.update(port_before_device_role=True, status_delay_ms=250)
    return result


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        loader_lab.stage(role_lab.extend)
        with Path("modules.h").open("a") as f:
            f.write("#define VELOX_CHANNEL 1\n#define VELOX_ROLE 1\n#define VELOX_ROLE_RECEIPT 1\n")
    else:
        subprocess.run(["bsdtar", "-xf", "-"], input=usb_modules(), check=True)
        report = remote_lab.run(verify, ("-dtb", "fixture.dtb"), CASES, transport=transport)
        report.update(vendor_modules=len(loader_lab.modules()), virtual_uart_relay=True, usb_verified=False)
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
