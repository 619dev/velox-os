# SPDX-License-Identifier: AGPL-3.0-only
"""Keep the virtual remote processor running across a complete ACM exchange."""
import json
import os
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
from rehearse import record
from target import loader_lab, poweroff, remote_lab, role_lab

REJECTED = {kind+"_"+frame for kind in ("cut", "wrong", "missing") for frame in ("ack", "close", "release")}
CASES = dict(delayed_status=(13, 0), **role_lab.CASES,
             **{case: role_lab.CASES["device"] for case in sorted(REJECTED)})
ACTIVE = {"delayed_status", "device", "late"} | REJECTED
DETACH_CASES = {"refused": (14, 0), **{k: CASES[k] for k in (
    "device", "cut_release", "missing", "late", "power", "unplugged", "host", "missing_ack")}}
DRAIN_ORDER = ["dwc3_msm", "wcd_usbss_i2c", "oplus_chg_v2"]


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


def late_modules():
    names = record("adsp-usb")["order"][81:]
    require(len(names) == 10 and names[-3:] == ["oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"],
            "unexpected final modules")
    return ["/lib/modules/"+name+".ko" for name in names]


def verify_detach(log, drain=False):
    begin = log.index("VXDET removing ucsi_glink")
    end = log.index("VXDET removed while running")
    events = [line[line.index("VXDET "):] for line in log.splitlines() if "VXDET " in line]
    removals = DRAIN_ORDER if drain else []
    expected = ["VXDET removing "+name for name in removals+["ucsi_glink"]]
    require(events == expected + ["VXDET notifications disabled", "VXDET removed while running"]
            and log.index("VXUSB ") < log.index(expected[0]) <= begin < log.index("VXCH command 5", begin)
            < log.index("VXDET notifications disabled") < end < log.index("VXQUIET ")
            and "VXCH command " not in log[log.index("VXDET notifications disabled"):]
            and "ucsi_qti_glink_write: Error" not in log[begin:],
            "unsafe UCSI teardown")


def rx_overlap(log, case, *, delay=True):
    overlap = delay and case not in ("no_ack", "refused")
    events = ["callback begin", "draining", "callback end", "drained"] if overlap else ["draining", "drained"]
    require(re.findall(r"VXRX ([^\n]*)\n", log) == events and log.count("VXRX ") == len(events),
            "missing or out-of-order PMIC callback barrier")
    require(log.index("VXDET removing ucsi_glink") < log.index("VXRX ") and
            log.index("VXRX drained") < log.index("VXOBS "), "result outside removal")
    return overlap


def observer_result(log, case):
    result = {"rebind": "stale", "no_ack": "timeout", "refused": "refused"}.get(case, "write acknowledged")
    require(log.count("VXOBS ") == 1 and "VXOBS "+result+"\n" in log, "wrong driver outcome")
    if case == "no_ack":
        def stamp(event):
            matches = re.findall(r"\[\s*(\d+)\.(\d{6})\]\[\s*T1\] " + re.escape(event), log)
            require(len(matches) == 1, "missing or duplicate UCSI timestamp")
            return int(matches[0][0])*1000000 + int(matches[0][1])
        wait = stamp("UCSI: ucsi_qti_glink_write: timed out") - stamp("VXDET write accepted without ack")
        require(4900000 <= wait < 7000000, "unexpected UCSI wait")
    return result


def check_rebind(log):
    lifecycle = re.findall(r"VXCH (created|removed|reprobe [^\n]*)\n", log)
    require(lifecycle == ["created", "removed", "created", "reprobe 0"] and
            log.index("VXRP start") < log.index("VXCH created") < log.index("VXSN active") <
            log.index("VXDET notifications disabled") < log.index("VXCH removed") <
            log.index("VXCH reprobe 0") < log.index("VXRX drained") < log.index("VXOBS stale") <
            log.index("VXDET stop withheld"), "endpoint not restored during removal")


def verify_refusal(log, drain, *, observer=False, timeout=False, rebind=False):
    loader_lab.check_worker(log)
    expected = ["PHY "+k+" errno=0" for k in ["/remote_fixture.ko", *loader_lab.modules(observer)]]
    require([s for s in log.splitlines() if s.startswith("PHY ")] == expected, "wrong refusal modules")
    failure = (["VXDET write accepted without ack", "UCSI: ucsi_qti_glink_write: timed out"] if timeout else
               ["VXDET notifications refused", "for client ucsi, rc=-107",
                "UCSI: ucsi_qti_glink_write: Error in sending message rc=-107"])
    if rebind:
        require(observer and not timeout, "rebind requires observer")
        check_rebind(log)
        failure = ["VXDET notifications disabled", "VXCH removed", "VXCH reprobe 0", "VXOBS stale"]
    elif observer:
        failure.append("VXOBS timeout" if timeout else "VXOBS refused")
    events = ["VXLD scoped 1", "VXRP load", "VXRP start", "VXCH created",
              "VXSN active 1 1 1 1 0", "VXROLE 0 1 1 1", "VXUSB role unavailable",
              *["VXDET removing "+k for k in (DRAIN_ORDER if drain else [])],
              "VXDET removing ucsi_glink", *failure, "VXDET stop withheld",
              "reboot: Power down"]
    if rebind:
        events.remove("VXCH created")
    require(log.count("VXDET ") == 3 + (len(DRAIN_ORDER) if drain else 0)
            and all(log.count(e) == 1 for e in events) and
            [log.index(e) for e in events] == sorted(log.index(e) for e in events) and
            not any(e in log for e in ("VXLD scoped 0", "VXLD offline", "VXLD released", "VXQUIET ",
                *([] if rebind else ["VXCH removed", "VXDET notifications disabled"]),
                "VXRP stop", "VXDET removed",
                "stopped remote processor", "Kernel panic", "Oops:", "BUG:", "WARNING:", "Unknown symbol",
                "VX1 ", "UDC configured", "ttyACM", "ACM endpoint", "VXSW role 2", "CFI failure")),
            "stop not withheld after notification failure")
    return dict(stop_requested=False, notifications_disabled=rebind, ucsi_removed=True,
                final_state="running at last check", usb_closed=False)


def split_console(log):
    # printk can interrupt the guest console between a complete load result
    # and its newline. Preserve both records, including the kernel timestamp.
    return re.sub(r"^(PHY /lib/modules/[\w.-]+\.ko errno=0)(\[ +\d+\.\d{6}\]\[ +T\d+\] VXCH command \d+)\n\n",
                  r"\1\n\2\n", log, flags=re.M)


def verify(log, case, *, detached=False, drain=False, observer=False):
    require(log.count("VXOBS ") == int(observer) and (not observer or (detached and drain)),
            "unexpected UCSI observation")
    if drain:
        log = split_console(log)
        loads = ["PHY "+path+" errno=0" for path in late_modules()]
        first = log.index("VXROLE ")
        last = log.index("UDC configured busy") if case in ACTIVE else log.index("VXUSB ")
        prefix = ["PHY /cdc-acm.ko errno=0", "PHY /dummy_hcd.ko errno=0"] if case in ACTIVE else []
        require(detached and [l for l in log[first:last].splitlines() if "PHY " in l] == prefix + loads,
                "wrong final vendor module order")
        for line in loads:
            log = log.replace(line+"\n", "", 1)
    if detached and case == "rebind":
        return dict(verify_refusal(log, drain, observer=observer, rebind=True), endpoint_rebound=True)
    if detached and case in ("refused", "no_ack"):
        return verify_refusal(log, drain, observer=observer, timeout=case == "no_ack")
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
    if detached:
        verify_detach(log, drain)
    else:
        require("VXDET " not in log, "unexpected removal")
    if observer:
        require(log.index("VXDET notifications disabled") < log.index("VXOBS write acknowledged")
                < log.index("VXDET removed while running"), "missing driver confirmation")
    evidence = role_lab.verify(log, role, detached=True, observer=observer) if detached else role_lab.verify(log, role)
    result = dict(evidence, usb_closed=case in ("device", "late", "delayed_status"))
    result["consumers_quiescent"] = True
    if detached:
        result.update(ucsi_removed=True, notifications_disabled=True, stop_requested=True)
    if cut:
        result.update(disconnected_before=case[4:].upper(), cleanup_within_one_second=True)
    if case == "delayed_status":
        result.update(port_before_device_role=True, status_delay_ms=250)
    return result


if __name__ == "__main__":
    mode = os.environ.get("VELOX_DETACH_TEST")
    observer = mode == "observer"
    embedded = os.getenv("embedded_observer") == "1"
    require(not embedded or observer, "wrong embedded diagnostic mode")
    drain = observer or mode == "drain"
    detach = drain or mode == "detach"
    if sys.argv[1] == "stage":
        loader_lab.stage(role_lab.extend, observer=observer)
        with Path("modules.h").open("a") as f:
            f.write("#define VELOX_CHANNEL 1\n#define VELOX_ROLE 1\n#define VELOX_ROLE_RECEIPT 1\n")
            if observer:
                f.write("#define VELOX_UCSI_OBSERVER 1\n")
            if detach:
                f.write("#define VELOX_DETACH_TEST 1\n")
            if drain:
                f.write("#define VELOX_DRAIN_TEST 1\n")
                f.write("static const char *const late[] = {" + ", ".join(map(json.dumps, late_modules())) + "};\n")
    else:
        subprocess.run(["bsdtar", "-xf", "-"], input=usb_modules(), check=True)

        def validate(log, case):
            result = verify(log, case, detached=detach, drain=drain, observer=observer)
            if observer:
                result["driver_result"] = observer_result(log, case)
                result.update(callback_overlap=rx_overlap(log, case, delay=not embedded), rx_drained=True)
            if drain:
                result.update(missing_charger_topics=log.count("topic is NULL"),
                              feedback_null="feedback: cmd pointer is null" in log)
            return result

        cases = DETACH_CASES if detach else CASES
        extra = ()
        if observer:
            cases = {"rebind": (16, 0), "no_ack": (15, 0), **cases}
            extra = ("pmic_glink.ko", "velox_ucsi_status.ko", "ucsi_glink.ko")
        kernel_digest = None
        if embedded:
            proof = json.loads(Path("/tmp/board-proof.json").read_text())
            require(set(proof["archive"]["diagnostic_modules"]) == set(extra) and
                    not proof["archive"]["callback_delay"], "wrong embedded modules")
            kernel_digest = proof["embedded_kernel_sha256"]
            cases = {case: cases[case] for case in ("device", "refused", "no_ack")}
        report = remote_lab.run(validate, ("-dtb", "fixture.dtb"), cases,
                                transport=transport, overlay_modules=() if embedded else extra,
                                embedded_sha256=kernel_digest)
        if observer:
            report.update(diagnostic_modules=list(extra), independent_driver_result=True,
                          physical_ack_verified=False)
        if detach:
            report.update(physical_unbind_verified=False, removal_order=[*(DRAIN_ORDER if drain else []), "ucsi_glink"])
        report.update(vendor_modules=len(loader_lab.modules()) + (10 if drain else 0) - 2 * int(observer),
                      virtual_uart_relay=True, usb_verified=False)
        if embedded:
            report.update(external_test_init=True, diagnostic_overlay=False)
            proof["fixture"] = report
            report = proof
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
