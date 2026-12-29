"""Observe guest-initiated poweroff on the diskless ARM64 SMC fixture."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from ram.verify import require
from target.fixture import COMMAND
from target.smc import psci


def command():
    cmd = COMMAND.copy()
    cmd[cmd.index("-machine") + 1] += ",virtualization=on"
    return cmd


def prepare(board):
    from controller.tree import Tree, checked, lib
    # Generate the virtual DT with the same CPU exception levels as the
    # test. Never transplant the phone's PSCI node or memory layout.
    psci(board, "smc")
    subprocess.run(command() + ["-machine", "dumpdtb=smc.dtb"], check=True, timeout=30)
    dt = Tree("smc.dtb")
    for key in ("compatible", "qcom,msm-id"):
        value = board.prop(0, key)
        checked(lib.fdt_setprop(dt.buf, 0, key.encode(), value, len(value)))
    dt.validate()
    psci(dt, "smc")
    size = int.from_bytes(dt.buf[4:8], "big")
    Path("smc.dtb").write_bytes(dt.buf.raw[:size])


def check_exit(messages, trace, *, reset=False, restart=False):
    reason = "guest-reset" if reset else "guest-shutdown"
    rows = [json.loads(line) for line in messages.splitlines()]
    require(not (reset and restart), "incompatible exit modes")
    expected = [("SHUTDOWN", reason)]
    if restart:
        expected.insert(0, ("RESET", "guest-reset"))
    require(len(rows) == 2 + len(expected) and all(isinstance(row, dict) for row in rows)
            and isinstance(rows[0].get("QMP"), dict) and rows[1] == {"return": {}},
            "unexpected QMP handshake or event count")
    for row, (event, cause) in zip(rows[2:], expected):
        require(row.get("event") == event and isinstance(row.get("data"), dict)
                and row["data"].get("guest") is True and row["data"].get("reason") == cause,
                "unexpected QMP reset or shutdown")
    # Inspect the terminal exception, not earlier PSCI calls during SMP startup.
    lines = trace.splitlines()
    require(len(lines) >= 4 and re.fullmatch(r"Taking exception 13 \[Secure Monitor Call\] on CPU [0-3]",
                                              lines[-4]) and
            lines[-3:] == ["...from EL2 to EL3", "...with ESR 0x17/0x5e000000",
                           "...handled as PSCI call"], "missing terminal SMC/PSCI trace")
    result = dict(terminal_psci_smc=True, qmp_reason=reason)
    if restart:
        result["prior_reset"] = "guest-reset"
    return result


def check_start(log):
    events = ("psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
              "Protected nVHE mode initialized successfully", "Run /velox-init as init process",
              "reboot: Power down")
    require(all(log.count(e) == 1 for e in events) and
            [log.index(e) for e in events] == sorted(log.index(e) for e in events),
            "unexpected EL2 or protected KVM startup")


def observe(cmd, *, reset=False, restart=False):
    require("virtualization=on" in cmd[cmd.index("-machine") + 1], "expected SMC machine")
    with tempfile.TemporaryDirectory() as folder:
        trace = Path(folder) / "exceptions"
        proc = subprocess.run(cmd + ["-qmp", "stdio", "-d", "int", "-D", str(trace)],
                              input=b'{"execute":"qmp_capabilities"}\n', stdout=subprocess.PIPE,
                              check=True, timeout=90)
        with trace.open("rb") as f:
            f.seek(max(0, trace.stat().st_size - 4096))
            return check_exit(proc.stdout, f.read().decode("ascii", errors="replace"), reset=reset, restart=restart)
