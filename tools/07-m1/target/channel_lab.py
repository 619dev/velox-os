# SPDX-License-Identifier: AGPL-3.0-only
"""Bind real PMIC and UCSI modules to a diskless, local RPMsg endpoint."""
import json
from pathlib import Path
import sys

from device import require
from target import loader_lab, remote_lab
from target.adsp_route import CHANNEL, PMIC

CASES = {"port": (6, 0), "version": (5, 0), "refused": (3, 0), "zero": (4, 0), "absent": (0, 0)}


def extend(tree, board):
    from controller.tree import checked, lib
    require(board.strings(board.node(PMIC), "compatible") == ["qcom,pmic-glink"],
            "unexpected PMIC driver")
    for parent, name, props in (
            ("/velox-fixture", "endpoint", {"qcom,glink-channels": CHANNEL}),
            ("/", "velox-pmic", {"compatible": "qcom,pmic-glink", "qcom,pmic-glink-channel": CHANNEL,
                                  "qcom,subsys-name": "lpass"}),
            ("/velox-pmic", "ucsi", {"compatible": "qcom,ucsi-glink"})):
        node = checked(lib.fdt_add_subnode(tree.buf, tree.node(parent), name.encode()))
        for key, value in props.items():
            data = value.encode()+b"\0"
            checked(lib.fdt_setprop(tree.buf, node, key.encode(), data, len(data)))


def verify(log, case):
    result = loader_lab.verify(log, "normal")
    events = [s[s.index("VXCH "):] for s in log.splitlines() if "VXCH " in s]
    snapshots = [s[s.index("VXSN "):] for s in log.splitlines() if "VXSN " in s]
    if case == "port":
        commands = [1, 5, 4, 6, 4, 7, 4, 18, 4, 5, 4]
        require(events == ["VXCH created"] + [f"VXCH command {n}" for n in commands] + ["VXCH removed"]
                and snapshots == ["VXSN before 1 0 0 0 1", "VXSN active 1 1 1 1 0", "VXSN after 1 0 1 1 0"]
                and "PPM init failed" not in log and "ucsi_register failed" not in log
                and log.index(snapshots[0]) < log.index(events[0]) < log.rindex(events[-2])
                < log.index(snapshots[1]) < log.index(events[-1]) < log.index("VXRP stop")
                < log.index(snapshots[2]), "unexpected port lifecycle")
        return dict(result, events=events, snapshots=snapshots)
    replies = {"version": ["version 288", "version 288", "write refused"],
               "refused": ["read refused"], "zero": ["version 0"], "absent": []}
    expected = ["VXCH "+e for e in ["created", *replies[case], "removed"]] if replies[case] else []
    active = int(case != "absent")
    bound = int(case == "version")
    require(events == expected and snapshots == ["VXSN before 1 0 0 0 1",
            f"VXSN active 1 {active} {bound} 0 1", f"VXSN after 1 0 {bound} 0 1"], "wrong channel state")
    reason = {"version": "PPM init failed (-107)", "refused": "ucsi_register failed rc=-107",
              "zero": "ucsi_register failed rc=-19"}
    if active:
        require(log.count(reason[case]) == 1 and log.index(snapshots[0]) < log.index(events[0])
                < log.index(reason[case]) < log.index(snapshots[1]) < log.index(events[-1])
                < log.index("VXRP stop") < log.index(snapshots[2]), "unexpected UCSI failure")
    return dict(result, events=events, snapshots=snapshots)


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        loader_lab.stage(extend)
        with Path("modules.h").open("a") as f:
            f.write("#define VELOX_CHANNEL 1\n")
    else:
        report = remote_lab.run(verify, ("-dtb", "fixture.dtb"), CASES)
        report.update(vendor_modules=len(loader_lab.modules()), usb_verified=False)
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
