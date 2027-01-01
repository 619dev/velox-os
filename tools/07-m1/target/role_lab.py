# SPDX-License-Identifier: AGPL-3.0-only
"""Project the measured connector graph onto an isolated software role switch."""
import json
from pathlib import Path
import sys

from device import require
from rehearse import record
from target import channel_lab, loader_lab, remote_lab
from target.adsp_route import PMIC

CASES = {"device": (7, 0), "power": (8, 0), "host": (9, 0), "late": (11, 0), "missing": (10, 0), "unplugged": (12, 0)}


def extend(tree, board):
    from controller.tree import checked, lib
    from target.interfaces import inventory
    modules, _ = inventory(Path("/vendor_boot.img").read_bytes())
    require("usb_role_switch_register" in modules["dwc3_msm"]["required"] and
            loader_lab.modules()[-1].endswith("adsp_loader_dlkm.ko") and
            record("adsp-usb")["order"][-1] == "dwc3-msm", "unexpected switch provider")
    channel_lab.extend(tree, board)
    port = PMIC + "/qcom,ucsi/connector/port/endpoint"
    controller = "/soc/ssusb@a600000"
    peer = controller + "/port/endpoint"
    require(board.resolve(port, "remote-endpoint", 1) == [peer] and
            board.resolve(peer, "remote-endpoint", 1) == [port] and
            board.prop(board.node(controller), "usb-role-switch") == b"", "changed USB graph")
    a, b = bytes.fromhex("0000f124"), bytes.fromhex("0000f125")
    require(all(tree.prop(n, "phandle") not in (a, b) for n in tree.nodes()), "role graph collision")
    root = "/velox-switch"
    node = checked(lib.fdt_add_subnode(tree.buf, 0, b"velox-switch"))
    compat = b"velox,role-switch\0"
    checked(lib.fdt_setprop(tree.buf, node, b"compatible", compat, len(compat)))
    child = "/velox-pmic/ucsi"
    checked(lib.fdt_setprop(tree.buf, tree.node(root), b"usb-role-switch", b"", 0))
    checked(lib.fdt_add_subnode(tree.buf, tree.node(child), b"connector"))
    for path, own, remote in ((root, a, b), (child+"/connector", b, a)):
        p = checked(lib.fdt_add_subnode(tree.buf, tree.node(path), b"port"))
        ep = checked(lib.fdt_add_subnode(tree.buf, p, b"endpoint"))
        checked(lib.fdt_setprop(tree.buf, ep, b"phandle", own, 4))
        checked(lib.fdt_setprop(tree.buf, ep, b"remote-endpoint", remote, 4))


def verify(log, case, *, detached=False, observer=False):
    result = loader_lab.verify(log, "normal", observer=observer)
    return dict(result, **classify(log, case, detached=detached))


def classify(log, case, *, detached=False):
    def events(prefix):
        return [line[line.index(prefix):] for line in log.splitlines() if prefix in line]

    # Switch enum, Type-C device role, sink role, and partner presence.
    role, data, sink, partner = {
        "device": (2, 1, 1, 1), "late": (2, 1, 1, 1), "power": (0, 1, 1, 1),
        "unplugged": (0, 1, 1, 0), "host": (1, 0, 0, 1), "missing": (-1, 0, 0, 0),
    }[case]
    present = int(role >= 0)
    expected = ["VXSW probed"]
    if present:
        expected += ["VXSW registered", f"VXSW role {role}"]
    states = ["VXSN before 1 0 0 0 1", f"VXSN active 1 1 1 {present} {1-present}",
              "VXSN after 1 0 0 0 1" if detached else f"VXSN after 1 0 1 {present} {1-present}"]
    sample = f"VXROLE {role} {data} {sink} {partner}"
    require(events("VXSW ") == expected and events("VXSN ") == states and
            events("VXROLE ") == [sample], "unexpected role or port")
    require(log.index(states[0]) < log.index("VXSW probed") < log.index("VXCH created")
            < log.index(states[1]) < log.index(sample) < log.index("VXCH removed")
            < log.index(states[2]), "wrong channel lifetime")
    retry = "PPM init failed (-517)"
    # A pending retry can observe ENOTCONN after the synthetic endpoint goes away.
    active, _, removed = log.partition("VXCH removed")
    if case == "missing":
        # A capability query completed before removal can also finish logging
        # its deferred probe after removal. Only one such work item can be pending.
        pending = active.rpartition(retry)[2]
        if "VXCH command 6" in pending and "VXCH command " not in removed:
            removed = removed.replace(retry, "", 1)
        removed = removed.replace("PPM init failed (-107)", "")
    require(active.count("PPM init failed") == active.count(retry) and
            "PPM init failed" not in removed and
            (retry in log) == (case in ("missing", "late")) and "ucsi_register failed" not in log,
            "unexpected initialization result")
    if present:
        require(log.index("VXSW registered") < log.index("VXCH command 18") <
                log.index(expected[-1]) < log.index(states[1]), "wrong role transition")
        if case == "late":
            require(log.index("VXCH command 6") < log.index("VXSW registered") <
                    log.index(retry) < log.index("VXCH command 7"), "expected a deferred port")
    else:
        require("VXCH command 7" not in log and log.index(retry) < log.index(states[1]),
                "missing switch incorrectly allowed port setup")
    return dict(switch={-1: "absent", 0: "none", 1: "host", 2: "device"}[role],
                typec_device=bool(data), sink=bool(sink), partner=bool(partner),
                deferred=retry in log, port_created=bool(present))


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        loader_lab.stage(extend)
        with Path("modules.h").open("a") as f:
            f.write("#define VELOX_CHANNEL 1\n#define VELOX_ROLE 1\n")
    else:
        report = remote_lab.run(verify, ("-dtb", "fixture.dtb"), CASES)
        report.update(vendor_modules=len(loader_lab.modules()), usb_verified=False)
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
