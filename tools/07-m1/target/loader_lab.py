# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the verified vendor loader against an inert software remoteproc."""
import json
from pathlib import Path
import subprocess
import sys

from device import require
from rehearse import record
from target import remote_lab
from target.adsp_route import ADSP, LOADER, route
from target.fixture import merged_board
from target.poweroff import check_start, command


def modules():
    names = record("adsp-usb")["order"][:81]
    require(len(set(names)) == len(names) == 81 and names[-1] == "adsp_loader_dlkm"
            and not any("ufs" in k for k in names), "unexpected loader sequence")
    return ["/lib/modules/"+k+".ko" for k in names]


def stage(extend=None):
    from controller.tree import Tree, checked, lib
    import hashlib
    vendor = Path("/vendor_boot.img").read_bytes()
    require(hashlib.sha256(vendor).hexdigest() == record("receipt")["partitions"]["vendor_boot"]["sha256"],
            "unexpected vendor_boot")
    board = merged_board(record("boot-path"))
    route(board)
    node = board.node(LOADER)
    require(set(board.properties(node)) == {"compatible", "phandle", "status", "qcom,rproc-handle",
                                            "qcom,adsp-state"} and board.cells(node, "qcom,adsp-state") == [0]
            and board.resolve(LOADER, "qcom,rproc-handle", 1) == [ADSP], "changed loader selection")
    subprocess.run(command()+["-machine", "dumpdtb=virt.dtb"], check=True)
    tree = Tree("virt.dtb")
    ref = bytes.fromhex("0000f123")
    require(all(tree.prop(i, "phandle") != ref for i in tree.nodes()), "fixture handle collision")
    for name, props in (("velox-fixture", {"compatible": b"velox,remote-fixture\0", "phandle": ref}),
                        ("velox-loader", {"compatible": b"qcom,adsp-loader\0", "qcom,adsp-state": bytes(4),
                                          "qcom,rproc-handle": ref})):
        offset = checked(lib.fdt_add_subnode(tree.buf, 0, name.encode()))
        for key, value in props.items():
            checked(lib.fdt_setprop(tree.buf, offset, key.encode(), value, len(value)))
    if extend:
        extend(tree, board)
    checked(lib.fdt_pack(tree.buf))
    tree.validate()
    require(tree.resolve("/velox-loader", "qcom,rproc-handle", 1) == ["/velox-fixture"], "wrong fixture")
    Path("fixture.dtb").write_bytes(tree.buf.raw[:int.from_bytes(tree.buf.raw[4:8], "big")])
    Path("modules.h").write_text("static const char *const drivers[] = {"+
                                 ", ".join(map(json.dumps, modules()))+"};\n")


def verify(log, case):
    check_start(log)
    require(all(log.count(k) == 1 for k in ("Machine model: linux,dummy-virt", " as init process",
            "Load bootconfig: 232 bytes", "Run /velox-init", "reboot: Power down",
            "powering up velox-fixture")) and not any(k in log for k in ("Kernel panic", "Oops:",
            "BUG:", "WARNING:", "Unknown symbol", "disagrees about version", "CFI failure")),
            "guest startup failure")
    data, error = remote_lab.CASES[case]
    marker = "adsp-loader velox-loader: adsp_load_fw: "
    failure = {"missing": "request_firmware failed: -2", "bad_data": "Failed to load program segments: -74",
               "timeout": "can't start rproc velox-fixture: -110"}
    require(log.count(marker+"Load default ADSP\n") == 1 and
            log.count(marker+"Load default ADSP DTB\n") == 1 and
            log.count(marker+"Q6 image loading failed") == int(bool(error)) and
            log.count("remote processor velox-fixture is now up") == int(not error) and
            log.count("stopped remote processor velox-fixture") == int(not error) and
            (not error or log.count(failure[case]) == 1), "unexpected vendor loader result")
    loaded = [s for s in log.splitlines() if s.startswith("PHY ")]
    require(loaded == ["PHY "+k+" errno=0" for k in ["/remote_fixture.ko", *modules()]],
            "unexpected module insertion")
    events = [s[s.index("VXLD "):] for s in log.splitlines() if "VXLD " in s]
    callbacks = [s[s.index("VXRP "):] for s in log.splitlines() if "VXRP " in s]
    expected = [] if data is None else ["VXRP load"]
    if data in (0, 1):
        expected.append("VXRP start")
    if not error:
        expected.append("VXRP stop")
    require(callbacks == expected and events == ["VXLD queued"] +
            (["VXLD unconfirmed"] if error else ["VXLD running", "VXLD released"]) + ["VXLD offline"]
            and log.index(loaded[-1]) < log.index("VXLD queued") < log.index("VXLD offline") <
            log.index("reboot: Power down"), "unexpected loader transitions")
    return dict(write_accepted=True, running=not error, callbacks=callbacks, final_state="offline",
                kernel_errno=error, btf_warning="BTF mismatch" in log)


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        stage()
    else:
        report = remote_lab.run(verify, ("-dtb", "fixture.dtb"))
        report.update(vendor_modules=len(modules()), vendor_loader=True)
        Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")
