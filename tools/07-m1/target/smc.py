"""Compare PSCI descriptions without supplying the phone DT to QEMU."""
import json
from pathlib import Path
from ram.verify import require


def psci(tree, method):
    nodes = [n for n in tree.nodes() if "arm,psci-1.0" in tree.strings(n, "compatible")]
    require(len(nodes) == 1, "ambiguous PSCI node")
    node, = nodes
    path = tree.path(node)
    current = path
    while current:
        require(tree.status(current) in (["ok"], ["okay"]), "disabled PSCI path")
        current = current.rsplit("/", 1)[0]
    require(tree.strings(node, "method") == [method], "unexpected PSCI method")
    return dict(path=path, method=method, compatible=tree.strings(node, "compatible"))


def check_boot(log):
    boots = log.split("reboot: Restarting system")
    require(len(boots) == 2, "expected one restart")
    for boot in boots:
        for line in ("psci: probing for conduit method from DT.", "psci: PSCIv1.1 detected in firmware.",
                     "psci: Using standard PSCI v0.2 function IDs"):
            require(boot.count(line) == 1, "missing PSCI initialization")


def check_trees(order):
    from builtin.check import digest
    from controller.tree import Tree
    from target.fixture import merged_board
    record = Path("/record")
    board = json.loads((record / "boot-path.json").read_text())
    require((board["reported_base"], board["reported_overlay"], board["reported_project"]) ==
            (2, 11, 22825), "wrong board")
    config = Path("/target/derived.config").read_bytes()
    require(digest(config) == json.loads((record / "target.json").read_text())["config_sha256"],
            "wrong config")
    require(b"CONFIG_ARM_PSCI_FW=y" in config.splitlines(), "PSCI not built in")
    require(not {"qcom_dload_mode", "qcom_reboot_reason"} & {n.replace("-", "_") for n in order},
            "unexpected platform reset module")
    physical = psci(merged_board(board), "smc")
    guest = psci(Tree("warm.dtb"), "smc")
    return dict(ota=physical, guest=guest, target_psci_builtin=True, firmware_call_traced=False)


if __name__ == "__main__":
    from target.restart import run
    run(smc=True)
