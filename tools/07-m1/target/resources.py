"""Trace OnePlus 12 USB resource references outside modules.dep on the recorded board."""
import json
from pathlib import Path
import subprocess

from builtin.check import digest
from ram.verify import require
from target.fixture import merged_board
from target.bindings import NODES, PIN_NODES, PIN_MODULES
from target.interfaces import compare, inventory, kernel_exports
from usb_report import dependencies, module


def decode(cells, provider, pairs=False):
    """Resolve each provider's own cell count, including zero-argument clocks."""
    refs = []
    i = 0
    while i < len(cells):
        require(0 < cells[i] < 0xffffffff, "invalid phandle")
        path, width = provider(cells[i])
        i += 1
        require(0 <= width <= len(cells) - i, "truncated resource")
        refs.append(dict(path=path, args=cells[i:i+width]))
        i += width
    n = 2 if pairs else 1
    require(refs and len(refs) % n == 0, "incomplete resource")
    return [refs[i:i+n] for i in range(0, len(refs), n)]


def enabled(tree, path):
    while path:
        require(tree.status(path) in (["okay"], ["ok"]), "disabled node " + path)
        path = path.rsplit("/", 1)[0]


def resources(tree, path):
    from controller.tree import checked, lib
    enabled(tree, path)
    node = tree.node(path)
    result = {}
    types = {"clocks": "clock", "resets": "reset", "interconnects": "interconnect", "iommus": "iommu", "dmas": "dma"}
    for prop in tree.properties(node):
        kind = types.get(prop)
        if not kind and (not prop.endswith("-supply") or prop == "dummy-supply"):
            continue

        def provider(handle):
            target = checked(lib.fdt_node_offset_by_phandle(tree.buf, handle))
            ref = tree.path(target)
            enabled(tree, ref)
            width, = tree.cells(target, "#" + kind + "-cells") if kind else [0]
            return ref, width

        groups = decode(tree.cells(node, prop), provider, kind == "interconnect")
        names = tree.strings(node, kind + "-names") if kind else []
        if not names:
            require(len(groups) == 1, "ambiguous unnamed resource")
            names = [prop]
        require(len(names) == len(groups) == len(set(names)), "resource name mismatch")
        result[prop] = dict(zip(names, groups))
    return result


def owner(tree, path, aliases, hints):
    # A regulator subnode may be published by its parent. Keep that distinction.
    current = path
    while current and current != "/soc":
        for compat in tree.strings(tree.node(current), "compatible"):
            if compat in aliases:
                candidates = aliases[compat]
                require(len(candidates) == 1, "ambiguous match " + compat)
                return dict(node=current, compatible=compat, module=next(iter(candidates)),
                            evidence="of_alias", ancestor=current != path)
            if compat in hints:
                return dict(node=current, compatible=compat, module=hints[compat],
                            evidence="module_string", ancestor=current != path)
        current = current.rsplit("/", 1)[0]
    return None


def ordered(lines, extra, base):
    # Stable symbol dependency order only. DT probe and soft dependencies are separate.
    graph = {}
    for line in lines:
        key, deps = line.split(":")
        graph[module(key)] = {module(x) for x in deps.split()}
    order = []
    while extra:
        ready = sorted(k for k in extra if graph[k] <= base)
        require(ready, "unresolved resource dependency")
        order.extend(ready)
        base = base.union(ready)
        extra = extra.difference(ready)
    return order


def pin_routes(tree):
    from controller.tree import checked, lib
    controller = tree.node(NODES["controller"][2])
    pdc, tlmm = (PIN_NODES[k][2] for k in ("pdc", "tlmm"))
    gic = "/soc/interrupt-controller@17100000"
    for path in (gic, pdc, tlmm):
        enabled(tree, path)
    require(tree.resolve(tlmm, "wakeup-parent", 1) == [pdc] and
            tree.resolve(pdc, "interrupt-parent", 1) == [gic], "unexpected wakeup chain")

    def irq_provider(handle):
        node = checked(lib.fdt_node_offset_by_phandle(tree.buf, handle))
        width, = tree.cells(node, "#interrupt-cells")
        return tree.path(node), width

    groups = decode(tree.cells(controller, "interrupts-extended"), irq_provider)
    names = tree.strings(controller, "interrupt-names")
    require(names == ["pwr_event_irq", "dp_hs_phy_irq", "dm_hs_phy_irq", "ss_phy_irq"]
            and [ref["path"] for ref, in groups] == [gic, pdc, pdc, pdc], "unexpected USB IRQ routes")
    states = {}
    for key, counts in (("ss", [1]), ("i2c", [2, 1])):
        path = NODES[key][2]
        labels = tree.strings(tree.node(path), "pinctrl-names")
        require(len(set(labels)) == len(labels) == len(counts), "unexpected pin states")
        states[key] = {}
        for i, count in enumerate(counts):
            paths = tree.resolve(path, f"pinctrl-{i}", count)
            for pin in paths:
                enabled(tree, pin)
                require(pin.startswith(tlmm + "/"), "unexpected pin controller")
            states[key][labels[i]] = paths
    return dict(interrupts=dict(zip(names, (ref for ref, in groups))), states=states,
                wakeup_parent=pdc, interrupt_parent=gic)


def audit():
    record = Path("/record")
    board = json.loads((record / "boot-path.json").read_text())
    require((board["reported_base"], board["reported_overlay"], board["reported_project"]) ==
            (2, 11, 22825), "unexpected board")
    vendor = Path("/vendor_boot.img").read_bytes()
    modules, groups = inventory(vendor)
    tree = merged_board(board)
    paths = json.loads((record / "controller-trees.json").read_text())["topology"]["paths"]
    paths["switch_bus"] = paths["wcd_usbss_i2c"].rsplit("/", 1)[0]
    users = {key: resources(tree, path) for key, path in paths.items()}
    nodes = {ref["path"] for props in users.values() for entries in props.values()
             for refs in entries.values() for ref in refs}
    for key in ("wcd_usbss_i2c", "repeater_qti_pmic_eusb2"):
        path = paths[key].rsplit("/", 1)[0]
        while path != "/soc":
            nodes.add(path)
            path = path.rsplit("/", 1)[0]
    size = int.from_bytes(vendor[24:28], "little")
    raw = subprocess.check_output(["lz4", "-dc"], input=vendor[4096:4096+size])

    def lines(name):
        return subprocess.check_output(["bsdtar", "-xOf", "-", "lib/modules/" + name],
                                       input=raw).decode().splitlines()

    aliases = {}
    for line in lines("modules.alias"):
        if line.startswith("alias of:N*T*C"):
            pattern, driver = line.split()[1:]
            compat = pattern[len("of:N*T*C"):]
            if "*" not in compat:
                aliases.setdefault(compat, set()).add(module(driver))
    hints = {}
    for file, keys in (("gdsc-regulator", ["qcom,gdsc"]),
                       ("rpmh-regulator", ["qcom,rpmh-regulator", "qcom,rpmh-vrm-regulator"])):
        binary = subprocess.check_output(["bsdtar", "-xOf", "-", f"lib/modules/{file}.ko"], input=raw)
        for key in keys:
            require(b"\0" + key.encode() + b"\0" in binary, "missing regulator identifier")
            hints[key] = module(file)
    matches = {path: owner(tree, path, aliases, hints) for path in sorted(nodes)}
    unresolved = {p: tree.strings(tree.node(p), "compatible") for p, v in matches.items() if not v}
    kernel = Path("/target/Image").read_bytes()
    config = Path("/target/derived.config").read_bytes()
    pinned = json.loads((record / "target.json").read_text())
    require(digest(kernel) == pinned["kernel_sha256"] and digest(config) == pinned["config_sha256"],
            "unexpected target")
    builtins = {"fixed-clock": "CONFIG_COMMON_CLK", "qcom,geni-se-qup": "CONFIG_QCOM_GENI_SE"}
    require(sorted(unresolved.values()) == [[k] for k in sorted(builtins)], "unknown resource node")
    for key, setting in builtins.items():
        require(b"\0" + key.encode() + b"\0" in kernel and
                setting + "=y" in config.decode().splitlines(), "missing built-in candidate")
    roots = {item["module"] for item in matches.values() if item}
    graph = lines("modules.dep")
    closure = dependencies(graph, roots) | groups["usb"]
    extra = closure - groups["usb"]
    require(not any("ufs" in name for name in closure), "unexpected storage dependency")
    check = compare(kernel_exports(Path("/target/vmlinux.symvers").read_text()), modules, closure)
    require(not check["errors"], "resource module interface mismatch")
    routes = pin_routes(tree)
    owners = {key: owner(tree, path, aliases, {}) for key, (_, _, path) in PIN_NODES.items()}
    require(all(item and not item["ancestor"] for item in owners.values()), "missing pin controller alias")
    expanded = closure | dependencies(graph, {item["module"] for item in owners.values()})
    require(expanded - closure == set(PIN_MODULES), "changed pin dependencies")
    versions = compare(kernel_exports(Path("/target/vmlinux.symvers").read_text()), modules, expanded)
    require(not versions["errors"], "pin module interface mismatch")
    routes.update(candidates=owners, version_checks=versions,
                  additional_modules=ordered(graph, expanded - closure, closure))
    return dict(pin_routes=routes, base=2, overlay=11, resources=users, candidates=matches, no_module_alias=unresolved,
                builtin_candidates=builtins,
                symbol_order_after_usb=ordered(graph, extra, groups["usb"]),
                additional_providers=sorted(roots - groups["usb"]),
                additional_dependencies=sorted(closure - groups["usb"] - roots),
                outside_normal=sorted(closure - groups["normal"]), version_checks=check,
                hardware_binding_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    print(json.dumps(audit(), sort_keys=True, indent=2))
