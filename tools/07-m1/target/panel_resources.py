# SPDX-License-Identifier: AGPL-3.0-only
"""Follow AA545 P3 device-tree suppliers beyond the DRM symbol dependencies."""
from pathlib import Path
import subprocess

from device import require
from target.fixture import merged_board
from target.interfaces import compare
from target.panel_deps import BLOCKED
from target.resources import enabled, owner, resources
from target.usb_entry import record
from usb_report import dependencies, module

PRIMARY = "/soc/qcom,dsi-display-primary"
SECONDARY = "/soc/qcom,dsi-display-secondary"
DISPCC = "/soc/clock-controller@af00000"
I2C = "/soc/qcom,qupv3_i2c_geni_se@9c0000/i2c@990000"
PINS = "/soc/pinctrl@f000000"
SMMU = "/soc/apps-smmu@15000000"


def display_nodes(tree):
    paths = {PRIMARY, SECONDARY, DISPCC, PINS, I2C, I2C.rsplit("/", 1)[0],
             I2C+"/pixelworks@22", I2C+"/pixelworks@26", "/soc/pxlw,iris",
             "/soc/qcom,smmu_sde_unsec_cb", "/soc/qcom,smmu_sde_sec_cb"}
    for prop, count in (("qcom,dsi-ctrl", 2), ("qcom,dsi-phy", 2), ("qcom,mdp", 1)):
        primary = tree.resolve(PRIMARY, prop, count)
        require(primary == tree.resolve(SECONDARY, prop, count), "different DSI links")
        paths.update(primary)
    pdc, = tree.resolve(PINS, "wakeup-parent", 1)
    paths.add(pdc)
    iris, = tree.resolve(PRIMARY, "pxlw,iris-lightup-config", 1)
    require(iris.endswith("AA545_P_3_A0005_dsc_cmd"), "different Iris configuration")
    enabled(tree, iris)
    return paths


def inspect(tree):
    paths = display_nodes(tree)
    consumers = {}
    for path in sorted(paths):
        refs = resources(tree, path)
        routes = {key: sorted({item["path"] for group in entries.values() for item in group})
                  for key, entries in refs.items()}
        if routes:
            consumers[path] = routes
    for key in ("vddio", "vci", "vdd", "px_v18r"):
        rail = key+"-supply"
        require(consumers[PRIMARY][rail] == consumers[SECONDARY][rail], "different panel supplies")
    for path in ("/soc/qcom,smmu_sde_unsec_cb", "/soc/qcom,smmu_sde_sec_cb"):
        require(consumers[path]["iommus"] == [SMMU], "different display mapping")
    return consumers, paths | {p for v in consumers.values() for group in v.values() for p in group}


def expand(archive, panel, modules, core, base):
    tree = merged_board(record("boot-path"))
    routes, nodes = inspect(tree)
    from target.panel_rails import parents
    edges = parents(tree, routes)
    nodes.update(edges.values())

    def read(name):
        return subprocess.check_output(["bsdtar", "-xOf", "-", "lib/modules/"+name], input=archive)

    aliases = {}
    for line in read("modules.alias").decode().splitlines():
        if line.startswith("alias of:N*T*C"):
            pattern, driver = line.split()[1:]
            compat = pattern.removeprefix("of:N*T*C")
            if "*" not in compat and module(driver) != "msm_drm":
                aliases.setdefault(compat, set()).add(module(driver))
    hints = {}
    for name, binary, keys in (
        ("rpmh_regulator", read("rpmh-regulator.ko"), ("qcom,rpmh-regulator", "qcom,rpmh-vrm-regulator", "qcom,rpmh-arc-regulator")),
        ("msm_drm", panel.read_bytes(), ("qcom,sde-kms", "qcom,dsi-display", "qcom,dsi-ctrl-hw-v2.8",
            "qcom,dsi-phy-v5.2", "pixelworks,iris", "pixelworks,iris-i2c", "pxlw,iris",
            "qcom,smmu_sde_unsec", "qcom,smmu_sde_sec"))):
        for key in keys:
            require(b"\0"+key.encode()+b"\0" in binary, "missing driver identifier "+key)
            hints[key] = name
    matches = {p: owner(tree, p, aliases, hints) for p in sorted(nodes)}
    config = Path("/strict/derived.config").read_text().splitlines()
    builtins = {"fixed-clock": "CONFIG_COMMON_CLK", "qcom,geni-se-qup": "CONFIG_QCOM_GENI_SE"}
    for path, match in matches.items():
        if not match:
            compat, = tree.strings(tree.node(path), "compatible")
            require(compat in builtins and builtins[compat]+"=y" in config, "unknown supplier "+path)
            matches[path] = dict(compatible=compat, evidence="kernel_config", config=builtins[compat])
    roots = {v["module"] for v in matches.values() if "module" in v} - set(base)
    added = dependencies(read("modules.dep").decode().splitlines(), roots) - set(base)
    require(not BLOCKED.intersection(added) and not any("ufs" in k for k in added), "unsafe supplier")
    refs = compare(core, modules, set(base) | added)
    require(not refs["errors"], "incompatible panel provider")
    return dict(routes=routes, rail_parents=edges, candidates=matches, supplier_modules=sorted(roots),
                extra_modules=sorted(added), references=refs["matching_references"],
                physical_binding_verified=False)


def prerequisites(candidates, pins, board):
    from target.bindings import NODES, PIN_NODES
    checks = []
    for key, path, driver, owner in [
        (k, nodes[k][2], source["drivers"][k], source["driver_modules"][k])
        for nodes, source, keys in [(PIN_NODES, pins, ("pdc", "tlmm")), (NODES, board, ("gcc", "smmu"))]
        for k in keys
    ] + [("dispcc", DISPCC, "disp_cc-pineapple", "dispcc_pineapple")]:
        require(candidates[path].get("module") == owner and owner and driver and
                "/" not in driver and driver not in (".", ".."), "unexpected panel driver")
        checks.append([key, "/sys/bus/platform/drivers/"+driver,
                       "/sys/firmware/devicetree/base"+path, "/sys/module/"+owner])
    return checks
