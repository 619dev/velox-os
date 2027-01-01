# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve display supply references and the MMCX level regulator's parent."""
import json

from device import require
from usb_rails import DRIVERS


def supplies(routes):
    direct = []
    for props in routes.values():
        for name, paths in props.items():
            if name.endswith("-supply"):
                require(len(paths) == 1, "ambiguous panel supply")
                direct.extend(paths)
    require(len(direct) == 15 and len(set(direct)) == 7, "changed panel supply routes")
    return set(direct)


def parents(tree, routes):
    from target.resources import enabled
    pending = list(supplies(routes))
    seen, edges = set(), {}
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        enabled(tree, path)
        provider = path.rsplit("/", 1)[0]
        enabled(tree, provider)
        name, = tree.strings(tree.node(path), "regulator-name")
        for node in (path, provider):
            for prop in tree.properties(tree.node(node)):
                # A proxy consumer on the aggregate node is not a parent.
                if not prop.endswith("-supply") or prop == "proxy-supply":
                    continue
                require(prop in (name+"-parent-supply", "vin-supply") and path not in edges,
                        "unexpected upstream regulator")
                target, = tree.resolve(node, prop, 1)
                require(target != path, "self-referencing regulator")
                edges[path] = target
                pending.append(target)
    require(len(edges) == 1 and len(seen) == 8, "unexpected display rail graph")
    return edges


def checks(audit):
    direct = supplies(audit["routes"])
    edges = audit["rail_parents"]
    require(len(edges) == 1 and set(edges) <= direct and not direct.intersection(edges.values()),
            "invalid panel rail parent")
    result = []
    for path in sorted(direct | set(edges.values())):
        owner = audit["candidates"][path]
        require(owner["module"] == "rpmh_regulator" and owner["ancestor"] and
                owner["compatible"] in ("qcom,rpmh-arc-regulator", "qcom,rpmh-vrm-regulator") and
                owner["node"] == path.rsplit("/", 1)[0], "wrong panel regulator provider")
        base = "/sys/firmware/devicetree/base"
        result.append([base+path, base+owner["node"], "/sys/bus/platform/drivers/"+DRIVERS[owner["module"]],
                       "/sys/module/"+owner["module"]])
    return result


def header(audit):
    lines = ["static const struct rail_check panel_rails[] = {"]
    for row in checks(audit):
        lines.append("    {" + ", ".join(map(json.dumps, row)) + "},")
    return "\n".join(lines + ["};", ""])
