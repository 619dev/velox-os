# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve the active Iris pair and preserve DT child order separately from cell-index."""
from device import require
from panel_args import NAMES
from target.panel_resources import PRIMARY, SECONDARY
from target.resources import enabled


def one(tree, node, name):
    value, = tree.cells(node, name)
    return value


def routes(tree, project):
    require(project == 22825, "unverified Iris project")
    result = {}
    mdp, = tree.resolve(PRIMARY, "qcom,mdp", 1)
    for port, (role, src, key) in enumerate((("primary", PRIMARY, "AA545_P3"),
                                             ("secondary", SECONDARY, "AA545_P3_second"))):
        require(tree.resolve(src, "qcom,mdp", 1) == [mdp] and
                tree.strings(tree.node(src), "label") == [role], "wrong display source")
        active, = tree.strings(tree.node(mdp), "pxlw,dsi-display-"+role+"-active")
        require(active == NAMES[key], "unknown Iris selection")
        path = mdp+"/"+active
        enabled(tree, path)
        links = {}
        for kind in ("ctrl", "phy"):
            index = one(tree, tree.node(path), "qcom,dsi-"+("sec-" if port else "")+kind+"-num")
            require(index == port, "unexpected panel routing")
            target = tree.resolve(src, "qcom,dsi-"+kind, 2)[index]
            enabled(tree, target)
            require(target.startswith("/soc/qcom,mdss_dsi_"+kind+str(port)+"@"), "wrong DSI endpoint")
            links[kind] = target
        parent = path+"/qcom,mdss-dsi-display-timings"
        modes = []
        for n in tree.nodes():
            child = tree.path(n)
            if child.rsplit("/", 1)[0] != parent:
                continue
            enabled(tree, child)
            index = one(tree, n, "cell-index")
            width, height, hz = [one(tree, n, "qcom,mdss-dsi-panel-"+field)
                                 for field in ("width", "height", "framerate")]
            topology = tree.cells(n, "qcom,display-topology")
            default = one(tree, n, "qcom,default-topology-index")
            require(len(topology) == 6 and default == 1, "unexpected topology")
            modes.append(dict(cell=index, name=child.split("@")[-1], width=width, height=height, hz=hz,
                              default=default, topologies=[topology[:3], topology[3:]]))
        require(sorted(m["cell"] for m in modes) == list(range(4+port)), "ambiguous timing IDs")
        result[role] = dict(panel=key, links=links, timings=modes)
    return result
