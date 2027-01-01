# SPDX-License-Identifier: AGPL-3.0-only
"""Match the observed B board to an A overlay by hardware fields, never file order."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from device import require
from layout import parse
from target.slot_score import rank
from target.slot_project import compare, driver_fields

MSM = [557, 131072]
FIELDS = ("qcom,msm-id", "qcom,board-id", "oplus,project-id", "oplus,hw-id")


def select(a, b, observed):
    require(observed["slot"] == "b" and observed["reported_project"] == 22825 and
            observed["reported_base"] == 2 and observed["reported_overlay"] == 11,
            "unexpected live B identity")
    reference = b[observed["reported_overlay"]]
    require(reference == [[557, 131072, 577, 131072], [8, 0], [22825], [40, 25, 32, 33]],
            "unreviewed B hardware group")
    for entries in (a, b):
        matches = [i for i, row in enumerate(entries) if row == reference]
        require(len(matches) == 1, "absent or ambiguous overlay")
    index = a.index(reference)
    require(index == 5, "unexpected A overlay index")
    return dict(reported_base=2, reported_overlay=index, reported_project=reference[2][0])


def inventory(src, dest, pins, entries):
    from controller.stage import trees
    from controller.tree import Tree
    headers = {}
    for name in ("vendor_boot", "dtbo"):
        data = (src/(name+".img")).read_bytes()
        require(dict(size=len(data), sha256=hashlib.sha256(data).hexdigest()) == pins[name],
                "different board input")
        headers[name] = parse(name, data[:4096], len(data))
        if name == "vendor_boot":
            fields = driver_fields(data)
    require(headers["dtbo"]["entries"] == entries and
            struct.unpack_from(">3I", data, 20) == (32, 4096, 0) and
            all(not any(data[i*32+8:i*32+32]) for i in range(1, entries+1)),
            "different DTBO table selectors")
    trees(src, dest, headers)
    bases = []
    for path in dest.glob("base*.dtb"):
        tree = Tree(path)
        if tree.strings(0, "compatible") == ["qcom,pineapple"] and tree.cells(0, FIELDS[0]) == MSM:
            bases.append(path.name)
    require(bases == ["base2.dtb"], "missing or ambiguous SoC tree")
    rows = []
    for i in range(entries):
        overlay = Tree(dest/f"board{i}.dtbo")
        if entries == 12:
            require(set(overlay.properties(0)) == set(FIELDS) | {"compatible", "model"},
                    "unreviewed A overlay selector")
        row = [overlay.cells(0, k) for k in FIELDS]
        if row[0][:2] == MSM:
            require("qcom,pineapple" in overlay.strings(0, "compatible") and
                    any("waffle" in s for s in overlay.strings(0, "model")), "different board family")
        rows.append(row)
    return rows, fields


def resolve(pins):
    from controller.tree import Tree
    def record(name):
        return json.loads(Path("/record", name+".json").read_text())

    observed = record("boot-path")
    for name in ("vendor_boot", "dtbo", "abl", "uefi"):
        pair = record("slot-extents")["pairs"][name]
        require((pair["a"], pair["b"]) == ("11.7", "12.11"), "unverified slot mapping")
    with tempfile.TemporaryDirectory() as ad, tempfile.TemporaryDirectory() as bd:
        a, driver_a = inventory(Path("/a"), Path(ad), pins, 12)
        b, driver_b = inventory(Path("/b"), Path(bd), record("receipt")["partitions"], 24)
        identity = select(a, b, observed)
        overlay = Tree(Path(ad)/f'board{identity["reported_overlay"]}.dtbo')
        live = Tree(Path(bd)/f'board{observed["reported_overlay"]}.dtbo')
        require(all(overlay.prop(0, k) == live.prop(0, k) for k in ("compatible", "model")),
                "board model changed")
        merged = Tree(Path(ad)/"base2.dtb")
        merged.apply(overlay)
        score = rank(a, record("slot-pcb"), pins["score"])
        require(identity["reported_overlay"] == score["conditional_index"], "inconsistent rank")
        project = compare(pins["project"], driver_a, driver_b)
        report = dict(project_fields=project, score=score, a_entries=len(a), b_entries=len(b), b_index=observed["reported_overlay"],
                      a_index=identity["reported_overlay"], matched_fields=list(FIELDS),
                      a_project_at_b_index=a[observed["reported_overlay"]][2],
                      physical_a_selection_verified=False)
        return merged, identity, report
