# SPDX-License-Identifier: AGPL-3.0-only
"""Wrap a dual-entry image for independent offline rebuild and SDK rehearsal."""
import argparse
import json
from pathlib import Path

from builtin.check import digest
from device import require
from init_envelope import SIZE, _build, checked, extent, validate
from rehearse import record
from target.handoff import word
from target.route_replay import check


def source(folder, stock):
    original = checked(stock, record("receipt")["partitions"]["init_boot"])
    image = (folder/"init_boot.route.lab.img").read_bytes()
    session = json.loads((folder/"session.json").read_text())
    raw = check(image, session, word(original, 16), original, record)
    proof = record("route-candidate")
    proof.update(compressed_bytes=word(image, 12), free_bytes=SIZE-extent(image))
    require(len(raw) == proof["archive_bytes"] and json.loads((folder/"report.json").read_text()) == proof,
            "different route build results")
    return image, session["label"], proof


def verified(data, folder, replay, stock):
    lab, label, proof = source(folder, stock)
    validate(data, lab)
    require(json.loads((replay/"replay.json").read_text()) == dict(image_sha256=digest(data))
            and json.loads((replay/"report.json").read_text()) ==
            dict(proof, rebuilt_payload_matches=True, envelope_verified=True), "different route replay")
    return label


def build(tool, stock, backup, folder, output):
    lab, _, _ = source(folder, stock)
    result = _build(tool, stock, backup, lab, output)
    validate(output.read_bytes(), lab)
    del result["image_sha256"]
    del result["payload_matches_generic_lab"]
    return dict(result, payload_matches_route_lab=True, session_matches=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("tool", "stock", "backup", "folder", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.tool, args.stock, args.backup.resolve(), args.folder, args.output), indent=2))
