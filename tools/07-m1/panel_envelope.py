# SPDX-License-Identifier: AGPL-3.0-only
"""Package a local panel session for an independent rebuild and offline replay."""
import argparse
import json
from pathlib import Path
import struct

from builtin.check import digest
from device import require
from init_envelope import SIZE, _build, extent, validate
from rehearse import record
from target.panel_session import check


def source(folder):
    lab = (folder/"init_boot.panel.lab.img").read_bytes()
    session = json.loads((folder/"session.json").read_text())
    label = check(lab, session)
    proof = json.loads((folder/"report.json").read_text())
    reference = record("generic-panel")
    reference.update(compressed_bytes=struct.unpack_from("<I", lab, 12)[0], free_bytes=SIZE-extent(lab))
    require(proof == reference, "unexpected panel test results")
    return lab, label, proof


def verified(data, folder, replay):
    lab, label, proof = source(folder)
    validate(data, lab)
    require(json.loads((replay/"replay.json").read_text()) == dict(image_sha256=digest(data))
            and json.loads((replay/"report.json").read_text()) ==
            dict(proof, rebuilt_payload_matches=True, envelope_verified=True),
            "different panel replay")
    return label


def build(tool, stock, backup, folder, output):
    lab, _, _ = source(folder)
    result = _build(tool, stock, backup, lab, output)
    validate(output.read_bytes(), lab)
    del result["image_sha256"]
    del result["payload_matches_generic_lab"]
    return dict(result, payload_matches_panel_lab=True, session_matches=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("tool", "stock", "backup", "folder", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.tool, args.stock, args.backup.resolve(), args.folder, args.output), indent=2))
