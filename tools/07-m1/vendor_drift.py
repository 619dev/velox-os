# SPDX-License-Identifier: AGPL-3.0-only
"""Compare two authorized reads to a historical candidate, without saving either."""
import argparse
import base64
import json
from pathlib import Path

from device import adb, require
from vendor_backup import historical_status, verified_backup
from vendor_buffer import PREFIX, UFS_BLOCK, replay
from vendor_sample import PART, session


def classify(old, first, second):
    require(all(type(x) is bytes and len(x) == 4096 for x in (old, first, second)),
            "expected three complete blocks")
    status = historical_status(old, first, second)
    if status == "unstable":
        return dict(stable=False, historical_rollback_allowed=False)
    n = len(PREFIX)
    return dict(stable=True, historical_rollback_allowed=False, status=status,
                prefix_matches=first.startswith(PREFIX),
                prefix_changes=sum(a != b for a, b in zip(old[:n], first[:n])),
                tail_changes=sum(a != b for a, b in zip(old[n:], first[n:])),
                matches_complete_read_model=first == replay(len(old), old),
                matches_empty_read_model=first == replay(len(old), b""))


def compare(folder, run=adb):
    old, meta = verified_backup(folder)
    return classify(old, *read_pair(meta, run))


def read_pair(meta, run):
    root, check = session(run)
    geometry = check()
    path, _, size, capacity = geometry
    require(size == meta["size"] == 4096 and capacity == meta["capacity"], "different geometry")
    cmd = (f'set -o pipefail; test -b {path} && test "$(readlink -f {PART})" = {path} && '
           f'dd if={path} bs={size} skip={UFS_BLOCK} count=1 2>/dev/null | base64')
    samples = []
    for _ in range(2):
        raw = base64.b64decode("".join(root(cmd).split()), validate=True)
        require(len(raw) == size and check() == geometry, "incomplete or changed source")
        samples.append(raw)
    return samples


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    print(json.dumps(compare(parser.parse_args().backup.absolute()), sort_keys=True))
