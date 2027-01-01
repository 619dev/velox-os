# SPDX-License-Identifier: AGPL-3.0-only
"""Classify every aligned interruption of the two-file transition. Host files only."""
import tempfile
from images import require
from boot_backup import read_manifest
from gpt_backup import load
from restore_geometry import BLOCK, geometry, read_at


def transition(source, target):
    """Count exact source, mixed, and exact target states for every prefix length."""
    require(len(source) == len(target) and len(source) > 0 and len(source) % BLOCK == 0,
            "incompatible model extents")
    a, b = memoryview(source), memoryview(target)
    changes = [i for i in range(0, len(a), BLOCK) if a[i:i+BLOCK] != b[i:i+BLOCK]]
    require(changes, "identical endpoints")
    first, last = changes[0] // BLOCK, changes[-1] // BLOCK
    # At cut k, sectors [0,k) are new. The first and last changed sectors determine equality.
    return (first + 1, last - first, len(a) // BLOCK - last)


def order(first, second):
    start, mid1, end1 = first
    start2, mid2, end = second
    # Join at the one shared state between writes.
    return dict(source=start, partial=mid1 + mid2, mismatched=end1 + start2 - 1, target=end)


def replay(backup, gpt, candidate, paired):
    snapshots = load(gpt)
    spans = geometry(snapshots, read_manifest(backup))
    unit = snapshots[4]
    original = {name: (backup / (name + ".img")).read_bytes() for name in ("recovery", "vbmeta")}
    replacement = dict(recovery=candidate, vbmeta=paired)
    counts = {n: transition(original[n], replacement[n]) for n in original}
    require(len(original["recovery"]) == spans["recovery"][1] and
            len(original["vbmeta"]) == spans["vbmeta"][1], "wrong partition lengths")
    expected = sum(len(data) // BLOCK for data in original.values()) + 1
    results = {}
    with tempfile.TemporaryFile() as disk:
        disk.truncate((unit["last"]+1)*BLOCK)
        for lba, raw in unit["chunks"].items():
            disk.seek(lba*BLOCK)
            require(disk.write(raw) == len(raw), "incomplete table")
        for name, raw in original.items():
            disk.seek(spans[name][0])
            require(disk.write(raw) == len(raw), "incomplete initial state")
        for first, second in (("recovery", "vbmeta"), ("vbmeta", "recovery")):
            cases = order(counts[first], counts[second])
            require(sum(cases.values()) == expected and cases["mismatched"] >= 1, "missing transition")
            results[first+"_first"] = cases
            for before, after in ((original, replacement), (replacement, original)):
                for name, other in ((first, second), (second, first)):
                    start, size = spans[name]
                    neighbor = read_at(disk, *spans[other])
                    guards = [read_at(disk, i, BLOCK) for i in (start-BLOCK, start+size)]
                    require(read_at(disk, start, size) == before[name], "wrong transition source")
                    for count in (BLOCK, size//2, size-BLOCK, size):
                        disk.seek(start)
                        require(disk.write(memoryview(after[name])[:count]) == count, "short prefix")
                        actual = read_at(disk, start, size)
                        require(actual == after[name][:count]+before[name][count:], "unexpected prefix")
                        require(read_at(disk, *spans[other]) == neighbor and
                                [read_at(disk, i, BLOCK) for i in (start-BLOCK, start+size)] == guards,
                                "changed neighbor")
            require(all(read_at(disk, *spans[n]) == raw for n, raw in original.items()),
                    "restore did not match")
            require(all(read_at(disk, lba*BLOCK, len(raw)) == raw for lba, raw in unit["chunks"].items()),
                    "GPT changed")
    return dict(prefix_counts=results, cut_points_per_order=expected, block_bytes=BLOCK,
                sparse_file_roundtrip=True, physical_atomicity_verified=False)
