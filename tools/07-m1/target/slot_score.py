# SPDX-License-Identifier: AGPL-3.0-only
"""Conditional 11.7 overlay ranking. Treat the ABL service result as unknown."""
import hashlib
import lzma
from pathlib import Path
import tempfile
import zipfile

from device import require
from extract import unpack
from target.handoff import address, word
from target.slot_project import firmware_fields

OLD_PE = "c9cc9f3dd295b5cb8bef9539e12f95ded5a311875568957992aacb2dfe8f2c78"
GROUPS = {1: [8, 9], 3: [24, 16], 5: [40, 25, 32, 33]}


def applications(ota, parts):
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(ota) as archive:
        unpack(archive, parts, Path(tmp), firmware=("abl", "uefi"))
        uefi = (Path(tmp)/"uefi.img").read_bytes()
        require(parts["uefi"] == dict(size=len(uefi), sha256=hashlib.sha256(uefi).hexdigest()), "different UEFI")
        raw = (Path(tmp)/"abl.img").read_bytes()
    require(parts["abl"] == dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest()), "different ABL")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    volume = decoder.decompress(raw[4216:], max_length=880841)
    pe = volume[184:]
    require(decoder.eof and hashlib.sha256(pe).hexdigest() == OLD_PE, "unreviewed 11.7 application")
    return pe, uefi


def review(ota, parts):
    pe, uefi = applications(ota, parts)
    for pc, key in ((0x45040, b"project"), (0x45054, b"hw"), (0x45068, b"region")):
        require(pe.startswith(b"oplus,"+key+b"-id\0", address(pe, pc, pc+4, 2)), "changed property")
    checks = {
        0x45094: (0x97fffb61, 0xb4000260),  # pass the three lists to the scorer
        0x43e58: (0x97ff56dd, 0x2a0003fa, 0x97ff5731, 0x2a0003f7),
        # Read each big-endian cell, loop on inequality, OR into the same score.
        0x43e94: (0xb8404720, 0x97ff019c),
        0x43ef4: (0x510006b5, 0x6b1a03bf, 0x54fffca1, 0xf9405268, 0xb900aa7a, 0xb27d0108, 0x940009b0),
        0x43f80: (0xb84046c0, 0x97ff0161),
        0x43fd8: (0x510006b5, 0x6b1a02ff, 0x54fffce1, 0xf9405268, 0xb900ae77, 0xb27e0108, 0x94000977),
        0x465cc: (0xf9005268,),
        # Eligibility bit precedes unsigned comparison. Equal scores have other tie-breakers.
        0x4562c: (0xf94003a8, 0x9ad62509, 0x36000729, 0xf94052e9, 0xeb08013f, 0x54000102),
    }
    for pc, words in checks.items():
        require(all(word(pe, pc+i*4) == w for i, w in enumerate(words)), "changed ABL scorer")
    return dict(project_bit=8, hardware_bit=4), firmware_fields(pe, uefi)


def rank(rows, pcb, bits):
    require(bits == dict(project_bit=8, hardware_bit=4), "unexpected score bits")
    require(pcb["slot"] == "b" and pcb["project_matches"] is True and pcb["pcb_group"] == "group5",
            "PCB group mismatch")
    # Only compare exact v2 peers. Higher score bits and eligibility must be equal.
    peers = {i: row for i, row in enumerate(rows) if row[0] == [557, 131072, 577, 131072]}
    require(set(peers) == {1, 3, 5, 7, 9, 11} and all(row[1] == [8, 0] for row in peers.values()),
            "different peer set")
    require(all(peers[i][3] == group for i, group in GROUPS.items()), "PCB groups changed")
    def scores(hw):
        return {str(i): (bits["project_bit"] if 22825 in projects else 0) |
                (bits["hardware_bit"] if hw in ids else 0) for i, (_, _, projects, ids) in peers.items()}
    results = [scores(hw) for hw in GROUPS[5]]
    values = results[0]
    require(all(v == values for v in results) and values["5"] == 12 and
            sum(v == 12 for v in values.values()) == 1, "unresolved overlay choice")
    unmatched = scores(None)
    return dict(conditional_index=5, tested_group_members=len(results), vendor_scores=values,
                project_only_ties=[i for i, v in unmatched.items() if v == 8],
                higher_bits_assumed_equal=True, abl_hardware_value_verified=False)
