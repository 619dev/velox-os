# SPDX-License-Identifier: AGPL-3.0-only
"""Prepare a different init_boot_b stream with identical decompressed KernelSU Next contents."""
import hashlib
from pathlib import Path
import struct
import subprocess

from device import require
from init_envelope import PAGE, SIZE, envelope, extent
from modified_init import decode
from rehearse import record
from target.handoff import word

LZ4 = Path("/opt/homebrew/bin/lz4")
NEW_LENGTH = 3430958
ARCHIVE = 6621700


def stream(image):
    length = word(image, 12)
    data = image[PAGE:PAGE+length]
    require(len(data) == length and length > 8 and word(data, 4) == length-8, "expected one LZ4 block")
    fmt, archive = decode(data, limit=SIZE)
    require(fmt == "legacy-lz4" and len(archive) == ARCHIVE, "different archive format or size")
    return archive


def verify(original, candidate):
    require(len(original) == len(candidate) == SIZE and
            word(original, 12) == record("modified-init")["header"]["ramdisk_bytes"] and
            word(candidate, 12) == NEW_LENGTH and original != candidate, "wrong repack profile")
    end = extent(original)
    require(extent(candidate) == end and original[:12] == candidate[:12]
            and original[16:PAGE] == candidate[16:PAGE] and candidate[end:] == original[end:]
            and envelope(candidate) == envelope(original), "changed layout, header or footer")
    require(stream(original) == stream(candidate), "changed decompressed bytes")
    return dict(original_bytes=word(original, 12), repacked_bytes=NEW_LENGTH, decompressed_bytes=ARCHIVE,
                header_and_aligned_ramdisk=end, archive_identical=True, metadata_identical=True,
                partition_contents_different=True)


def repack(original):
    archive = stream(original)
    data = subprocess.check_output([LZ4, "-l", "-12", "-c"], input=archive,
                                   env={"PATH": "/usr/bin:/bin"}, timeout=15)
    require(len(data) == NEW_LENGTH, "unexpected LZ4 output length")
    end = extent(original)
    candidate = (original[:12]+struct.pack("<I", len(data))+original[16:PAGE]+
                 data.ljust(end-PAGE, b"\0")+original[end:])
    verify(original, candidate)
    return candidate


def manifest_for(images, candidate):
    return dict(images, init_boot=dict(size=len(candidate), sha256=hashlib.sha256(candidate).hexdigest()))
