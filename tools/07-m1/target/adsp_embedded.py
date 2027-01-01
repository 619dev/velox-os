# SPDX-License-Identifier: AGPL-3.0-only
"""Replay a kernel with internal ADSP firmware against the unchanged external archive."""
import gzip
import hashlib
import subprocess
import json
from pathlib import Path

from device import require
from rehearse import record
from modified_init import entries
from target.adsp_lab import validate
from target.image_v4 import arm64
from target.placement import DT_GAP
from target.poweroff import command, observe


def space(memory, measured):
    require(measured["slot"] == "b" and 0 < measured["end_margin_bytes"] < 4096
            and 0 < measured["initrd_bytes"] < 1 << 26 and memory > 0, "unexpected measured layout")
    reserve = measured["initrd_bytes"] + measured["end_margin_bytes"]
    require(reserve % 4096 == 0, "misaligned measured archive")
    return {key: window - offset - reserve - DT_GAP - memory
            for key, window, offset in (("fallback", 0x5600000, 0x80000), ("dynamic_256m", 1 << 28, 0))}


def embedded(kernel, probe="adsp_probe.ko", extra=(), *, fixture=False):
    usr = Path("/work/target/usr")
    compressed = (usr/"initramfs_inc_data").read_bytes()
    raw = (usr/"initramfs_data.cpio").read_bytes()
    require(kernel.count(compressed) == 1 and gzip.decompress(compressed) == raw,
            "embedded archive mismatch")
    archive = entries(raw, metadata={})
    files = sorted(Path("lib/firmware").iterdir())
    if fixture:
        scenario = Path("lib/firmware/velox-fixture.bin")
        require(scenario.read_bytes() == bytes([7]), "wrong fixture scenario")
        files.remove(scenario)
        extra = (*extra, str(scenario))
    require(len(files) == 56 and len(archive) == 64 + len(extra), "unexpected archive size")
    for path in files + [Path(probe), Path("velox-init"), *map(Path, extra)]:
        mode = 0o100500 if path.name == "velox-init" else 0o100400
        data = path.read_bytes()
        require(archive.get(str(path).encode()) == (mode, len(data), hashlib.sha256(data).digest()),
                "wrong embedded file")
    return dict(files=len(files), compressed_bytes=len(compressed), archive_bytes=len(raw))


def replay(image, ram, name):
    log = Path("/proof", name+".log")
    result = observe(command()+["-kernel", str(image), "-initrd", str(ram), "-serial",
                                "file:"+str(log), "-append", "console=ttyAMA0 loglevel=7 ro panic=1"])
    return dict(validate(log.read_text(errors="replace"), name), **result)


def run():
    strict = record("strict-target")
    image = Path("/work/target/arch/arm64/boot/Image")
    kernel = image.read_bytes()
    memory = arm64(kernel)
    ram = Path("/strict/normal.initrd")
    require(hashlib.sha256(ram.read_bytes()).hexdigest() == strict["external_initrd_sha256"]
            and b"Velox PID 1 unavailable, refusing fallback" in kernel, "wrong external archive or entry")
    archive = embedded(kernel)
    normal = replay(image, ram, "full")
    # Simulate a later external archive replacing one embedded file, preserving length.
    part = Path("lib/firmware/adsp.b41")
    data = part.read_bytes()
    part.write_bytes(data[:-1]+bytes([data[-1]^1]))
    overlay = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", str(part)])
    altered = Path("altered.initrd")
    altered.write_bytes(overlay+ram.read_bytes())
    rejected = replay(image, altered, "damaged")
    report = dict(kernel_bytes=len(kernel), memory_bytes=memory,
                  extra_kernel_bytes=len(kernel)-strict["kernel_bytes"],
                  headroom_bytes=space(memory, record("initrd-range")),
                  archive=archive, external_archive_unchanged_in_full=True,
                  full=normal, damaged_overlay=rejected,
                  virtual_hardware=True, physical_placement_verified=False,
                  firmware_authentication_verified=False, adsp_started=False,
                  native_boot_verified=False, image_exported=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    run()
