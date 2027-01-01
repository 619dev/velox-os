# SPDX-License-Identifier: AGPL-3.0-only
"""Stage split files only inside a disposable container. Exercise the OTA MDT loader on virt."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

from adsp_firmware import audit, files, prefix
from device import require
from target.poweroff import command, observe, check_start
from rehearse import record

CASES = {"full": (None, 0), "missing": ("adsp.b54", 2),
         "short": ("adsp_dtb.b01", 22), "damaged": ("adsp.b41", 74)}
DRIVERS = ("gh_arm_drv", "gh_dbl", "gh_msgq", "gh_rm_drv", "qcom-scm", "mdt_loader")


def layout(parts, stem, base, size):
    memory = bytearray(b"\xa5") * size
    rows = list(struct.iter_unpack("<8I", parts[stem+".b00"][52:]))
    names = [stem+".mdt"]
    for index, (kind, _, _, addr, length, span, _, _) in enumerate(rows[1:-1], 1):
        offset = addr-base
        require(kind == 1 and 0 <= offset and offset+span <= size and length <= span, "bad segment")
        if length:
            name = f"{stem}.b{index:02}"
            names.append(name)
            require(len(parts[name]) == length, "short segment")
            memory[offset:offset+length] = parts[name]
        memory[offset+length:offset+span] = bytes(span-length)
    return names, zlib.crc32(memory)


def stage():
    data = prefix(Path("/rom.zip"))
    regions = record("adsp-route")["reservations"]
    require(audit(data, regions) == record("adsp-firmware"), "different split layout")
    parts = files(data)
    folder = Path("lib/firmware")
    folder.mkdir(parents=True)
    images, inputs = [], []
    for stem, path in (("adsp_dtb", "/reserved-memory/q6_adsp_dtb_region@9de80000"),
                       ("adsp", "/reserved-memory/adspslpi_region@9df00000")):
        base, size = regions[path]
        names, crc = layout(parts, stem, base, size)
        images.append(f'    {{"{stem}.mdt", {base}ULL, {size}, {crc}U}},')
        for name in names:
            raw = parts[name]
            (folder/name).write_bytes(raw)
            inputs.append(f'    {{"{name}", {len(raw)}, {zlib.crc32(raw)}U}},')
    require(len(inputs) == 56, "wrong input count")
    Path("expected.h").write_text("\n".join(["static const struct part parts[] = {", *inputs, "};",
                                            "static const struct image images[] = {", *images, "};", ""]))


def validate(log, case):
    check_start(log)
    require(all(log.count(key) == 1 for key in ("Linux version 6.1.174-velox-target ",
            "Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes", " as init process")),
            "unexpected kernel or board")
    name, error = CASES[case]
    require(not any(k in log for k in ("Kernel panic", "Oops:", "BUG:", "WARNING:", "Unknown symbol",
                                      "CFI failure", "disagrees about version", "module verification failed")),
            "kernel failure")
    events = [f"PHY /lib/modules/{m}.ko errno=0" for m in DRIVERS]
    events += ([f"VXMDT reject {name} -{error}"] if error else
               ["VXMDT ready 56", "VXMDT matched adsp_dtb.mdt", "VXMDT matched adsp.mdt"])
    events += [f"PHY /adsp_probe.ko errno={error}", f"VXMDT result {error}"]
    actual = [s[s.index("VXMDT "):] if "VXMDT " in s else s for s in log.splitlines()
              if s.startswith("PHY ") or "VXMDT " in s]
    require(actual == events and log.index("Run /velox-init") < log.index(events[0]) and
            log.index(events[-1]) < log.index("reboot: Power down"), "unexpected MDT events")
    return dict(errno=error, matched_regions=0 if error else 2, rejected_file=name,
                btf_warning="BTF mismatch" in log)


def run():
    strict = record("strict-target")
    ram = Path("/strict/normal.initrd").read_bytes()
    require(hashlib.sha256(ram).hexdigest() == strict["external_initrd_sha256"] and
            hashlib.sha256(Path("/strict/Image").read_bytes()).hexdigest() == strict["kernel_sha256"],
            "unexpected target")
    result = {}
    for case, (name, _) in CASES.items():
        paths = sorted(Path("lib/firmware").iterdir())
        if name:
            item = Path("lib/firmware", name)
            raw = item.read_bytes()
            if case == "missing":
                paths.remove(item)
            else:
                item.write_bytes(raw[:-1] if case == "short" else raw[:-1]+bytes([raw[-1]^1]))
        extra = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", "velox-init",
                                         "adsp_probe.ko", "lib", "lib/firmware", *paths])
        if name:
            item.write_bytes(raw)
        Path("test.initrd").write_bytes(extra+ram)
        log = Path("/proof", case+".log")
        exit_info = observe(command()+["-kernel", "/strict/Image", "-initrd", "test.initrd", "-serial",
                                       "file:"+str(log), "-append", "console=ttyAMA0 loglevel=7 ro panic=1"])
        result[case] = dict(validate(log.read_text(errors="replace"), case), **exit_info)
    report = dict(cases=result, virtual_hardware=True, firmware_authentication_verified=False,
                  adsp_started=False, native_boot_verified=False)
    Path("/proof/report.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    {"stage": stage, "run": run}[sys.argv[1]]()
