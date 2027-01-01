# SPDX-License-Identifier: AGPL-3.0-only
"""Stage only the six Iris files of the pinned OTA in the disposable lab."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import subprocess
import zipfile
import zlib

from device import require
from display_status import PANELS
from ota_policy import read_chunks
from target.fixture import COMMAND, merged_board
from target.panel_resources import PRIMARY
from target.usb_entry import record

PANEL = "pxlw_i7" + PANELS["AA545_P3"].removeprefix("qcom,mdss_dsi") + ".fw"
FILES = {PANEL: 43210, "iris7.fw": 531504, "iris7_ccf1.fw": 241280, "iris7_ccf2.fw": 4904,
         "iris7_ccf3.fw": 1850, "iris7_ccf4.fw": 21988}


def check_tree(t):
    mdp, = t.resolve(PRIMARY, "qcom,mdp", 1)
    name, = t.strings(t.node(mdp), "pxlw,dsi-display-primary-active")
    require(name == PANELS["AA545_P3"], "wrong Iris panel")
    node = t.node(mdp+"/"+name)
    config, = t.resolve(PRIMARY, "pxlw,iris-lightup-config", 1)
    require(config.endswith("AA545_P_3_A0005_dsc_cmd") and
            t.cells(node, "pxlw,iris-chip-capability") == [1, 1, 7, 511, 1] and
            not t.strings(node, "iris-calibration-golden-fw-list") and
            t.cells(t.node(config), "pxlw,cmd-param-from-firmware") == [1], "changed Iris configuration")


def stage(ota):
    with ota.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == record("receipt")["zip_sha256"],
                "wrong OTA")
        source.seek(0)
        with zipfile.ZipFile(source) as archive, archive.open("payload.bin") as stream:
            magic, version, length, sig = struct.unpack(">4sQQI", stream.read(24))
            require(magic == b"CrAU" and version == 2 and 0 < length <= 64 << 20, "payload header")
            chunks = read_chunks(stream, stream.read(length), 24+length+sig, b"odm",
                                 {0, 0x16600000, 0x16800000})
    with Path("partial.erofs").open("xb") as image:
        image.truncate(393854*4096)
        for offset, data in chunks.items():
            image.seek(offset)
            image.write(data)
    dest = Path("lib/firmware")
    dest.mkdir(parents=True)
    expected = []
    for name, size in FILES.items():
        data = subprocess.check_output(["/tmp/erofs/usr/bin/dump.erofs", "--cat",
                                        "--path=/firmware/"+name, "partial.erofs"])
        require(len(data) == size, "wrong firmware size")
        (dest/name).write_bytes(data)
        expected.append('{"%s", %d, 0x%08x},' % (name, size, zlib.crc32(data)))
    from controller.tree import Tree
    tree = Tree(dest/PANEL)
    require(len(list(tree.nodes())) > 0, "empty Iris tree")
    Path("expected.h").write_text("\n".join(expected)+"\n")


def validate(log, case):
    count, status = {"full": (6, 0), "missing": (0, 2), "damaged": (5, 74)}[case]
    require(not any(token in log for token in ("Kernel panic", "WARNING:", "BUG:", "Oops:",
            "Unknown symbol", "CFI failure", "module verification failed")), "kernel failure")
    expected = [f"VXIRIS matched {i}" for i in range(count)] + [f"VXIRIS result {status}"]
    require([line[line.index("VXIRIS "):] for line in log.splitlines() if "VXIRIS " in line] == expected,
            "wrong firmware result")
    markers = ["Linux version 6.1.174-velox-target ", "Machine model: linux,dummy-virt",
               "Run /velox-init as init process", *expected, "reboot: Power down"]
    require(all(log.count(m) == 1 for m in markers) and log.count(" as init process") == 1
            and [log.index(m) for m in markers] == sorted(log.index(m) for m in markers), "wrong boot")
    return dict(matched=count, errno=status, powered_down=True)


def run():
    strict = record("strict-target")
    ram = Path("/strict/normal.initrd").read_bytes()
    require(hashlib.sha256(ram).hexdigest() == strict["external_initrd_sha256"] and
            hashlib.sha256(Path("/strict/Image").read_bytes()).hexdigest() == strict["kernel_sha256"],
            "wrong target")
    cases = {}
    for case in ("full", "missing", "damaged"):
        if case == "damaged":
            last = Path("lib/firmware/iris7_ccf4.fw")
            data = last.read_bytes()
            last.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        names = ["lib/firmware/"+name for name in FILES if case != "missing" or name != PANEL]
        extra = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", "velox-init",
                                         "iris_probe.ko", "lib", "lib/firmware", *names])
        Path("test.initrd").write_bytes(extra + ram)
        log = Path("/proof", case+".log")
        subprocess.run(COMMAND + ["-kernel", "/strict/Image", "-initrd", "test.initrd",
                       "-serial", "file:"+str(log), "-append", "console=ttyAMA0 loglevel=7 ro panic=1"],
                       check=True, timeout=90)
        cases[case] = validate(log.read_text(errors="replace"), case)
    result = dict(cases=cases, firmware_bytes=sum(FILES.values()), virtual_hardware=True,
                  physical_display_verified=False, native_boot_verified=False)
    Path("/proof/report.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    if sys.argv[1:] == ["stage"]:
        check_tree(merged_board(record("boot-path")))
        stage(Path("/rom.zip"))
    else:
        require(sys.argv[1:] == ["run"], "unknown action")
        run()
