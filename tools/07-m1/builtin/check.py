"""Compare the OTA kernel with the built-in Velox entry on the same external initrd."""
import hashlib
import json
from pathlib import Path
import subprocess

from ram.start import bootconfig, validate
from ram.verify import require


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_archive(raw, executable, *, diagnostic=False):
    # Only the target may include this exact set of early diagnostic nodes.
    nodes = {b"sys": (0o40755, 0, 0), b"dev": (0o40755, 0, 0),
             b"dev/console": (0o20600, 5, 1), b"dev/kmsg": (0o20600, 1, 11)} if diagnostic else {}
    pos = 0
    for name in (b"velox-init", *nodes, b"TRAILER!!!"):
        require(raw[pos:pos+6] == b"070701" and pos + 110 <= len(raw), "bad newc header")
        fields = [int(raw[i:i+8], 16) for i in range(pos+6, pos+110, 8)]
        pos += 110
        require(raw[pos:pos+fields[11]] == name + b"\0", "unexpected kernel archive entry")
        pos = (pos + fields[11] + 3) & ~3
        if name == b"velox-init":
            require(fields[1:5] == [0o100500, 0, 0, 1] and fields[6] == len(executable)
                    and raw[pos:pos+fields[6]] == executable and executable[:4] == b"\x7fELF",
                    "wrong embedded executable")
        elif name in nodes:
            mode, major, minor = nodes[name]
            require(fields[1:4] == [mode, 0, 0] and fields[6] == 0 and
                    fields[9:11] == [major, minor], "wrong diagnostic node")
        else:
            require(fields[6] == 0, "invalid trailer")
        pos = (pos + fields[6] + 3) & ~3
    require(not any(raw[pos:]), "additional kernel archive content")


def evidence(log, configured):
    result = ("pid1 split bootconfig root-ro tmpfs worker-ready" if configured
              else "reject split inputs")
    markers = ["Linux version 6.1.174-velox-lab ", "Machine model: linux,dummy-virt",
               "Load bootconfig: 232 bytes" if configured else "no bootconfig found",
               "rdinit=/velox-init", "Run /velox-init as init process",
               "VELOX07 " + result, "reboot: Power down"]
    require(all(log.count(s) == 1 for s in markers), "incomplete kernel or PID 1 evidence")
    require(log.count(" as init process") == log.count("rdinit=") == log.count("VELOX07 ") == 1,
            "ambiguous startup")
    require(not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "kernel fault")
    # The machine banner and bootconfig diagnostics may vary in order.
    require(max(log.index(s) for s in markers[:4]) < log.index(markers[4]) <
            log.index(markers[5]) < log.index(markers[6]), "invalid boot sequence")
    return result


def control_evidence(log):
    require(all(log.count(s) == 1 for s in ("Linux version 6.1.174-velox-lab ",
            "Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes",
            "rdinit=/velox-init", "Kernel panic - not syncing: VFS: Unable to mount root fs")),
            "missing negative control markers")
    require(not any(s in log for s in (" as init process", "VELOX07 ", "Decoding failed", "Oops:", "BUG:")),
            "invalid negative control")


def run():
    partitions = json.loads(Path("/record/receipt.json").read_text())["partitions"]

    def image(name):
        data = Path("/" + name + ".img").read_bytes()
        require(digest(data) == partitions[name]["sha256"], "unexpected " + name)
        return data

    def section(data, field):
        return data[4096:4096 + int.from_bytes(data[field:field+4], "little")]

    kernel = Path("Image").read_bytes()
    executable = Path("velox-init").read_bytes()
    archive = Path("builtin.cpio").read_bytes()
    verify_archive(archive, executable)
    require(archive in kernel, "kernel does not contain reviewed cpio")
    control = Path("control").read_bytes()
    require(archive.replace(b"velox-init\0", b"unused-lab\0", 1) in control and archive not in control,
            "control must differ in the entry name")
    vendor = image("vendor_boot")
    original = section(vendor, 24) + section(image("init_boot"), 12)
    initrd = original + bootconfig(vendor)
    require(digest(initrd) == "f7abb1b455badc8f8f1750cc103fd36c54e5103293230e3c675441d88af1eb56",
            "external archive changed since stock-only test")
    Path("stock.initrd").write_bytes(initrd)
    Path("without-config.initrd").write_bytes(original)
    Path("ota-kernel").write_bytes(section(image("boot"), 8))
    args = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " console=ttyAMA0 ro panic=1"
    require("rdinit=" not in args and "init=" not in args, "unexpected vendor entry override")
    report = dict(control_sha256=digest(control), kernel_sha256=digest(kernel), init_sha256=digest(executable),
                  external_initrd_sha256=digest(initrd), native_boot_verified=False, cases={})
    for mode in ("ota", "control", "builtin", "no-config"):
        stock = mode == "ota"
        configured = mode != "no-config"
        target = {"ota": "ota-kernel", "control": "control"}.get(mode, "Image")
        output = Path(mode + ".log")
        subprocess.run(["qemu-system-aarch64", "-nodefaults", "-no-reboot", "-machine",
                        "virt-9.2,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
                        "-smp", "4", "-m", "2048", "-nic", "none", "-monitor", "none",
                        "-display", "none", "-kernel", target,
                        "-initrd", "stock.initrd" if configured else "without-config.initrd",
                        "-serial", "file:" + str(output), "-append",
                        args + (" rdinit=/velox-init" if stock else "")],
                       timeout=90, check=True)
        log = output.read_text(errors="replace")
        if mode in ("ota", "control"):
            if stock:
                validate("stock-only", log)
            else:
                control_evidence(log)
            report["cases"][mode] = "expected failure before PID 1"
        else:
            report["cases"][mode] = evidence(log, configured)
    result = json.dumps(report, indent=2, sort_keys=True)
    Path("report.json").write_text(result + "\n")
    print(result)


if __name__ == "__main__":
    run()
