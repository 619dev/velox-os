"""Exercise standalone PID 1 on the recorded OnePlus kernel, without USB or disks."""
import ctypes
import ctypes.util
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess

if __package__:
    from .package import archive
    from .verify import audit, require
else:
    from package import archive
    from verify import audit, require

CASES = {"first": "pid1 root-ro tmpfs worker-ready", "missing": "reject exec",
         "vendor": "pid1 vendor-present root-ro tmpfs worker-ready", "restart": "pid1 root-ro tmpfs worker-ready"}


SPLIT = {"stock-only": "expected failure before PID 1",
         "stock-first": "pid1 split bootconfig root-ro tmpfs worker-ready",
         "stock-last": "pid1 split bootconfig root-ro tmpfs worker-ready",
         "no-config": "reject split inputs"}
CASES.update(SPLIT)


def bootconfig(vendor):
    ram = struct.unpack_from("<I", vendor, 24)[0]
    _, dtb, _, table, _, _, length = struct.unpack_from("<IIQIIII", vendor, 2096)
    offset = 4096 + sum((size + 4095) & ~4095 for size in (ram, dtb, table))
    config = vendor[offset:offset+length]
    require(0 < len(config) == length and config.endswith(b"\n"), "invalid bootconfig")
    return config + struct.pack("<II", length, sum(config)) + b"#BOOTCONFIG\n"


def validate(mode, log):
    if mode == "stock-only":
        # Simulate discarding the downloaded ramdisk. No block device or phone.
        markers = ["Linux version 6.1.174-gf870a38a2536 ", "Machine model: linux,dummy-virt",
                   "Load bootconfig: 232 bytes", "rdinit=/velox-init",
                   "Kernel panic - not syncing: VFS: Unable to mount root fs"]
        require(all(log.count(m) == 1 for m in markers) and log.count("Kernel panic") == 1 and
                not any(m in log for m in ("VELOX07 ", " as init process", "Decoding failed",
                                            "Oops:", "BUG:", "reboot: Power down")), "stock-only result")
        return
    entry = "/velox-init" if mode in SPLIT else "/init"
    markers = ["Linux version 6.1.174-gf870a38a2536 ", "Machine model: linux,dummy-virt",
               f"Run {entry} as init process", "VELOX07 " + CASES[mode], "reboot: Power down"]
    require(all(log.count(m) == 1 for m in markers), mode + " missing or duplicate marker")
    require(log.count(" as init process") == 1, "unexpected init fallback")
    if mode in SPLIT:
        expected = "no bootconfig found" if mode == "no-config" else "Load bootconfig: 232 bytes"
        require(log.count(expected) == 1 and log.index(expected) < log.index(markers[2]),
                mode + " bootconfig mismatch")
    positions = [log.index(m) for m in markers]
    require(positions == sorted(positions) and
            [s for s in log.splitlines() if s.startswith("VELOX07 ")] == [markers[3]],
            mode + " sequence")
    require(not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "dummy_hcd")), mode)


def compress(raw):
    require(0 < len(raw) <= 8 * 1024 * 1024, "expected one legacy block")
    lib = ctypes.CDLL(ctypes.util.find_library("lz4") or "/opt/homebrew/lib/liblz4.dylib")
    buf = ctypes.create_string_buffer(lib.LZ4_compressBound(len(raw)))
    size = lib.LZ4_compress_default(raw, buf, len(raw), len(buf))
    require(size > 0, "LZ4 compression failed")
    return bytes.fromhex("02214c18") + size.to_bytes(4, "little") + buf.raw[:size]


def main():
    boot = Path("/boot.img").read_bytes()
    partitions = json.loads(Path("/record/receipt.json").read_text())["partitions"]
    record = partitions["boot"]
    require(hashlib.sha256(boot).hexdigest() == record["sha256"], "unexpected boot.img")
    kernel = boot[4096:4096 + int.from_bytes(boot[8:12], "little")]
    Path("gki").write_bytes(kernel)
    for src in ("init", "start"):
        subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Os", "-static",
                        "-s", "-Wl,--build-id=none", f"/board/{src}.c", "-o", src], check=True)
    ram = archive(Path("start").read_bytes())
    digest = audit(gzip.decompress(ram))
    Path("start.gz").write_bytes(ram)
    vendor = Path("/vendor_boot.img").read_bytes()
    expected = partitions["vendor_boot"]
    require(hashlib.sha256(vendor).hexdigest() == expected["sha256"], "unexpected vendor_boot.img")
    fragment = vendor[4096:4096 + int.from_bytes(vendor[24:28], "little")]
    # The kernel's legacy LZ4 decoder treats a trailing gzip header as a block length.
    legacy = compress(gzip.decompress(ram))
    require(legacy[:4] == fragment[:4] == bytes.fromhex("02214c18"), "legacy LZ4 required")
    Path("combined").write_bytes(fragment + legacy)
    init = Path("/init_boot.img").read_bytes()
    expected = partitions["init_boot"]
    require(hashlib.sha256(init).hexdigest() == expected["sha256"], "unexpected init_boot.img")
    stock = init[4096:4096 + int.from_bytes(init[12:16], "little")]
    overlay = compress(gzip.decompress(archive(Path("start").read_bytes(), overlay=True)))
    config = bootconfig(vendor)
    for mode in CASES:
        entry, image, extra = "/init", "combined" if mode == "vendor" else "start.gz", ""
        if mode in SPLIT:
            entry, image = "/velox-init", mode + ".initrd"
            payload = overlay + stock if mode == "stock-last" else stock + overlay
            if mode == "stock-only":
                payload = stock
            Path(image).write_bytes(fragment + payload + (b"" if mode == "no-config" else config))
            extra = vendor[28:2076].split(b"\0", 1)[0].decode("ascii") + " "
        log = Path(mode + ".log")
        subprocess.run(["qemu-system-aarch64", "-nodefaults", "-no-reboot", "-machine",
                        "virt-9.2,gic-version=3", "-accel", "tcg", "-cpu", "cortex-a76",
                        "-smp", "4", "-m", "2048", "-nic", "none", "-monitor", "none",
                        "-display", "none", "-kernel", "gki", "-initrd", image,
                        "-serial", "file:" + str(log), "-append",
                        f"{extra}console=ttyAMA0 rdinit={entry} ro panic=1 CASE={mode}"],
                       check=True, timeout=120)
        validate(mode, log.read_text(errors="replace"))
    import warm
    warm.run()
    print(json.dumps(dict(machine="linux,dummy-virt", kernel_sha256=hashlib.sha256(kernel).hexdigest(),
                          init_sha256=digest, warm_marker_recovered=True, cases=CASES, native_boot_verified=False), indent=2))


if __name__ == "__main__":
    main()
