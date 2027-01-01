"""Diskless PID 1 failure injection. The external /init is a synthetic canary."""
import json
from pathlib import Path
import secrets
import subprocess

from builtin.check import digest
from layout import aligned
from ram.start import bootconfig, compress
from ram.verify import require
from target import poweroff
from target.cmdline import vendor_args
from target.fixture import config_for
from target.modified_replay import archive

STOP = "Velox PID 1 unavailable, refusing fallback"
CANARY = "VXTEST external init executed"
RUN = "Run /velox-init as init process"
EXTERNAL = "Run /init as init process"


def record(name):
    return json.loads(Path("/record", name + ".json").read_text())


def payload(size, canary, broken):
    require(0 < len(canary) <= size, "unexpected canary size")
    data = bytearray(archive(size))
    start = data.index(b"init\0", 110) - 110
    require(data[start:start+6] == b"070701", "missing init record")
    data[start+14:start+22] = b"000081ed"  # regular file, 0755
    offset = (start + 115 + 3) & ~3
    data[offset:offset+len(canary)] = canary
    if broken:
        # A regular executable passes init_eaccess but has no valid binary format.
        from ram.package import archive as overlay
        import gzip
        return compress(gzip.decompress(overlay(b"invalid executable", overlay=True))) + compress(bytes(data))
    return compress(bytes(data))


MODES = ("baseline-broken", "broken", "override", "normal", "return", "stale-return")


def verify(log, mode, token):
    require(mode in MODES, "unknown case")
    fallback = mode == "baseline-broken"
    success = mode in ("normal", "return", "stale-return")
    requested = mode == "override"
    events = [] if requested else [RUN]
    if success:
        events.extend(["VELOX07 waffle pid1 root-ro worker-ready run=" + token, "VELOX07 board checks complete"])
    elif fallback:
        events.extend(["Failed to execute /velox-init", EXTERNAL, CANARY])
    else:
        if not requested:
            events.append("Failed to execute /velox-init")
        events.append(STOP)
    reboot = "reboot: Restarting system"
    off = "reboot: Power down"
    events.append(reboot if mode == "return" else off)
    require((off if mode == "return" else reboot) not in log, "conflicting shutdown")
    require(log.count(" as init process") == (2 if fallback else 0 if requested else 1)
            and log.count(CANARY) == log.count(EXTERNAL) == int(fallback)
            and log.count(STOP) == int(not success and not fallback)
            and log.count("VELOX07 ") == (2 if success else 0)
            and not any(e in log for e in ("Kernel panic", "Oops:", "BUG:", "Decoding failed"))
            and all(log.count(e) == 1 for e in events)
            and [log.index(e) for e in events] == sorted(log.index(e) for e in events),
            "unexpected PID 1 sequence: " + mode)
    return dict(canary_ran=fallback, worker_ready=success, fallback_refused=not success and not fallback)


def run():
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"] and
            digest(Path("/baseline").read_bytes()) == record("target")["kernel_sha256"], "wrong inputs")
    image = Path("/strict/Image").read_bytes()
    require(STOP.encode() in image and digest(image) ==
            json.loads(Path("/strict/report.json").read_text())["kernel_sha256"], "unverified build")
    subprocess.run(["gcc", "-Os", "-nostdlib", "-static", "-s", "/project/tools/07-m1/target/canary.S", "-o", "canary"],
                   check=True)
    canary = Path("canary").read_bytes()
    config = config_for("board", bootconfig(vendor), record("boot-path"))
    sample = record("modified-init")
    capacity = aligned(sample["header"]["ramdisk_bytes"])
    size = int.from_bytes(vendor[24:28], "little")
    from boot_identity import properties
    from controller.tree import Tree, checked, lib
    subprocess.run(poweroff.command() + ["-machine", "dumpdtb=virt.dtb"], check=True, timeout=30)
    tree = Tree("virt.dtb")
    for key, value in zip((b"compatible", b"qcom,msm-id"), properties()):
        checked(lib.fdt_setprop(tree.buf, 0, key, value, len(value)))
    tree.validate()
    Path("board.dtb").write_bytes(tree.buf.raw[:int.from_bytes(tree.buf.raw[4:8], "big")])
    results = {}
    for mode in MODES:
        kernel = "/baseline" if mode == "baseline-broken" else "/strict/Image"
        generic = payload(sample["init_bytes"], canary, mode.endswith("broken"))
        require(len(generic) <= capacity, "fixture exceeds generic region")
        ram = vendor[4096:4096+size] + generic.ljust(capacity, b"\0")
        length = record("initrd-range")["initrd_bytes"] - len(config)
        require(len(ram) <= length, "fixture exceeds observed range")
        Path("test.initrd").write_bytes(ram.ljust(length, b"\0") + config)
        token = secrets.token_hex(16)
        args = vendor_args(vendor) + f" VELOX_RUN={token} console=ttyAMA0 loglevel=7 init=/init ro panic=0"
        if mode == "override":
            args += " rdinit=/init"
        if mode in ("return", "stale-return"):
            request = token if mode == "return" else ("1" if token[0] == "0" else "0") + token[1:]
            args += " VELOX_RETURN=" + request
        log = Path(mode + ".log")
        shutdown = poweroff.observe(poweroff.command() + ["-kernel", kernel, "-initrd", "test.initrd",
                                    "-dtb", "board.dtb", "-serial", "file:" + str(log), "-append", args],
                                    reset=mode == "return")
        results[mode] = dict(verify(log.read_text(errors="replace"), mode, token), **shutdown)
        print(mode, results[mode], flush=True)
    report = dict(cases=results, kernel_sha256=digest(image), native_boot_verified=False, synthetic_init=True)
    Path("fallback.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    run()
