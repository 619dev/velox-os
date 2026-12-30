"""Boot the verified OTA kernel after Velox in one diskless QEMU process."""
from pathlib import Path
import struct
import subprocess
import tempfile

from android_console import analyze, probe as console_probe
from builtin.check import digest
from pmsg_receipt import probe
from ram.package import archive
from ram.verify import require
from ram.warm import reserve
from target import poweroff
from target.direct import STUB, addresses, boot_tree
from target.placement_replay import expand_tree
from target.reentry import selector

# Separate QEMU-only load addresses for the second kernel and its reader.
STOCK, READER, TREE = 0x50000000, 0x58000000, 0x59000000


def layout(board):
    node = board.node("/reserved-memory/ramoops_region")
    props = {k: board.prop(node, k) for k in board.properties(node) if k != "phandle"}
    require(props == {"compatible": b"ramoops\0", "size": struct.pack(">Q", 0x240000),
                      "alloc-ranges": struct.pack(">QQ", 0, 2**64-1),
                      "pmsg-size": struct.pack(">I", 0x200000),
                      "console-size": struct.pack(">I", 0x40000),
                      "mem-type": struct.pack(">I", 2)}, "unreviewed OTA ramoops layout")
    return props


def reader(folder, current, stale):
    require(current != stale, "duplicate reader labels")
    binary = folder / "reader"
    subprocess.run(["gcc", "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-static", "-s",
                    str(Path(__file__).with_name("pmsg_reader.c")), "-o", str(binary)], check=True)
    script = "set -e\n"
    for key, label in (("current", current), ("stale", stale)):
        script += f'answer=$(\n{probe(label)}\n)\nprintf "VXREAD {key} %s\\n" "$answer"\n'
    script += f'echo "VXCONSOLE begin"\n(\n{console_probe(current, restart=True)}\n)\necho "VXCONSOLE end"\n'
    files = {"bin/check": script.encode(), "bin/sh": Path("/bin/dash").read_bytes()}
    for name in ("bin/od", "bin/wc", "bin/grep", "bin/stat", "bin/cmp", "lib/ld-linux-aarch64.so.1",
                 "lib/aarch64-linux-gnu/libc.so.6", "lib/aarch64-linux-gnu/libselinux.so.1",
                 "lib/aarch64-linux-gnu/libpcre2-8.so.0"):
        files[name] = Path("/" + name).read_bytes()
    return archive(binary.read_bytes(), reader_files=files)


def validate(log, shared, label):
    lines = log.splitlines()
    expected = ["VXREAD current " + ("match" if shared else "missing"),
                "VXREAD stale " + ("other" if shared else "missing"), "VXREAD complete"]
    require(lines.count("VXCONSOLE begin") == lines.count("VXCONSOLE end") == 1,
            "missing console check")
    start, end = lines.index("VXCONSOLE begin"), lines.index("VXCONSOLE end")
    console = analyze("\n".join(lines[start+1:end]), label, restart=True)
    require(console["readable"] == console["run_id_matched"] == shared
            and (not shared or console["previous_pid1_category"] == "board"),
            "unexpected OTA previous console")
    address = "bfdc0000" if shared else "63dc0000"
    sequence = ["Linux version 6.1.174-gf870a38a2536 ", "pstore: Registered ramoops as persistent store backend",
                f"ramoops: using 0x240000@0x{address}, ecc: 0", "Run /init as init process",
                *expected[:2], "VXCONSOLE begin", "VXCONSOLE end", expected[2], "reboot: Power down"]
    require([line for line in lines if line.startswith("VXREAD ")] == expected
            and all(log.count(s) == 1 for s in sequence)
            and [log.index(s) for s in sequence] == sorted(log.index(s) for s in sequence)
            and not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "unexpected OTA pstore export")


def run(window, tagged, identity, size, record, board):
    from target.image_v4 import original_payload
    boot = Path("/boot.img").read_bytes()
    require(digest(boot) == record("receipt")["partitions"]["boot"]["sha256"], "wrong OTA kernel")
    _, _, footprint = original_payload(boot)
    stock = boot[4096:4096+int.from_bytes(boot[8:12], "little")]
    kernel, dtb, ram, end = addresses(window)
    props = layout(board)
    code = selector(kernel, dtb, TREE, next_kernel=STOCK)
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for shared in (True, False):
            key = "shared" if shared else "relocated"
            line, label = tagged("ota-" + key, request="match", receipt="match")
            require(line.endswith(" panic=1") and "console=ttyAMA0" not in line, "unexpected first command")
            line = line.removesuffix(" panic=1") + " panic=0"
            first = expand_tree(reserve(boot_tree(line, ram, end, identity), dynamic=props), size)
            other = ("0" if label[0] != "0" else "1") + label[1:]
            initrd = reader(folder, label, other)
            raw = boot_tree("console=ttyAMA0 loglevel=7 rdinit=/init ro panic=0",
                            READER, READER + len(initrd))
            # Narrow only the second allocation range for the negative control.
            limits = {} if shared else {"alloc-ranges": struct.pack(">QQ", 0x60000000, 0x04000000)}
            tree = reserve(raw, dynamic=props | limits)
            require(STUB + len(code) <= STOCK and STOCK + footprint <= READER
                    and READER + len(initrd) <= TREE and TREE + len(tree) <= 0x70000000
                    and 0x70640000 <= kernel and dtb + len(first) <= ram, "overlapping OTA reader")
            log = folder / ("same.log" if shared else "moved.log")
            cmd = poweroff.command()
            cmd.remove("-no-reboot")
            cmd += ["-serial", "file:" + str(log)]
            for name, addr, data in (("Image", kernel, None), ("test.initrd", ram, None),
                                     ("velox.dtb", dtb, first), ("stock", STOCK, stock),
                                     ("read.gz", READER, initrd), ("read.dtb", TREE, tree),
                                     ("entry", STUB, code)):
                path = Path(name)
                if data is not None:
                    path = folder / name
                    path.write_bytes(data)
                cpu = ",cpu-num=0" if addr == STUB else ""
                cmd += ["-device", f"loader,file={path},addr={addr:#x},force-raw=on{cpu}"]
            events = poweroff.observe(cmd, restart=True)
            validate(log.read_text(errors="replace"), shared, label)
            results[key] = dict(
                events=events, previous_console_matched=shared,
                current="match" if shared else "missing", stale="other" if shared else "missing")
    return dict(results, virtual_hardware=True, android_userspace=False, native_boot_verified=False)
