"""Boot the verified OTA kernel after Velox in one diskless QEMU process."""
from pathlib import Path
import struct
import subprocess
import tempfile

from android_console import CONSOLE, analyze, probe as console_probe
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
    script += f'echo "VXCONSOLE begin"\n(\n{console_probe(current, restart=True, pmsg=True)}\n)\necho "VXCONSOLE end"\n'
    # Inspect the second kernel's exported console inside QEMU. Emit no log text.
    script += f"""if [ -f {CONSOLE} ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            *'VELOX07 waffle pid1 root-ro worker-ready run={current}') echo VXSTEP ready ;;
            *'ramoops: Velox pmsg cache clean complete') echo VXSTEP clean ;;
            *'reboot: Restarting system') echo VXSTEP reset ;;
        esac
    done < {CONSOLE}
fi
"""
    files = {"bin/check": script.encode(), "bin/sh": Path("/bin/dash").read_bytes()}
    for name in ("bin/od", "bin/wc", "bin/grep", "bin/stat", "bin/cmp", "lib/ld-linux-aarch64.so.1",
                 "lib/aarch64-linux-gnu/libc.so.6", "lib/aarch64-linux-gnu/libselinux.so.1",
                 "lib/aarch64-linux-gnu/libpcre2-8.so.0"):
        files[name] = Path("/" + name).read_bytes()
    return archive(binary.read_bytes(), reader_files=files)


def validate(log, shared, label, *, cleared=False):
    require(not (shared and cleared), "conflicting preservation cases")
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
    steps = ["VXSTEP ready", "VXSTEP clean", "VXSTEP reset"] if shared else []
    require([s for s in lines if s.startswith("VXSTEP ")] == steps, "unexpected cache clean order")
    address = "bfdc0000" if shared or cleared else "63dc0000"
    sequence = ["Linux version 6.1.174-gf870a38a2536 ", "pstore: Registered ramoops as persistent store backend",
                f"ramoops: using 0x240000@0x{address}, ecc: 0", "Run /init as init process",
                *expected[:2], "VXCONSOLE begin", "VXCONSOLE end", *steps, expected[2], "reboot: Power down"]
    require([line for line in lines if line.startswith("VXREAD ")] == expected
            and all(log.count(s) == 1 for s in sequence)
            and [log.index(s) for s in sequence] == sorted(log.index(s) for s in sequence)
            and not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "unexpected OTA pstore export")


def run(window, tagged, identity, size, record, board, *, captured=False, warm_request=False):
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
        require(not warm_request or captured, "expected captured warm request")
        cases = ("shared", "relocated", "cleared", "warm")
        if not warm_request:
            cases += ("cold",)
        for key in cases:
            trace_mode = key if key in ("cold", "warm") else None
            shared = key == "shared" or trace_mode is not None
            cleared = key == "cleared"
            line, label = tagged("ota-" + key, request="match", receipt="match")
            require("console=ttyAMA0" not in line, "unexpected serial console")
            panic = [arg for arg in line.split() if arg.startswith("panic=")]
            require((not panic if captured else panic == ["panic=1"] and line.endswith(" panic=1")),
                    "unexpected first command")
            if not captured:
                line = line.removesuffix(" panic=1") + " panic=0"
            if warm_request:
                require([t for t in line.split() if t.startswith(("nokaslr", "reboot="))] == ["reboot=w"],
                        "lost or ambiguous warm request")
                if trace_mode:
                    line += " nokaslr"
            elif trace_mode:
                # Only the disposable virtual DT gets fixed debug addresses.
                # Never add these flags to the v4 payload or the OTA kernel.
                require(not any(t.startswith(("nokaslr", "reboot=")) for t in line.split()),
                        "ambiguous reboot experiment")
                line += " nokaslr reboot=" + trace_mode[0]
            first = expand_tree(reserve(boot_tree(line, ram, end, identity), dynamic=props), size)
            other = ("0" if label[0] != "0" else "1") + label[1:]
            initrd = reader(folder, label, other)
            raw = boot_tree("console=ttyAMA0 loglevel=7 rdinit=/init ro panic=0",
                            READER, READER + len(initrd))
            # Narrow only the second allocation range for the negative control.
            limits = {} if shared or cleared else {"alloc-ranges": struct.pack(">QQ", 0x60000000, 0x04000000)}
            tree = reserve(raw, dynamic=props | limits)
            require(STUB + len(code) <= STOCK and STOCK + footprint <= READER
                    and READER + len(initrd) <= TREE and TREE + len(tree) <= 0x70000000
                    and 0x70640000 <= kernel and dtb + len(first) <= ram, "overlapping OTA reader")
            log = folder / (key + ".log")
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
            if cleared:
                # Generic loaders restore these two empty headers at each virtual reset.
                # The region stays at the same guest address. No host or phone memory.
                zero = folder / "empty-header"
                zero.write_bytes(bytes(12))
                for addr in (0xbfdc0000, 0xbfe00000):
                    cmd += ["-device", f"loader,file={zero},addr={addr:#x},force-raw=on"]
            events = poweroff.observe(cmd, restart=True, trace_mode=trace_mode)
            validate(log.read_text(errors="replace"), shared, label, cleared=cleared)
            results[key] = dict(
                events=events, previous_console_matched=shared, cache_clean_observed=shared,
                current="match" if shared else "missing", stale="other" if shared else "missing")
    return dict(results, virtual_hardware=True, android_userspace=False, native_boot_verified=False)
