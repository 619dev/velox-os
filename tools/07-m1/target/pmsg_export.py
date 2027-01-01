"""Boot the verified OTA kernel after Velox in one diskless QEMU process."""
from pathlib import Path
import struct
import subprocess
import tempfile

from android_console import CONSOLE
from trial_evidence import analyze, probe as trial_probe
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
    script = trial_probe(current)
    script += f'answer=$(\n{probe(stale)}\n)\nprintf "VXREAD stale %s\\n" "$answer"\n'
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


# Only addresses in the disposable 2 GiB QEMU guest. The ring header is 12 bytes.
CONSOLE_BASE, PMSG_BASE = 0xbfdc0000, 0xbfe00000
FAULTS = {"cleared": ((CONSOLE_BASE, 12), (PMSG_BASE, 12)),
          "console_lost": ((CONSOLE_BASE, 12),),
          "pmsg_lost": ((PMSG_BASE, 12),),
          "pmsg_damaged": ((PMSG_BASE + 12, 1),)}


def validate(log, shared, label, *, cleared=False, fault=None):
    require(not (shared and cleared), "conflicting preservation cases")
    require(fault is None or (shared and fault in FAULTS and fault != "cleared"),
            "unexpected partial retention case")
    console_kept = shared and fault != "console_lost"
    message_kept = shared and fault != "pmsg_lost"
    current = "other" if fault == "pmsg_damaged" else ("match" if message_kept else "missing")
    stale = "other" if message_kept else "missing"
    lines = log.splitlines()
    expected = ["VXREAD current " + current,
                "VXREAD stale " + stale, "VXREAD complete"]
    require(lines.count("VXCONSOLE begin") == lines.count("VXCONSOLE end") == 1,
            "missing console check")
    start, end = lines.index("VXCONSOLE begin"), lines.index("VXCONSOLE end")
    sample = analyze("\n".join(lines[start-1:end+1]), label)
    require(sample["pmsg"] == current and sample["console"] == ("match" if console_kept else "missing"),
            "unexpected OTA previous console")
    steps = ["VXSTEP ready", "VXSTEP clean", "VXSTEP reset"] if console_kept else []
    require([s for s in lines if s.startswith("VXSTEP ")] == steps, "unexpected cache clean order")
    address = "bfdc0000" if shared or cleared else "63dc0000"
    sequence = ["Linux version 6.1.174-gf870a38a2536 ", "pstore: Registered ramoops as persistent store backend",
                f"ramoops: using 0x240000@0x{address}, ecc: 0", "Run /init as init process",
                expected[0], "VXCONSOLE begin", "VXCONSOLE end", expected[1], *steps, expected[2], "reboot: Power down"]
    require([line for line in lines if line.startswith("VXREAD ")] == expected
            and all(log.count(s) == 1 for s in sequence)
            and [log.index(s) for s in sequence] == sorted(log.index(s) for s in sequence)
            and not any(s in log for s in ("Kernel panic", "Oops:", "BUG:", "Decoding failed")),
            "unexpected OTA pstore export")
    return dict(previous_console_matched=sample["console"] == "match", cache_clean_observed=bool(steps),
                current=current, stale=stale)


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
        if captured:
            cases += tuple(name for name in FAULTS if name != "cleared")
        for key in cases:
            trace_mode = key if key in ("cold", "warm") else None
            shared = key not in ("relocated", "cleared")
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
            for addr, length in FAULTS.get(key, ()):
                # The loader writes zeros at startup and again on guest reset.
                zero = folder / f"zero-{length}"
                zero.write_bytes(bytes(length))
                cmd += ["-device", f"loader,file={zero},addr={addr:#x},force-raw=on"]
            events = poweroff.observe(cmd, restart=True, trace_mode=trace_mode)
            fault = key if key in FAULTS and not cleared else None
            proof = validate(log.read_text(errors="replace"), shared, label, cleared=cleared, fault=fault)
            results[key] = dict(events=events, **proof)
    return dict(results, virtual_hardware=True, android_userspace=False, native_boot_verified=False)
