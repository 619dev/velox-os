# SPDX-License-Identifier: AGPL-3.0-only
"""Drive QEMU's PL061 input through Linux gpio-keys, evdev and the panel stop observer."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import time

from builtin.check import digest
from device import require
from target import poweroff
from target.usb_entry import record


def tree(code, *, active_low=False):
    from controller.tree import Tree, checked, lib
    t = Tree("virt.dtb")
    controller, pin, flags = t.cells(t.node("/gpio-keys/poweroff"), "gpios")
    require(t.strings(t.node("/pl061@9030000"), "compatible")[0] == "arm,pl061" and
            t.cells(t.node("/pl061@9030000"), "phandle") == [controller] and
            (pin, flags) == (3, 0), "unexpected virtual GPIO")
    checked(lib.fdt_del_node(t.buf, t.node("/gpio-keys")))
    soc = checked(lib.fdt_add_subnode(t.buf, 0, b"soc"))
    def prop(node, key, data):
        checked(lib.fdt_setprop(t.buf, node, key, data, len(data)))
    prop(soc, b"compatible", b"simple-bus\0")
    prop(soc, b"#address-cells", struct.pack(">I", 2))
    prop(soc, b"#size-cells", struct.pack(">I", 2))
    prop(soc, b"ranges", b"")
    keys = checked(lib.fdt_add_subnode(t.buf, soc, b"gpio_keys"))
    prop(keys, b"compatible", b"gpio-keys\0")
    button = checked(lib.fdt_add_subnode(t.buf, keys, b"vol_up"))
    prop(button, b"gpios", struct.pack(">III", controller, pin, int(active_low)))
    if active_low:
        prop(button, b"debounce-interval", struct.pack(">I", 15))
    prop(button, b"linux,code", struct.pack(">I", code))
    checked(lib.fdt_pack(t.buf))
    Path("keys.dtb").write_bytes(t.buf.raw[:int.from_bytes(t.buf[4:8], "big")])


def prepare():
    require(digest(Path("/Image").read_bytes()) == record("strict-target")["kernel_sha256"], "wrong kernel")
    subprocess.run(poweroff.command()+["-machine", "dumpdtb=virt.dtb"], check=True, timeout=20)
    subprocess.run(["gcc", "-Wall", "-Wextra", "-Werror", "-static", "-Os", "-s",
                    "-I/project/platform/oneplus12/ram", str(Path(__file__).with_name("gpio_entry.c")),
                    "-o", "velox-init"], check=True)
    raw = subprocess.check_output(["bsdtar", "--format", "newc", "-cnf", "-", "velox-init"])
    Path("test.initrd").write_bytes(raw)


CASES = {
    "hold": ["opened", "watching", "down", "result -4"],
    "tap": ["opened", "watching", "down", "up", "result -2"],
    "already-held": ["opened", "already pressed", "watching", "result -2"],
    "release-hold": ["opened", "already pressed", "watching", "up", "down", "result -4"],
    "other-key": ["result 0"],
}


def verify(case, text):
    poweroff.check_start(text)
    require(text.count("PL061 GPIO chip registered") == 1 and text.count("input: soc:gpio_keys as ") == 1
            and not any(x in text for x in ("WARNING:", "BUG:", "Oops:", "Kernel panic", "Decoding failed")),
            "invalid GPIO boot")
    events = [s.partition("VXKEY ")[2] for s in text.splitlines() if "VXKEY " in s]
    require(events == CASES[case] and text.index("Run /velox-init") < text.index("VXKEY ") and
            text.rindex("VXKEY ") < text.index("reboot: Power down"), "unexpected key sequence")
    return dict(events=events, cancelled=events[-1] == "result -4")


def wait_for(proc, condition):
    end = time.monotonic()+20
    while not condition():
        require(proc.poll() is None and time.monotonic() < end, "guest stopped or timed out")
        time.sleep(.02)


def run(case, *, active_low=False):
    held = case in ("already-held", "release-hold")
    require(not active_low or held, "active-low test starts with an asserted line")
    tree(115 if case == "other-key" else 114, active_low=active_low)
    Path("console").unlink(missing_ok=True)
    args = "console=ttyAMA0 ro panic=1"+(" HELD=1" if held else "")
    cmd = poweroff.command()+["-kernel", "/Image", "-initrd", "test.initrd", "-dtb", "keys.dtb",
        "-append", args, "-serial", "file:console"]

    def exercise(marker, line):
        def drive(pressed):
            line(pressed ^ int(active_low))

        if held:
            marker("opened")
            drive(1)
        if case != "other-key":
            marker("watching")
            if case == "release-hold":
                drive(0)
                marker("up")
            if case != "already-held":
                time.sleep(.3)
                drive(1)
                marker("down")
                if case == "tap":
                    time.sleep(.25)
                    drive(0)
                    marker("up")
    result = inject(cmd, Path("console"), "VXKEY ", exercise)
    text = Path("console").read_text(errors="replace")
    return dict(verify(case, text), **result)


def inject(cmd, log, prefix, exercise):
    for name in ("gpio.sock", "trace"):
        Path(name).unlink(missing_ok=True)
    cmd = cmd + ["-qmp", "stdio",
        "-qtest", "unix:gpio.sock,server=on,wait=on", "-qtest-log", "/dev/null", "-d", "int", "-D", "trace"]
    with socket.socket(socket.AF_UNIX) as s, subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        def marker(name):
            wait_for(proc, lambda: log.exists() and
                     (prefix+name).encode() in log.read_bytes())

        def drive(value):
            s.sendall(f"set_irq_in /machine/unattached/device[9] unnamed-gpio-in 3 {value}\n".encode())
            require(s.recv(64) == b"OK\n", "GPIO line injection failed")

        try:
            wait_for(proc, lambda: Path("gpio.sock").is_socket())
            s.settimeout(2)
            s.connect("gpio.sock")
            proc.stdin.write(b'{"execute":"qmp_capabilities"}\n')
            proc.stdin.flush()
            exercise(marker, drive)
            messages = proc.communicate(timeout=15)[0]
            require(proc.returncode == 0, "virtual machine failure")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return poweroff.check_exit(messages, Path("trace").read_bytes()[-4096:].decode(errors="replace"))


def cancel(cmd, log, *, early=False):
    def hold(marker, drive):
        marker("key early" if early else "key ready")
        time.sleep(.3)
        drive(1)
    return inject(cmd, log, "VXPANEL ", hold)


if __name__ == "__main__":
    prepare()
    inverted = {name: run(name, active_low=True) for name in ("already-held", "release-hold")}
    print(json.dumps(dict(active_low=dict(debounce_ms=15, cases=inverted),
                          cases={name: run(name) for name in CASES}, virtual_hardware=True,
                          native_boot_verified=False, hardware_long_press_verified=False), indent=2))
