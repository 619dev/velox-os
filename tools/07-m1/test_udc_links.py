# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import os
import socket
import tty
import subprocess
import tempfile
import time
import unittest

from acm.live import Stream, exchange, open_usb

from rehearse import record
from target.bindings import NODES
from target.phy import CONTROLLER, MODULES, PROVIDERS, SUPPLIERS
from target.stages import header, plan
from udc_links import analyze
from usb_role import analyze as analyze_role


class BoardPort(unittest.TestCase):
    def test_device_record(self):
        self.assertEqual(analyze("1\n1\nyes"), record("udc-links"))
        self.assertFalse(analyze("2\n0\nno")["parent_module_matches"])
        for raw in ("1\n1", "1\n-1\nyes", "1\n1\nyes\nextra", "1\n1\nother"):
            with self.assertRaises(ValueError):
                analyze(raw)

    def test_role_capture(self):
        one = ("configured\notg\nswitch|core|absent\nswitch|parent|device\n"
               "port|ucsi|host [device]|source [sink]\nend\n")
        self.assertEqual(analyze_role(one * 2), record("usb-role"))
        for original, replacement in (("otg", "peripheral"), ("configured", "default"),
                                      ("parent", "core"), ("absent", "unreadable"),
                                      ("|device", "|host"), ("ucsi", "other"),
                                      ("host [device]", "[host] device"),
                                      ("source [sink]", "[source] sink")):
            changed = one.replace(original, replacement)
            for raw in (changed * 2, one + changed):
                with self.assertRaises(ValueError):
                    analyze_role(raw)

    def test_controller_identity(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
        bindings = record("crdroid-bindings")
        manifest = header(early, CONTROLLER, bindings, record("usb-resources"), record("crdroid-pins"))
        source = '#include "board_udc.h"\n' + manifest.replace('"/sys/', '"sys/') + """
#define VELOX_CLASS_ROOT "sys/class"
// Emulate the kernel updating sysfs synchronously on a ConfigFS write.
static ssize_t config_write(int fd, const void *buf, size_t n) {
    int log = open("writes", O_WRONLY|O_CREAT|O_APPEND, 0600);
    if (log < 0 || write(log, buf, n) != (ssize_t)n || close(log)) return -1;
    ssize_t written = write(fd, buf, n);
    if (written != (ssize_t)n) return written;
    int attr = open("sys/class/udc/a600000.dwc3/function", O_WRONLY|O_TRUNC);
    if (attr < 0) return -1;
    if ((n > 1 || !access("stuck", F_OK)) && write(attr, "velox\\n", 6) != 6) written = -1;
    close(attr);
    return written;
}
#define write config_write
#include "acm_binding.h"
#undef write
#include "board_receipt.h"
static int endpoint(void) { return dup(0); }
int main(int argc, char **argv) {
    if (argc == 1) return waffle_port();
    if (!strcmp(argv[1], "sample")) return waffle_startup();
    if (argc == 3) {
        int gadget = open("gadget", O_RDONLY|O_DIRECTORY);
        bool ok = board_acm_session(gadget, endpoint, argv[1]);
        close(gadget);
        return ok ? 0 : 1;
    }
    return board_receipt(0, argv[1], live_clock() + 2500) ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["cc", "-I", str(include), "-x", "c", "-", "-o", "probe"],
                           input=source, text=True, cwd=root, check=True)

            def check(expected):
                self.assertEqual(subprocess.run(["./probe"], cwd=root).returncode, expected)

            def sample(expected):
                self.assertEqual(subprocess.run(["./probe", "sample"], cwd=root).returncode, expected)

            reject, ready, pending = range(3)
            invalid, absent, idle, configured = range(4)
            sample(reject)
            check(invalid)
            ports = root/"sys/class/udc"
            ports.mkdir(parents=True)
            switches = root/"sys/class/usb_role"
            typec = root/"sys/class/typec"
            check(invalid)
            switches.mkdir()
            typec.mkdir()
            check(absent)
            sample(pending)
            (switches/"orphan").mkdir()
            check(invalid)
            (switches/"orphan").rmdir()
            parent = root/"sys/devices/controller"
            core = parent/"core"
            port = core/"udc"/record("udc-status")["udc"]
            port.mkdir(parents=True)
            (ports/port.name).symlink_to(port)
            check(invalid)
            (port/"device").symlink_to(core)
            targets = []
            for key, dev in (("controller", parent), ("core", core)):
                driver = root/"sys/bus/platform/drivers"/bindings["drivers"][key]
                driver.mkdir(parents=True)
                node = root/"sys/firmware/devicetree/base"/NODES[key][2].lstrip("/")
                node.mkdir(parents=True)
                targets.extend([(dev/"driver", driver), (dev/"of_node", node), (driver/dev.name, dev)])
                if key == "controller":
                    owner = root/"sys/module"/bindings["driver_modules"][key]
                    owner.mkdir(parents=True)
                    targets.append((driver/"module", owner))
            for link, dest in targets:
                link.symlink_to(dest)
            (port/"maximum_speed").write_text(record("udc-status")["maximum_speed"]+"\n")
            (port/"function").write_text("")
            check(invalid)
            for key, dev in (("core", core), ("parent", parent)):
                switch = switches/key
                switch.mkdir()
                (switch/"subsystem").symlink_to(switches)
                (switch/"device").symlink_to(dev)
            role = switches/"parent/role"
            role.write_text("device\n")
            check(invalid)
            connector = typec/"port0"
            connector.mkdir()
            partner = connector/"port0-partner"
            partner.mkdir()
            targets.extend([(typec/"port0-partner", partner), (partner/"subsystem", typec)])
            (typec/"port0-partner").symlink_to(partner)
            (partner/"subsystem").symlink_to(typec)
            (connector/"subsystem").symlink_to(typec)
            (connector/"device").mkdir()
            ucsi = root/"sys/firmware/devicetree/base"/NODES["ucsi"][2].lstrip("/")
            ucsi.mkdir(parents=True)
            (connector/"device/of_node").symlink_to(ucsi)
            data = connector/"data_role"
            power = connector/"power_role"
            data.write_text("host [device]\n")
            power.write_text("source [sink]\n")
            check(idle)
            sample(ready)
            role.write_text("none\n")
            sample(pending)
            (port/"function").write_text("occupied\n")
            sample(reject)
            (port/"function").write_text("")
            role.write_text("device\n")
            for attr, wrong in ((data, "[host] device"), (power, "[source] sink"),
                                (role, "host"), (role, "none")):
                saved = attr.read_text()
                attr.write_text(wrong + "\n")
                sample(pending if wrong == "none" else reject)
                check(invalid)
                attr.write_text(saved)
            for extra, target in ((switches/"duplicate", switches/"core"), (typec/"port1", connector),
                                  (switches/"core/role", role)):
                extra.symlink_to(target)
                sample(reject)
                check(invalid)
                extra.unlink()
            targets.extend([(switches/"core/device", core), (switches/"parent/device", parent),
                            (connector/"subsystem", typec), (connector/"device/of_node", ucsi)])
            check(idle)
            for link, dest in targets:
                link.unlink()
                link.symlink_to(root)
                check(invalid)
                link.unlink()
                link.symlink_to(dest)
            # A decoy with correct forward links cannot replace the UDC's actual core.
            decoy = parent/"decoy"
            decoy.mkdir()
            for name in ("of_node", "driver"):
                (decoy/name).symlink_to((core/name).resolve())
            (port/"device").unlink()
            (port/"device").symlink_to(decoy)
            check(invalid)
            (port/"device").unlink()
            (port/"device").symlink_to(core)
            (port/"state").write_text("configured\n")
            (port/"current_speed").write_text("high-speed\n")
            (port/"function").write_text("other\n")
            check(invalid)
            (port/"function").write_text("velox\n")
            check(configured)
            sample(reject)
            self.check_receipt(root, role, power, partner)
            self.check_binding(root, port)
            role.write_text("host\n")
            check(invalid)
            role.write_text("device\n")
            (driver/"duplicate").symlink_to(core)
            check(invalid)

    def check_receipt(self, root, role, power, partner):
        # Real device-side C code with the measured sysfs topology, no guest relay.
        token = "a" * 32

        def replug(stage):
            partner.rename(partner.with_name("previous-" + stage))
            partner.mkdir()
            (partner/"subsystem").symlink_to(partner.parent.parent)

        for fault in ("none", "replug", "replug-before-close", "role-before-ready", "role-before-done",
                      "power-before-close", "stale-run", "stale-challenge", "replug-before-release", "old-release"):
            host, device = socket.socketpair()
            with self.subTest(fault=fault), host, device:
                device.setblocking(False)
                with subprocess.Popen(["./probe", token], cwd=root, stdin=device) as proc:
                    device.close()
                    wire = Stream(host.fileno(), host.fileno())
                    end = time.monotonic() + 3
                    open_usb(wire, token, end)
                    if fault == "none":
                        self.assertTrue(exchange(wire, token, end, confirm_close=True)["close_accepted"])
                    else:
                        run, challenge = token.encode(), b"b" * 32
                        self.assertEqual(wire.line(end), b"VX1 HELLO " + run + b"\n")
                        if fault == "replug":
                            replug("ready")
                        if fault == "role-before-ready":
                            role.write_text("host\n")
                        wire.send(b"VX1 PING " + challenge + b"\n", end)
                        if fault not in ("replug", "role-before-ready"):
                            self.assertEqual(wire.line(end), b"VX1 READY " + run + b" " + challenge + b"\n")
                            if fault == "role-before-done":
                                role.write_text("host\n")
                            wire.send(b"VX1 ACK " + challenge + b"\n", end)
                            if fault != "role-before-done":
                                self.assertEqual(wire.line(end), b"VX1 DONE " + challenge + b"\n")
                                if fault == "replug-before-close":
                                    replug("close")
                                if fault == "power-before-close":
                                    power.write_text("[source] sink\n")
                                if fault == "stale-run":
                                    run = b"c" * 32
                                if fault == "stale-challenge":
                                    challenge = b"c" * 32
                                wire.send(b"VX1 CLOSE " + run + b" " + challenge + b"\n", end)
                                if fault in ("replug-before-release", "old-release"):
                                    self.assertEqual(wire.line(end), b"VX1 CLOSED " + run + b" " + challenge + b"\n")
                                    if fault == "replug-before-release":
                                        replug("release")
                                    else:
                                        challenge = b"d" * 32
                                    wire.send(b"VX1 RELEASE " + challenge + b"\n", end)
                    self.assertEqual(proc.wait(timeout=3), int(fault != "none"))
                    self.assertFalse(wire.pending)
                    self.assertEqual(host.recv(1), b"")
            role.write_text("device\n")
            power.write_text("source [sink]\n")

    def check_binding(self, root, port):
        gadget = root/"gadget"
        function = gadget/"functions/acm.usb0"
        function.mkdir(parents=True)
        config = gadget/"configs/c.1"
        config.mkdir(parents=True)
        link = config/"acm.usb0"
        link.symlink_to(function)
        udc = gadget/"UDC"
        dev = root/"sys/class/tty/ttyGS0/dev"
        dev.parent.mkdir(parents=True)
        token = "a" * 32
        for fault in ("none", "busy", "foreign", "adopt", "wrong-port", "wrong-tty", "lost-binding",
                      "wrong-link", "stuck"):
            with self.subTest(binding=fault):
                host, device = os.openpty()
                try:
                    tty.setraw(device)
                    os.set_blocking(device, False)
                    number = os.fstat(device).st_rdev
                    actual = f"{os.major(number)}:{os.minor(number)}\n"
                    dev.write_text("1:1\n" if fault == "wrong-tty" else actual)
                    (port/"function").write_text("other\n" if fault == "busy" else "")
                    (function/"port_num").write_text("1\n" if fault == "wrong-port" else "0\n")
                    initial = {"foreign": "other\n", "adopt": "a600000.dwc3\n"}.get(fault, "\n")
                    udc.write_text(initial)
                    (root/"writes").write_text("")
                    if fault == "wrong-link":
                        link.unlink()
                        link.symlink_to(config)
                    if fault == "stuck":
                        (root/"stuck").touch()
                    with subprocess.Popen(["./probe", token, "bind"], cwd=root, stdin=device) as proc:
                        if fault in ("none", "lost-binding", "stuck"):
                            wire = Stream(host, host)
                            deadline = time.monotonic() + 3
                            open_usb(wire, token, deadline)
                            if fault != "lost-binding":
                                exchange(wire, token, deadline, confirm_close=True)
                            else:
                                self.assertEqual(wire.line(deadline), b"VX1 HELLO " + token.encode() + b"\n")
                                self.assertEqual(udc.read_text(), "a600000.dwc3\n")
                                udc.write_text("other\n")
                                wire.send(b"VX1 PING " + token.encode() + b"\n", deadline)
                        self.assertEqual(proc.wait(timeout=3), int(fault != "none"))
                    expected = ""
                    if fault in ("none", "wrong-tty", "stuck"):
                        expected = "a600000.dwc3\n\n"
                    elif fault == "lost-binding":
                        expected = "a600000.dwc3\n"
                    self.assertEqual((root/"writes").read_text(), expected)
                    self.assertEqual(udc.read_text(), "other\n" if fault == "lost-binding" else initial)
                    if fault != "lost-binding":
                        state = {"busy": "other\n", "stuck": "velox\n"}.get(fault, "")
                        self.assertEqual((port/"function").read_text(), state)
                finally:
                    if fault == "wrong-link":
                        link.unlink()
                        link.symlink_to(function)
                    (root/"stuck").unlink(missing_ok=True)
                    os.close(device)
                    os.close(host)
        (port/"function").write_text("velox\n")
