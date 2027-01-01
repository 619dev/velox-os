# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from acm.live import Stream, exchange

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
#include "board_receipt.h"
int main(int argc, char **argv) {
    if (argc == 1) return waffle_port();
    return board_receipt(0, argv[1], live_clock() + 2500) ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["cc", "-I", str(include), "-x", "c", "-", "-o", "probe"],
                           input=source, text=True, cwd=root, check=True)

            def check(expected):
                self.assertEqual(subprocess.run(["./probe"], cwd=root).returncode, expected)

            invalid, absent, idle, configured = range(4)
            check(invalid)
            ports = root/"sys/class/udc"
            ports.mkdir(parents=True)
            switches = root/"sys/class/usb_role"
            typec = root/"sys/class/typec"
            check(invalid)
            switches.mkdir()
            typec.mkdir()
            check(absent)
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
            (typec/"port0-partner").mkdir()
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
            for attr, wrong in ((data, "[host] device"), (power, "[source] sink"),
                                (role, "host"), (role, "none")):
                saved = attr.read_text()
                attr.write_text(wrong + "\n")
                check(invalid)
                attr.write_text(saved)
            for extra, target in ((switches/"duplicate", switches/"core"), (typec/"port1", connector),
                                  (switches/"core/role", role)):
                extra.symlink_to(target)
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
            self.check_receipt(root, role, power)
            role.write_text("host\n")
            check(invalid)
            role.write_text("device\n")
            (driver/"duplicate").symlink_to(core)
            check(invalid)

    def check_receipt(self, root, role, power):
        # Real device-side C code with the measured sysfs topology, no guest relay.
        token = "a" * 32
        for fault in ("none", "role-before-done", "power-before-close", "stale-run", "stale-challenge"):
            host, device = socket.socketpair()
            with self.subTest(fault=fault), host, device:
                device.setblocking(False)
                with subprocess.Popen(["./probe", token], cwd=root, stdin=device) as proc:
                    device.close()
                    wire = Stream(host.fileno(), host.fileno())
                    end = time.monotonic() + 3
                    if fault == "none":
                        self.assertTrue(exchange(wire, token, end, confirm_close=True)["close_sent"])
                    else:
                        run, challenge = token.encode(), b"b" * 32
                        self.assertEqual(wire.line(end), b"VX1 HELLO " + run + b"\n")
                        wire.send(b"VX1 PING " + challenge + b"\n", end)
                        self.assertEqual(wire.line(end), b"VX1 READY " + run + b" " + challenge + b"\n")
                        if fault == "role-before-done":
                            role.write_text("host\n")
                        wire.send(b"VX1 ACK " + challenge + b"\n", end)
                        if fault != "role-before-done":
                            self.assertEqual(wire.line(end), b"VX1 DONE " + challenge + b"\n")
                            if fault == "power-before-close":
                                power.write_text("[source] sink\n")
                            if fault == "stale-run":
                                run = b"c" * 32
                            if fault == "stale-challenge":
                                challenge = b"c" * 32
                            wire.send(b"VX1 CLOSE " + run + b" " + challenge + b"\n", end)
                    self.assertEqual(proc.wait(timeout=3), int(fault != "none"))
                    self.assertFalse(wire.pending)
                    self.assertEqual(host.recv(1), b"")
            role.write_text("device\n")
            power.write_text("source [sink]\n")
