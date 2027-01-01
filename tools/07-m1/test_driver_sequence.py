# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from target.phy import CONTROLLER
from target.stages import header, measured_plan
from usb_bindings import analyze, targets
from usb_rails import DRIVERS, rail_header, rails

# Only record requests. Neither this process nor its child loads modules.
SOURCE = r"""
#include <stdio.h>
#include "rail_check.h"
#include "stages.h"
#include "rails.h"
#define ELEMENTS(a) (sizeof(a) / sizeof((a)[0]))
#include "board_drivers.h"

static bool simulate(const char *const files[], size_t count) {
    for (size_t i = 0; i < count; ++i) {
        puts(files[i]);
        if (!strcmp(files[i], "/lib/modules/oplus_chg_v2.ko") && !access("fail", F_OK))
            return false;
    }
    return true;
}
static enum usb_sample idle(void) { return access("busy", F_OK) ? USB_READY : USB_REJECT; }
int main(void) {
    return board_driver_sequence("sys/class/regulator", 1, simulate, idle);
}
"""


class DriverSequence(unittest.TestCase):
    def setUp(self):
        self.audit = record("usb-resources")
        self.early = measured_plan(record("phy")["early_order"], record("usb-suppliers"))
        self.observed = record("usb-bindings")

    def manifest(self):
        return header(self.early, CONTROLLER, record("crdroid-bindings"), self.audit,
                      record("crdroid-pins"), measured=(record("controller-trees"), self.observed))

    def test_match_counts(self):
        expected = targets()
        raw = "\n".join(key + "|1" for key in expected)
        self.assertEqual(analyze(raw, expected), self.observed)
        for bad in (raw[:-1], raw + "\nextra", raw.replace("sdam|1", "eud|1")):
            with self.assertRaises(ValueError):
                analyze(bad, expected)
        for key in expected:
            for n in (0, 2):
                self.observed = analyze(raw.replace(key + "|1", key + "|" + str(n)), expected)
                with self.assertRaises(ValueError):
                    self.manifest()

    def test_boot_sequence(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for file, text in (("stages.h", self.manifest()),
                               ("rails.h", rail_header(self.audit, record("usb-rails")))):
                (root / file).write_text(text.replace('"/sys/', '"sys/'))
            subprocess.run(["cc", "-Wall", "-Werror", "-I", str(include), "-x", "c", "-", "-o", "probe"],
                           cwd=root, text=True, input=SOURCE, check=True)
            base = root/"sys/firmware/devicetree/base"
            drivers = root/"sys/bus"
            devices = root/"devices"

            def register(bus, driver, owner):
                folder = drivers/bus/"drivers"/driver
                folder.mkdir(parents=True, exist_ok=True)
                if owner != "-" and not (folder/"module").exists():
                    mod = root/"sys/module"/owner
                    mod.mkdir(parents=True, exist_ok=True)
                    (folder/"module").symlink_to(mod)
                return folder

            for key, (bus, driver, node, owner) in targets().items():
                dev = devices/key
                dev.mkdir(parents=True)
                folder = register(bus, driver, owner)
                (base/node[1:]).mkdir(parents=True, exist_ok=True)
                (dev/"of_node").symlink_to(base/node[1:])
                (dev/"driver").symlink_to(folder)
                (folder/key).symlink_to(dev)
            cls = root/"sys/class/regulator"
            for i, (node, parent, owner) in enumerate(sorted(set(rails(self.audit).values()))):
                reg = cls/str(i)
                (reg/"device").mkdir(parents=True)
                (base/node[1:]).mkdir(parents=True, exist_ok=True)
                (reg/"subsystem").symlink_to(cls)
                (reg/"of_node").symlink_to(base/node[1:])
                (reg/"device/of_node").symlink_to(base/parent[1:])
                (reg/"device/driver").symlink_to(register("platform", DRIVERS[owner], owner))

            def check(status, count):
                result = subprocess.run(["./probe"], cwd=root, text=True, capture_output=True)
                self.assertEqual(result.returncode, status)
                self.assertEqual(result.stdout.splitlines(),
                                 ["/lib/modules/" + m + ".ko" for m in (self.early + CONTROLLER)[:count]])

            check(8, 77)
            for key in targets():
                with self.subTest(key=key):
                    link = devices/key/"of_node"
                    dest = link.readlink()
                    link.unlink()
                    check(*{"switch": (4, 76), "core": (6, 77), "controller": (6, 77)}.get(key, (1, 65)))
                    link.symlink_to(dest)
            (cls/"0/subsystem").unlink()
            check(1, 65)
            (cls/"0/subsystem").symlink_to(cls)
            for flag, status, count in (("busy", 7, 77), ("fail", 2, 75)):
                (root/flag).touch()
                check(status, count)
                (root/flag).unlink()
            check(8, 77)
