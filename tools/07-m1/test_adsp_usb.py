# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the same C checks against temporary directories; never insert a module."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from adsp_links import LINKS as CHANNEL
from rehearse import record
from target import adsp_preflight as pre, adsp_usb as usb
from target.stages import header, measured_plan
from usb_bindings import targets
from usb_rails import DRIVERS, rail_header, rails

SOURCE = r"""
#include <stdio.h>
#include "rail_check.h"
#include "stages.h"
#include "rails.h"
#include "combined.h"
#define ELEMENTS(a) (sizeof(a)/sizeof((a)[0]))
#define ADSP_SYS "sys"
#include "board_drivers.h"
#include "adsp_usb.h"
static bool load(const char *const paths[], size_t count) {
    for (size_t i=0; i<count; i++) {
        puts(paths[i]);
        if (!strcmp(paths[i],"/lib/modules/dwc3-msm.ko") && !access("late", F_OK))
            if (rename("waiting", "sys/class/typec/port7")) return false;
        if (!strcmp(paths[i],"/lib/modules/oplus_chg_v2.ko") && !access("unplug", F_OK))
            if (unlink("sys/class/typec/port7/device")) return false;
        if (!strcmp(paths[i],"/lib/modules/oplus_chg_v2.ko") && !access("lost", F_OK))
            if (unlink("sys/class/remoteproc/remoteproc7/state")) return false;
        if (!strcmp(paths[i],"/lib/modules/wcd_usbss_i2c.ko") && !access("fail", F_OK)) return false;
    }
    return true;
}
static enum usb_sample idle(void) {
    static int calls;
    if (!access("drop", F_OK)) {
        unlink("sys/class/typec/port7/device");
        return USB_PENDING;
    }
    if (!access("delayed", F_OK) && !calls++) return USB_PENDING;
    if (!access("never", F_OK)) return USB_PENDING;
    if (!access("busy", F_OK)) return calls++ ? USB_READY : USB_REJECT;
    return USB_READY;
}
static bool verified(void) {
    static int checks;
    return ++checks == 1 ? access("bad", F_OK) != 0 : access("changed", F_OK) != 0;
}
static int request(int fd, bool start) {
    fputs(start ? "start " : "stop ", stderr);
    if (!access("timeout", F_OK)) return ETIMEDOUT;
    int state = openat(fd, "state", O_WRONLY|O_TRUNC|O_NOFOLLOW);
    if (state < 0) return errno;
    if (write(state, start ? "running\n" : "offline\n", 8) != 8 || close(state)) return EIO;
    const char *port = "sys/class/typec/port7";
    if (!access("appear", F_OK) && rename(start ? "detached" : port, start ? port : "detached"))
        return EIO;
    if (!access("appear", F_OK) && rename(start ? "pending" : "channel/mock", start ? "channel/mock" : "pending"))
        return EIO;
    return 0;
}
int main(void) {
    const char *root = "sys/class/regulator";
    if (access("session", F_OK)) return adsp_usb_sequence(root, 2, load, idle);
    struct remote_session s = {REMOTE_NEW, -1, NULL, request};
    int result = adsp_usb_session(root, 1, load, idle, &s, verified);
    if (s.phase == REMOTE_OWNED && remote_release(&s)) return 90;
    if (s.fd >= 0) close(s.fd);
    return result;
}
"""


class Integrated(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(usb, "record", record))
        self.first = record("adsp-preflight")["order"]
        self.early = measured_plan(record("phy")["early_order"], record("usb-suppliers"))
        self.names = usb.schedule(self.first, self.early)

    def test_duplicates(self):
        self.assertEqual(len(self.names), 91)
        for name in ("buildvariant", "oplus_bsp_boot_projectinfo"):
            self.assertEqual(self.names.count(name), 1)
            self.assertLess(self.names.index(name), 81)
        self.assertRaises(ValueError, usb.schedule, self.first[::-1], self.early)
        self.assertRaises(ValueError, usb.schedule, self.first, (*self.early, "qcom_ipcc"))

    def test_guest_boundaries(self):
        report = record("adsp-usb")
        self.assertEqual(report["order"], list(self.names))
        self.assertTrue(report["virtual_hardware"])
        for key in ("physical_binding_verified", "adsp_started", "usb_verified", "native_boot_verified"):
            self.assertIs(report[key], False)
        for mode, count, reason in (("guard", 34, "suppliers missing"),
                                    ("channel", 81, "channel missing"),
                                    ("register", 91, "registered unbound")):
            case = report["cases"][mode]
            self.assertEqual((case["loaded"], case["outcome"]), (count, reason))
            self.assertTrue(case["terminal_psci_smc"])
            self.assertEqual(case["qmp_reason"], "guest-shutdown")

    def test_stops(self):
        include = Path(__file__).resolve().parents[2]/"platform/oneplus12/ram"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            audit = record("usb-resources")
            manifests = {"rails.h": rail_header(audit, record("usb-rails")),
                         "stages.h": header(self.early, usb.CONTROLLER, record("crdroid-bindings"),
                            audit, record("crdroid-pins"), measured=(record("controller-trees"), record("usb-bindings"))),
                         "combined.h": usb.manifest(self.names)}
            for name, text in manifests.items():
                (root/name).write_text(text.replace('"/sys/', '"sys/'))
            subprocess.run(["cc", "-Wall", "-Werror", "-I", include, "-x", "c", "-", "-o", "check"],
                           input=SOURCE, cwd=root, text=True, check=True)
            base = root/"sys/firmware/devicetree/base"
            def device(bus, driver, node, owner):
                dev = root/"devices"/node[1:]
                dev.mkdir(parents=True, exist_ok=True)
                if (dev/"driver").exists():
                    return dev
                folder = root/"sys/bus"/bus/"drivers"/driver
                folder.mkdir(parents=True, exist_ok=True)
                if owner != "-" and not (folder/"module").exists():
                    module = root/"sys/module"/owner
                    module.mkdir(parents=True, exist_ok=True)
                    (folder/"module").symlink_to(module)
                (base/node[1:]).mkdir(parents=True, exist_ok=True)
                (folder/str(len(list(folder.iterdir())))).symlink_to(dev)
                (dev/"of_node").symlink_to(base/node[1:])
                (dev/"driver").symlink_to(folder)
                return dev

            def check(stage, count, actions=""):
                res = subprocess.run(["./check"], cwd=root, text=True, capture_output=True)
                self.assertEqual(res.returncode, stage, res.stderr)
                self.assertEqual(res.stderr.strip(), actions)
                self.assertEqual(res.stdout.splitlines(), ["/lib/modules/"+n+".ko" for n in self.names[:count]])

            check(1, 34)
            for node, driver, owner in pre.LINKS.values():
                device("platform", driver, node, owner)
            supplies = set(rails(audit).values())
            supplies.update((node, pre.LINKS[k][0], "rpmh_regulator") for k, node in pre.RAILS.items())
            for i, (node, parent, owner) in enumerate(sorted(supplies)):
                dev = device("platform", DRIVERS[owner], parent, owner)
                reg = root/"sys/class/regulator"/str(i)
                reg.mkdir(parents=True)
                (base/node[1:]).mkdir(parents=True, exist_ok=True)
                (reg/"of_node").symlink_to(base/node[1:])
                (reg/"device").symlink_to(dev)
                (reg/"subsystem").symlink_to(reg.parent)
            check(2, 81)
            for k, driver in (("loader","adsp-loader"), ("channel","pmic_glink_rpmsg"), ("adsp","qcom_q6v5_pas")):
                owner, node, bus = CHANNEL[k]
                parent = device(bus, driver, node, owner)
            proc = root/"sys/class/remoteproc/remoteproc7"
            proc.mkdir(parents=True)
            (proc/"device").symlink_to(parent)
            (proc/"subsystem").symlink_to(proc.parent)
            (proc/"state").write_text("running\n")
            (proc/"firmware").write_text("adsp.mdt\n")
            check(2, 81)
            reverse = parent/"remoteproc"/proc.name
            reverse.parent.mkdir()
            reverse.symlink_to(proc)
            check(3, 81)
            for bus, driver, node, owner in targets().values():
                device(bus, driver, node, owner)
            check(7, 81)
            port = root/"sys/class/typec/port7"
            port.mkdir(parents=True)
            (port/"subsystem").symlink_to(port.parent)
            (port/"device").symlink_to(parent)
            check(7, 81)
            (port/"device").unlink()
            ucsi = root/"devices"/CHANNEL["ucsi"][1][1:]
            (port/"device").symlink_to(ucsi)
            port.rename(root/"waiting")
            check(7, 91)  # no role switch ever creates a port
            (root/"late").touch()
            check(5, 91)  # creation only after dwc3-msm insertion
            (root/"late").unlink()
            (port.parent/"port7-partner").mkdir()
            check(5, 91)
            other = port.parent/"port1"
            other.symlink_to(port)
            check(7, 81)
            other.unlink()
            (root/"unplug").touch()
            check(7, 89)
            (root/"unplug").unlink()
            (port/"device").symlink_to(ucsi)
            for attr, wrong in (("state", "offline\n"), ("firmware", "unknown\n")):
                original = (proc/attr).read_text()
                (proc/attr).write_text(wrong)
                check(2, 81)
                (proc/attr).write_text(original)
            duplicate = proc.parent/"remoteproc8"
            duplicate.symlink_to(proc)
            check(2, 81)
            duplicate.unlink()
            session = root/"session"
            session.touch()
            check(6, 81)  # already running, do not take a second reference
            (proc/"state").write_text("offline\n")
            channel = root/"sys/bus/rpmsg/drivers/pmic_glink_rpmsg"
            (root/"channel").symlink_to(channel)
            # Move the device link out until the start callback.
            link = next(x for x in channel.iterdir() if x.name != "module")
            link.rename(root/"pending")
            check(8, 81)  # stale Type-C device survived removal of the channel
            port.rename(root/"detached")
            for flag, count, actions in (("bad", 0, ""), ("changed", 81, ""), ("timeout", 81, "start")):
                (root/flag).touch()
                check(6, count, actions)
                (root/flag).unlink()
            check(2, 81, "start stop")
            (root/"appear").touch()
            check(5, 91, "start stop")
            self.assertEqual((proc/"state").read_text(), "offline\n")
            session.unlink()
            (root/"detached").rename(port)
            (root/"pending").rename(link)
            (proc/"state").write_text("running\n")
            for flag, stage in (("delayed", 5), ("never", 4), ("drop", 7)):
                (root/flag).touch()
                check(stage, 91)
                (root/flag).unlink()
            (port/"device").symlink_to(ucsi)
            for flag, stage, count in (("busy",4,91), ("fail",0,90), ("lost",2,89)):
                (root/flag).touch()
                check(stage, count)
                (root/flag).unlink()
