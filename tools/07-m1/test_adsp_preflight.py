# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest

from adsp_suppliers import analyze, probe
from rehearse import record
from target.adsp_preflight import LINKS, RAILS, header, verify

SOURCE = """
#include "adsp_suppliers.h"
#include "suppliers.h"
int main(void) {
    return !adsp_suppliers_ready("sys/class/regulator", providers, sizeof providers/sizeof *providers,
                                 rails, sizeof rails/sizeof *rails);
}
"""


class Preflight(unittest.TestCase):
    def test_virtual(self):
        report = record("adsp-preflight")
        order = report["order"]
        self.assertEqual(len(set(order)), 34)
        self.assertLess(order.index("qcom-ipcc"), order.index("qcom_aoss"))
        self.assertLess(order.index("qcom_hwspinlock"), order.index("smem"))
        self.assertLess(order.index("qcom-ipcc"), order.index("smp2p"))
        self.assertFalse(set(order) & {"qcom_q6v5_pas", "adsp_loader_dlkm", "oplus_chg_v2", "dwc3-msm"})
        self.assertEqual(report["checks"], {k: list(v) for k, v in LINKS.items()})
        self.assertEqual(report["rails"], RAILS)
        self.assertEqual(report["qmp_reason"], "guest-shutdown")
        for field in ("native_boot_verified", "usb_verified", "physical_binding_verified", "adsp_started"):
            self.assertIs(report[field], False)
        rows = [f"PHY /lib/modules/{name}.ko errno=0" for name in order]
        rows += ["VXPRE missing "+name for name in LINKS] + ["VXPRE rails 0", "VXPRE stop"]
        text = "\n".join(rows)
        verify(text, order)
        for bad in (text.replace("errno=0", "errno=1"), text+"\nVXPRE unexpected hardware",
                    "Unknown symbol\n"+text, text.replace("VXPRE missing ipcc", "VXPRE unregistered ipcc")):
            self.assertRaises(ValueError, verify, bad, order)

    def test_counts(self):
        raw = "".join(k+"|1\n"+(k+"_rail|1\n" if k in RAILS else "") for k in LINKS)
        self.assertTrue(analyze(raw)["all_unique"])
        for row in raw.splitlines():
            for n in ("0", "2"):
                self.assertFalse(analyze(raw.replace(row, row[:-1]+n))["all_unique"])
        for bad in (raw+"more", raw[2:], raw.replace("ipcc", "pdc")):
            self.assertRaises(ValueError, analyze, bad)

    def test_bindings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            ram = Path(__file__).resolve().parents[2]/"platform/oneplus12/ram"
            manifest = header(record("adsp-preflight")["order"]).replace('"/sys/', '"sys/')
            (root/"suppliers.h").write_text(manifest)
            (root/"main.c").write_text(SOURCE)
            subprocess.run(["cc", "-I", ram, "main.c", "-o", "check"], cwd=root, check=True)
            base = root/"sys/firmware/devicetree/base"
            cls = root/"sys/class/regulator"
            links = []
            for key, (path, driver, owner) in LINKS.items():
                node = base/path[1:]
                node.mkdir(parents=True, exist_ok=True)
                dev = root/"devices"/key
                dev.mkdir(parents=True)
                folder = root/"sys/bus/platform/drivers"/driver
                folder.mkdir(parents=True, exist_ok=True)
                mod = root/"sys/module"/owner
                mod.mkdir(parents=True, exist_ok=True)
                if not (folder/"module").exists():
                    (folder/"module").symlink_to(mod)
                (dev/"of_node").symlink_to(node)
                (dev/"driver").symlink_to(folder)
                (folder/key).symlink_to(dev)
                links.append(folder/key)
                if key in RAILS:
                    reg = cls/("regulator."+key)
                    reg.mkdir(parents=True)
                    rail = base/RAILS[key][1:]
                    rail.mkdir()
                    (reg/"device").symlink_to(dev)
                    (reg/"subsystem").symlink_to(cls)
                    (reg/"of_node").symlink_to(rail)
                    links.append(reg/"of_node")

            def check(ok, shell=False):
                self.assertEqual(subprocess.run(["./check"], cwd=root).returncode, int(not ok))
                if shell:
                    output = subprocess.check_output(["sh", "-c", probe().replace("/sys/", str(root)+"/sys/")],
                                                     cwd=root, text=True)
                    self.assertEqual(analyze(output)["all_unique"], ok)
            check(True, True)
            for link in links:
                target = link.resolve()
                link.unlink()
                check(False)
                link.symlink_to(target)
            links[0].with_name("duplicate").symlink_to(links[0].resolve())
            check(False, True)
