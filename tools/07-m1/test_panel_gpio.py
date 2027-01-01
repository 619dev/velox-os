# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock

from panel_key_links import LINKS, result
from rehearse import record
from target.panel_gpio import EXTRA, GPIO, KEY, PDC, PROVIDERS, check_links, route, sequence


class PanelGPIO(unittest.TestCase):
    def test_order(self):
        base = record("panel-suppliers")["load_order"]
        keys = sequence(base)
        self.assertEqual(keys[52:57], ["qcom_pdc", *EXTRA, "clk_qcom"])
        self.assertEqual([k for k in keys if k not in EXTRA], base)
        for bad in (keys, base[:-1], base[:22]+base[23:24]+base[22:23]+base[24:]):
            self.assertRaises(ValueError, sequence, bad)

    def test_phone_evidence(self):
        live = record("panel-key-links")
        check_links(live)
        for name in live["providers"]:
            wrong = dict(live["providers"], **{name: 0})
            self.assertRaises(ValueError, check_links, dict(live, providers=wrong))
        for name in ("volume_down_only", "device_matches", "gpio_events"):
            self.assertRaises(ValueError, check_links, dict(live, **{name: 2}))

    def test_route(self):
        t = Mock()
        t.node.side_effect = lambda x: x
        t.status.return_value = ["okay"]
        t.resolve.return_value = [GPIO+"/state"]
        t.prop.return_value = b""
        compat = {node: [value] for node, value, _ in PROVIDERS}
        compat[PDC] = ["qcom,pdc"]
        t.strings.side_effect = lambda node, key: ["gpio6"] if key == "pins" else compat[node]
        cells = {"interrupts-extended": [46, 1, 4], "linux,input-type": [1], "phandle": [99], "#gpio-cells": [2], "gpios": [99, 6, 1],
                 "linux,code": [114], "debounce-interval": [15]}
        t.cells.side_effect = lambda node, name: [46] if node == PDC else cells[name]
        paths = {k: compatible.encode()+b"\0" for _, compatible, k in PROVIDERS}
        config = "CONFIG_SPMI=y\nCONFIG_SPMI_MSM_PMIC_ARB=m\nCONFIG_MFD_SPMI_PMIC=m\nCONFIG_PINCTRL_QCOM_SPMI_PMIC=m"
        self.assertEqual(route(t, paths.get, config)["pin"], 6)
        t.node.assert_any_call(KEY+"/vol_up")
        self.assertRaises(ValueError, route, t, paths.get, config.splitlines()[0])
        cells["interrupts-extended"][0] = 1
        self.assertRaises(ValueError, route, t, paths.get, config)
        cells["interrupts-extended"][0] = 46
        for wrong in ([98, 6, 1], [99, 7, 1], [99, 6, 0]):
            cells["gpios"] = wrong
            self.assertRaises(ValueError, route, t, paths.get, config)
        cells["gpios"] = [99, 6, 1]
        t.resolve.return_value = ["/soc/tlmm/state"]
        self.assertRaises(ValueError, route, t, paths.get, config)

    def test_link_probe(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            script = LINKS.replace("/sys/", str(root)+"/")
            for node, _, name in PROVIDERS:
                mod = root/"module"/name
                drv = root/"bus/platform/drivers"/name
                dev = root/"devices"/name
                dt = root/"firmware/devicetree/base"/node[1:]
                for folder in (mod/"drivers", drv, dev, dt):
                    folder.mkdir(parents=True, exist_ok=True)
                (mod/"drivers/platform:test").symlink_to(drv)
                (drv/"module").symlink_to(mod)
                (drv/"binding").symlink_to(dev)
                (dev/"of_node").symlink_to(dt)
                (dev/"driver").symlink_to(drv)
                script += f"provider {name} {node}\n"

            def sample():
                return "1 1 1 1\n"+subprocess.check_output(["sh", "-c", script], text=True)
            raw = sample()
            self.assertTrue(result(raw)["route_matches"])
            self.assertFalse(result(raw.replace("1 1 1 1", "2 1 1 1"))["route_matches"])
            self.assertRaises(ValueError, result, raw+"secret")
            (drv/"module").unlink()
            self.assertFalse(result(sample())["route_matches"])
