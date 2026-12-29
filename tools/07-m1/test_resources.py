# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import unittest

from target.resources import decode, enabled, ordered, owner
from target.phy import SUPPLIERS


class Board:
    def node(self, path):
        return path

    def status(self, path):
        return ["disabled"] if path == "/soc/off" else ["ok"]

    def strings(self, path, key):
        return ["regulator"] if path == "/soc/bus" else ["rail"]


class Resources(unittest.TestCase):
    def test_mixed_widths_and_shared_clock(self):
        refs = decode([1, 27, 2, 1, 4], lambda n: ("clock", int(n == 1)))
        self.assertEqual([r[0]["args"] for r in refs], [[27], [], [4]])

    def test_interconnect_endpoints(self):
        provider = lambda n: (str(n), 1)
        link, = decode([89, 54, 65, 512], provider, True)
        self.assertEqual(link, [{"path": "89", "args": [54]}, {"path": "65", "args": [512]}])
        for bad in ([], [89], [89, 54], [89, 54, 65], [0, 0, 65, 512], [0xffffffff, 54, 65, 512]):
            with self.assertRaises(ValueError):
                decode(bad, provider, True)

    def test_disabled_parent(self):
        with self.assertRaises(ValueError):
            enabled(Board(), "/soc/off/child")

    def test_alias_and_parent_evidence(self):
        aliases = {"regulator": {"rpmh"}}
        match = owner(Board(), "/soc/bus/rail", aliases, {})
        self.assertTrue(match["ancestor"])
        self.assertEqual(match["node"], "/soc/bus")
        direct = owner(Board(), "/soc/bus/rail", aliases, {"rail": "hint"})
        self.assertFalse(direct["ancestor"])
        self.assertEqual(direct["evidence"], "module_string")
        with self.assertRaises(ValueError):
            owner(Board(), "/soc/bus", {"regulator": {"a", "b"}}, {})

    def test_order(self):
        graph = ["bus.ko: dma.ko", "dma.ko: core.ko", "core.ko:"]
        self.assertEqual(ordered(graph, {"bus", "dma"}, {"core"}), ["dma", "bus"])
        for edges in (graph, ["bus.ko: dma.ko", "dma.ko: bus.ko"]):
            with self.assertRaises(ValueError):
                ordered(edges, {"bus", "dma"}, set())

    def test_recorded_board(self):
        record = Path(__file__).resolve().parents[2] / "docs/07-m1/usb-resources.json"
        data = json.loads(record.read_text())
        self.assertEqual(data["symbol_order_after_usb"], [s.replace("-", "_") for s in SUPPLIERS])
        self.assertEqual(set(data["outside_normal"]) & set(data["symbol_order_after_usb"]),
                         {"msm_gpi", "i2c_msm_geni"})
        self.assertEqual(data["version_checks"]["modules"], 72)
        self.assertEqual(data["version_checks"]["errors"], {})
        self.assertFalse(data["hardware_binding_verified"])
