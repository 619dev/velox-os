# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from target.panel_smem import heap, SIZE, PROJECTS, check_route


class Route:
    def __init__(self):
        self.props = {
            "smem_region@81d00000": {"compatible": ["qcom,smem"], "no-map": b"",
                                     "reg": [0, 0x81d00000, 0, SIZE], "hwlocks": [21, 3]},
            "hwlock": {"compatible": ["qcom,tcsr-mutex"], "phandle": [21],
                       "#hwlock-cells": [1], "syscon": [22, 0, 4096]},
            "syscon@1f40000": {"compatible": ["syscon"], "phandle": [22], "reg": [0x1f40000, 0x20000]},
        }

    def node(self, path):
        return self.props[path.split("/")[-1]]

    def status(self, path):
        return self.node(path).get("status", ["okay"])

    @staticmethod
    def prop(node, name):
        return node.get(name)

    @staticmethod
    def cells(node, name):
        return node.get(name, [])

    strings = cells


class ProjectMemory(unittest.TestCase):
    def test_route(self):
        route = Route()
        check_route(route)
        for name, key, value in (("smem_region@81d00000", "hwlocks", [21, 2]),
                                 ("smem_region@81d00000", "no-map", None),
                                 ("hwlock", "syscon", [22, 0, 128]),
                                 ("hwlock", "phandle", [2]),
                                 ("syscon@1f40000", "status", ["disabled"]),
                                 ("syscon@1f40000", "reg", [0x1f40000, 0x1000])):
            route = Route()
            route.props[name][key] = value
            self.assertRaises(ValueError, check_route, route)

    def test_project_item(self):
        a, b = [heap(PROJECTS[k]) for k in ("project-match", "project-other")]
        self.assertEqual(len(a), 2 << 20)
        self.assertEqual(struct.unpack_from("<I", a, 92), (11 << 16,))
        allocated, start, size, aux = struct.unpack_from("<4I", a, 208+16*135)
        self.assertEqual((allocated, aux), (1, 0))
        self.assertGreaterEqual(start, 208+16*512)
        self.assertLessEqual(start+size, len(a)-4096)
        self.assertEqual(struct.unpack_from("<I", a, start+4), (22825,))
        self.assertEqual(struct.unpack_from("<I", b, start+4), (22824,))
        self.assertEqual(a[:start+4]+a[start+8:], b[:start+4]+b[start+8:])
        self.assertRaises(ValueError, heap, 0)

    def test_probe_order(self):
        from target.panel_split import project_result
        sample = """VXBOARD loaded /lib/modules/qnoc-pineapple.ko
get smem size=136, size of ocdt=136
KE Project:22825, Audio:0
get_project:22825, is_new_cdt:0
oplus project info loading finished
VXPANEL rails 0
VXPANEL missing suppliers 1f
VELOX07 waffle pid1 reject panel suppliers"""
        self.assertTrue(project_result(sample, "project-match")["supplier_check"])
        other = sample.replace("22825", "22824").replace("VXPANEL rails 0\nVXPANEL missing suppliers 1f\n", "").replace(
            "reject panel suppliers", "reject panel project")
        self.assertFalse(project_result(other, "project-other")["supplier_check"])
        for bad in (sample.replace("22825", "22824"), sample.replace("size=136", "size=4096"),
                    sample.replace("rails 0", "rails 8"), sample.replace("suppliers 1f", "suppliers 00"), sample+"\nVXBOARD loaded /panel.ko",
                    sample+"\nunable to acquire smem SMEM_PROJECT entry", sample+"\nKE Project:22825,"):
            self.assertRaises(ValueError, project_result, bad, "project-match")
        self.assertRaises(ValueError, project_result, other+"\nVXPANEL missing suppliers 1f", "project-other")

    def test_recorded_project_gate(self):
        from rehearse import record
        cases = record("panel-board")["cases"]
        for name, project in PROJECTS.items():
            case = cases[name]
            self.assertEqual(case["synthetic_project"], project)
            self.assertEqual(case["project_bytes"], 136)
            self.assertEqual(case["supplier_check"], project == 22825)
            self.assertEqual(case["outcome"], "reject panel suppliers" if project == 22825 else "reject panel project")
            self.assertEqual(case["loaded"], 64)
            self.assertFalse(case["display_committed"])
