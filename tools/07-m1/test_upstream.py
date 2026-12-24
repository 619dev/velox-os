"""Host checks for the pinned SM8650 comparison, without device access."""
import json
from pathlib import Path
import unittest

from controller.upstream import compare

ROOT = Path(__file__).resolve().parents[2]


class UpstreamTests(unittest.TestCase):
    def setUp(self):
        self.ref = json.loads((ROOT / 'platform/oneplus12/upstream-usb.json').read_text())
        report = json.loads((ROOT / 'docs/07-m1/controller-trees.json').read_text())
        self.record = report['binding_comparison']
        self.vendor = self.record['vendor']

    def test_recorded_bindings(self):
        self.assertEqual(compare(self.vendor, self.ref), self.record)
        self.assertFalse(self.record['controller_match'])
        self.assertFalse(self.record['switch_match'])
        self.assertEqual(set(self.record['phy_binding_mismatches']), set(self.ref['phys']))

    def test_address_drift(self):
        for key in ('dwc3_msm', 'dwc3', *self.ref['phys']):
            with self.subTest(key=key):
                paths = dict(self.vendor['paths'], **{key: '/unknown@0'})
                self.assertRaises(ValueError, compare, dict(self.vendor, paths=paths), self.ref)

    def test_matching_names_cannot_prove_routing(self):
        self.vendor['dwc3_msm'] = self.ref['controller']
        self.vendor['wcd_usbss_i2c']['compatible'] = [self.ref['switch']['compatible']]
        for key, (_, name) in self.ref['phys'].items():
            self.vendor[key]['compatible'] = [name]
        result = compare(self.vendor, self.ref)
        self.assertTrue(result['controller_match'] and result['switch_match'])
        self.assertFalse(result['phy_binding_mismatches'])
        for key in ('direct_replacement_verified', 'board_routing_verified', 'independent_usb_verified'):
            self.assertFalse(result[key])
