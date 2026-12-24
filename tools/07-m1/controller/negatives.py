"""Negative cases on real copies, always inside the offline test container."""
import json
from pathlib import Path
import unittest

from tree import Tree
from usb2 import board, capped, UCSI, SWITCH
from profile import simulate, topology


class Profiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(Path('/board/usb-lab.json').read_text())
        cls.tree = Tree('/input/base2.dtb')
        cls.tree.apply(Tree('/input/board3.dtbo'))
        cls.buf = bytes(cls.tree.buf)

    def setUp(self):
        self.tree.buf.raw = self.buf

    def test_disabled_role_provider(self):
        self.tree.disable(UCSI)
        self.assertRaisesRegex(ValueError, 'disabled provider', board, self.tree, topology(self.tree, self.spec))

    def test_shared_rail_disabled(self):
        paths = topology(self.tree, self.spec)
        supply, = self.tree.resolve(paths[SWITCH], 'vdd-usb-cp-supply', 1)
        self.tree.disable(supply)
        self.assertRaisesRegex(ValueError, 'disabled provider', board, self.tree, paths)

    def test_speed_cap_alone_is_not_peripheral(self):
        paths = topology(self.tree, self.spec)
        self.assertRaisesRegex(ValueError, 'profile mismatch', capped, self.tree, self.spec, paths)

    def test_usb2_storage_must_stay_off(self):
        paths = topology(self.tree, self.spec)
        self.tree.peripheral(self.spec['core'])
        self.assertRaisesRegex(ValueError, 'storage active', capped, self.tree, self.spec, paths)

    def test_missing_phy(self):
        self.tree.disable('/soc/hsphy@88e3000')
        self.assertRaisesRegex(ValueError, 'disabled', topology, self.tree, self.spec)

    def test_wrong_match(self):
        spec = self.spec | {'compatible': self.spec['compatible'] | {'dwc3_msm': 'invalid'}}
        self.assertRaisesRegex(ValueError, 'dwc3_msm', topology, self.tree, spec)

    def test_active_storage(self):
        spec = self.spec | {'disable_in_memory': {}}
        self.assertRaisesRegex(ValueError, 'extra controller', simulate, self.tree, spec)

    def test_wrong_role(self):
        self.tree.peripheral(self.spec['core'])
        self.assertRaisesRegex(ValueError, 'unexpected role', simulate, self.tree, self.spec)


if __name__ == '__main__':
    unittest.main()
