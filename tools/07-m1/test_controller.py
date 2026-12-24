import json
from pathlib import Path
import unittest

from controller.modules import calls, path_to


ROOT = Path(__file__).resolve().parents[2]


class ControllerTests(unittest.TestCase):
    def test_dependency_path(self):
        graph = {'ctrl': {'switch'}, 'switch': {'ctrl', 'power'}, 'power': {'fw'}, 'fw': set()}
        self.assertEqual(path_to(graph, 'ctrl', 'fw'), ['ctrl', 'switch', 'power', 'fw'])
        self.assertEqual(path_to(graph, 'ctrl', 'unknown'), [])

    def test_calls_are_not_imports(self):
        text = """00000000 <init_module>:
  4: R_AARCH64_CALL26 __platform_driver_register
  8: R_AARCH64_ADR_PREL_PG_HI21 nvmem_cell_write
00000020 <backup>:
  24: R_AARCH64_JUMP26 nvmem_cell_write"""
        self.assertEqual(list(calls(text)), [('init_module', '__platform_driver_register'),
                                             ('backup', 'nvmem_cell_write')])

    def test_evidence_is_offline(self):
        record = ROOT / 'docs/07-m1'
        drivers = json.loads((record / 'controller-modules.json').read_text())
        trees = json.loads((record / 'controller-trees.json').read_text())
        spec = json.loads((ROOT / 'platform/oneplus12/usb-lab.json').read_text())
        self.assertFalse(drivers['load_permitted'])
        self.assertFalse(drivers['execution_observed'])
        self.assertFalse(trees['active_board_identified'])
        self.assertFalse(trees['hardware_isolation_verified'])
        self.assertEqual(trees['disabled'], sorted(spec['disable_in_memory']))
        self.assertEqual(len(trees['candidates']), 6)
        self.assertEqual(drivers['modules'], 53 + len(spec['additional_vendor_modules']))
        self.assertIn('nvmem_cell_write', drivers['selected_imports']['oplus_chg_v2'])
        self.assertIn('oplus_chg_vb_backup_soc',
                      drivers['selected_callers']['oplus_chg_v2']['nvmem_cell_write'])
        self.assertTrue(trees['topology']['role_switch_property'])
