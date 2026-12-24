import json
from pathlib import Path
import unittest

from controller.charge import (closure, extract_edges, imports_and_exports, pointer_table,
                               providers, work_evidence)


class ChargeTests(unittest.TestCase):
    def test_only_required_links(self):
        nodes = {'wrapper': imports_and_exports(' U switch_call\n w helper\n'),
                 'switch': imports_and_exports('0 r __ksymtab_switch_call\n U charge_register'),
                 'charger': imports_and_exports('0 r __ksymtab_charge_register'),
                 'firmware': imports_and_exports('0 r __ksymtab_helper')}
        graph = providers(nodes)
        self.assertEqual(closure(graph, {'wrapper'}), {'wrapper', 'switch', 'charger'})
        self.assertEqual(graph['switch']['charger'], {'charge_register'})
        self.assertRaises(ValueError, providers, nodes | {'second_switch': nodes['switch']})

    def test_incomplete_or_cyclic_graph(self):
        self.assertRaises(ValueError, closure, {'a': {'b'}}, {'a'})
        self.assertEqual(closure({'a': {'b'}, 'b': {'a'}}, {'a'}), {'a', 'b'})

    def test_distinguish_address_from_call(self):
        direct, refs, indirect = extract_edges("""00000004 <init_module>:
  10: 94000004 bl 20 <start>
  14: R_AARCH64_ADD_ABS_LO12_NC .text+0x123
  18: d63f0100 blr x8
  1c: R_AARCH64_CALL26 queue_work_on""")
        self.assertEqual(direct['init_module'], {'start', 'queue_work_on'})
        self.assertEqual(refs['init_module'], {'.text+0x123'})
        self.assertEqual(indirect, {'init_module'})

    def test_pointer_sections(self):
        data = """Relocation section '.rela.data' at offset 0:
00000010 00000000 R_AARCH64_ABS64 00000000 .text + 40
Relocation section '.rela.oplus_chg_module.data' at offset 0:
00000010 00000000 R_AARCH64_ABS64 00000000 .init.text + 10"""
        self.assertEqual(pointer_table(data)[('.data', 16)], ('.text', 64))
        self.assertRaises(ValueError, pointer_table, data + '\n' + data)

    def test_callback_identity(self):
        sample = """00000001 <oplus_mms_wired_init_work>:
  1: R_AARCH64_ADD_ABS_LO12_NC .text+0x10

00000010 <oplus_wired_subscribe_comm_topic>:
  2: R_AARCH64_ADD_ABS_LO12_NC .text+0x20
  3: R_AARCH64_CALL26\toplus_mms_subscribe

00000020 <oplus_wired_comm_subs_callback>:
  4: add x2, x19, #0x80
  5: R_AARCH64_CALL26\tqueue_work_on

00000030 <oplus_mms_wired_probe>:
  6: R_AARCH64_ADD_ABS_LO12_NC .text+0x40
  7: str x8, [x19, #152]

00000050 <oplus_wired_comm_subs_callback>:
  8: R_AARCH64_CALL26\tqueue_work_on
"""
        self.assertFalse(work_evidence(sample, 64)['event_observed'])
        for original, replacement in [('0x20', '0x50'), ('#152', '#160'), ('0x10', '0x11')]:
            self.assertRaises(ValueError, work_evidence, sample.replace(original, replacement), 64)

    def test_no_candidate_passes(self):
        path = Path(__file__).resolve().parents[2] / 'docs/07-m1/controller-charge.json'
        report = json.loads(path.read_text())
        self.assertFalse(report['persistent_write_free_verified'])
        self.assertFalse(report['charger']['runtime_dispatch_verified'])
        self.assertEqual(set(report['cases']), {'wrapper_only', 'usb2_model', 'usb3_model'})
        for case in report['cases'].values():
            self.assertFalse(case['load_permitted'])
            self.assertTrue(case['charger_required'])
            self.assertEqual(case['declared_only'], ['oplus_bsp_fw_update'])
        self.assertEqual(report['charger']['direct_calls']['oplus_chg_vb_backup_soc'],
                         ['nvmem_cell_write'])
