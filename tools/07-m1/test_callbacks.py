"""Synthetic IRQs and control flow only. No vendor execution."""
import json
from pathlib import Path
import unittest

from controller.callbacks import locked_calls, replay_irq


def record(name):
    path = Path(__file__).resolve().parents[2] / 'docs/07-m1' / ('controller-' + name + '.json')
    return json.loads(path.read_text())


class CallbackTests(unittest.TestCase):
    def test_irq_bits_are_independent(self):
        report = record('observe')['adc']['spmi']['effects']['callbacks']
        for done in (0, 1, 2, 255):
            for thermal in (0, 1, 256, 65535):
                for fault in (0, 1, 127, 128, 255):
                    events = replay_irq(done, thermal, fault)
                    self.assertEqual(('complete',) in events, bool(done & 1))
                    self.assertEqual(('queue',) in events, bool(thermal))
                    self.assertEqual([e[1] for e in events if e[0] == 'read'], report['irq_reads'])
                    self.assertEqual([list(e[1:]) for e in events if e[0] == 'write'],
                                     report['fault_writes'] if fault & 128 else [])
        self.assertFalse(report['original_window_restored_verified'])
        self.assertFalse(report['completion_identity_verified'])

    def test_failure_does_not_retract_completion(self):
        events = [('read', 0x4a), ('complete',), ('read', 0x48), ('queue',), ('read', 0x46),
                  ('write', 0x4e, 1), ('write', 0x50, 0), ('write', 0xe5, 1)]
        for index, event in enumerate(events):
            if event[0] in ('read', 'write'):
                self.assertEqual(replay_irq(1, 256, 128, event[1]), events[:index+1])
        self.assertEqual(replay_irq(1, 256, 128), events)

    def test_invalid_irq(self):
        for args in ((True, 0, 0), (-1, 0, 0), (0, 65536, 0), (0, 0, 256), (1, 0, 0, 0x50)):
            self.assertRaises(ValueError, replay_irq, *args)

    def test_lock_paths(self):
        call = 'bl 120 <query>'
        arg = 'add x0, x21, #0x60'
        graph = {0: 'cbz w0, 18 <exit>', 4: arg, 8: 'bl 0 <mutex_lock>', 12: call,
                 16: arg, 20: 'bl 0 <mutex_unlock>', 24: 'ret'}
        self.assertEqual(locked_calls(graph, [call]), 1)
        for change in ({0: 'cbz w0, c <query>'}, {0: 'cbz w0, 8 <lock>'},
                       {4: 'add x0, x21, #0x18'}, {16: 'ret'}, {8: 'br x8'},
                       {0: 'b 18 <exit>'}, {0: 'b 20 <outside>'}):
            self.assertRaises(ValueError, locked_calls, graph | change, [call])

    def test_board_and_module_paths(self):
        status = record('observe')['status']
        callbacks = status['callbacks']
        mode = callbacks['virtual_mode']
        self.assertEqual(mode['guarded_getters'], status['call_sites'])
        self.assertEqual(mode['guarded_setters'], 9)
        self.assertFalse(mode['runtime_binding_verified'])
        self.assertNotEqual(callbacks['status_mutex'], callbacks['switch_and_sdam_mutex'])
        self.assertFalse(callbacks['atomic_snapshot_verified'])
        board = record('trees')['topology']['wired_paths']
        self.assertEqual(board['virtual_switch_nodes'], [])
        self.assertTrue(board['ufcs_switch'].endswith('/oplus,adsp_dpdm_switch'))
        self.assertTrue(callbacks['adsp_setter_calls_battery_write'])
        self.assertEqual(board['policy_max_ma'], {'pd': [2000], 'qc': [2000]})
        self.assertFalse(board['effective_limit_verified'])
