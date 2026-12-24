"""Offline callback and SPMI fault injections for the pinned OnePlus 12 modules."""
import struct
import unittest

from controller.async_paths import branches, replay_gsi, replay_type7, replay_wait, unmask_pair
from test_protection import record


class AsyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = record('observe')['effects']

    def test_combined_event_overwrites_first_error(self):
        bus = self.trace['bus']['concurrent']
        self.assertEqual(replay_gsi(-110, [0x3000]), [-110] + bus['event_12_then_13'])
        self.assertFalse(bus['callback_drain_verified'])
        with self.assertRaises(ValueError):
            replay_gsi(0, [0x400])

    def test_clear_and_late_rx(self):
        self.assertEqual(replay_gsi(-110, ['clear', 'null_rx']), [-110, 0, -22])
        self.assertEqual(replay_gsi(-110, ['null_rx', 'clear']), [-110, -22, 0])

    def test_poll_budget(self):
        recovery = self.trace['thermal']['mask']['recovery']
        self.assertEqual(replay_wait([0]*999 + [1]), 0)
        self.assertEqual(replay_wait([0]*1000 + [1]), recovery['timeout'])
        self.assertFalse(recovery['mask_recovery_verified'])
        with self.assertRaises(ValueError):
            replay_wait([2, 4, 8])

    def test_done_priority(self):
        self.assertEqual([replay_wait([0, n]) for n in (1, 3, 5, 9, 15)], [0, -5, -1, -5, -1])

    def test_unmask_after_read_failure(self):
        for bit in range(8):
            self.assertEqual(unmask_pair(bit, None), (20, bytes([1 << bit])*2))
            self.assertEqual(unmask_pair(bit, 0), unmask_pair(bit, None))
            self.assertIsNone(unmask_pair(bit, 255))

    def test_worker_gate_and_conditional_cancel(self):
        report = self.trace['charging']['message']['report']
        self.assertEqual(report['trigger'], [7, 100])
        self.assertEqual(report['olc_mask_offset'], 0x38d8 + 6*8)
        self.assertEqual(report['olc_bit'], 100 - 83)
        self.assertFalse(report['olc_delivery_verified'])
        for code, payload, ran, accepted in [(82,b'x',True,False), (83,b'x',True,True),
                (100,b'x',True,True), (101,b'x',True,False), (100,b'\0x',True,False),
                (100,b'x',False,False)]:
            for timeout, flag in [(True, True), (False, True), (True, False)]:
                result = replay_type7(code, payload, worker_ran=ran, timed_out=timeout, cancel_flag=flag)
                self.assertEqual(result['wait_ticks'], report['wait_ticks'] if accepted else None)
                self.assertEqual(result['cancel'], accepted and timeout and flag)
                self.assertFalse(result['delivered_verified'])

    def test_direct_branch_sign_extension(self):
        data = struct.pack('<4I', 0x94000002, 0x54000020, 0xd65f03c0, 0x17ffffff)
        self.assertEqual(list(branches(data, 8)), [0, 12])
        self.assertEqual(list(branches(data, 4)), [])

    def test_wired_query_scope(self):
        callers = self.trace['feedback']['output']['callers']
        self.assertEqual(callers['text_direct_branches'], 0)
        self.assertFalse(callers['indirect_call_excluded'])
        names = record('observe')['cache']['named_adc']
        self.assertEqual(names['oplus_wired_output_is_enable'], ['oplus_chg_v2'])
        for key in ('iin_adc_gain', 'ibus_adc_gain', 'input_shunt', 'input_rsense', 'isense_gain',
                    'isense_offset', 'shunt_res', 'rshunt_mohm', 'rsense_value', 'usbin_current_adc'):
            self.assertEqual(names[key], [])
