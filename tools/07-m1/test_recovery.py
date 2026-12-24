"""Host-only checks for stale page selection and short transfers."""
import unittest

from controller.recovery import replay_read
from test_protection import record


class RecoveryTests(unittest.TestCase):
    def test_old_page_may_match(self):
        for page in range(5):
            result = replay_read(page, page*256+1, [], [2])
            self.assertTrue(result['parsed'] and result['select_skipped'])
            self.assertFalse(result['both_complete'] or result['release_allowed'])

    def test_page_error_stops_data_read(self):
        result = replay_read(0, 0x419, [-5, -110], [])
        self.assertEqual(result['status'], -110)
        self.assertFalse(result['parsed'])

    def test_short_read_branch(self):
        for select in ([1], [-5, 0]):
            for retry in (-110, 0, 1, 2):
                result = replay_read(None, 0x419, select, [-5, retry])
                self.assertEqual(result['status'], 0 if retry == 2 else retry)
                self.assertEqual(result['parsed'], retry in (0, 2))
                self.assertEqual(result['both_complete'], select == [1] and retry == 2)
                self.assertFalse(result['physical_open_verified'] or result['release_allowed'])

    def test_inconsistent_trace(self):
        for args in [(True, 1, [], [2]), (4, 0x4ec, [], [2]), (4, 0x419, [1], [2]),
                     (None, 0x419, [], [2]), (0, 0x419, [-5,-5], [2]), (0, 0x419, [1], [])]:
            self.assertRaises(ValueError, replay_read, *args)

    def test_report_boundaries(self):
        trace = record('observe')['recovery']
        self.assertTrue(trace['kernel']['nonzero_stops_read_modify_write'])
        self.assertFalse(trace['kernel']['zero_count_detected'])
        self.assertEqual(trace['reset']['surge_callers'], 2)
        self.assertFalse(trace['reset']['page_after_reset_verified'])
        policy = record('trees')['topology']['ufcs_impedance']
        self.assertEqual(policy['default_impedance_mohm'], 95)
        self.assertFalse(policy['shunt_verified'])
        channels = record('trees')['topology']['auxiliary_feedback']
        self.assertEqual(len(channels), 4)
        for label, item in channels.items():
            self.assertEqual(item['pre_scaling'], [] if 'ichg' in label else [1, 3])
            self.assertFalse(item['independent_usb_measurement_verified'])
