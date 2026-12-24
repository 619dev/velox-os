"""Fault injection on the host only. No modules loaded or registers accessed."""
from itertools import product
import unittest

from controller.cleanup import replay_dma, replay_remove, replay_presence, replay_output
from test_protection import record


class CleanupTests(unittest.TestCase):
    def test_dma_status_selection(self):
        evidence = record('observe')['effects']['bus']['dma']
        self.assertEqual(evidence['init_mask'], 7)
        for selector, master, tx, rx in product((0, 1), repeat=4):
            result = replay_dma(selector, master, tx, rx)
            self.assertEqual(result['signal'], bool(tx or rx) if selector else bool(master))
            self.assertFalse(result['reset_verified'])

    def test_mask_bits_and_shared_flag(self):
        self.assertFalse(replay_dma(1, 0, 2, 4)['signal'])
        self.assertTrue(replay_dma(1, 0, 2, 4, pending=True)['signal'])
        with self.assertRaises(ValueError):
            replay_dma(1, -1, 0, 0)

    def test_adc_irq_requeue_window(self):
        self.assertTrue(record('observe')['effects']['thermal']['removal']['cancel_before_free_irq'])
        for phase in ('before_cancel', 'after_cancel', 'after_free'):
            self.assertEqual(replay_remove(phase)['possible_pending'], phase == 'after_cancel')

    def test_remove_continues_after_errors(self):
        failed = [(0, 0, 0x51), (0, 0, 0x50), (1, 7, 0xe5)]
        result = replay_remove('before_cancel', failed)
        self.assertEqual((len(result['attempts']), result['errors'], result['status']), (48, 3, 0))
        self.assertEqual(result['attempts'][-1], failed[-1])
        self.assertFalse(result['read_only'])

    def test_untouched_presence_output_reaches_threshold(self):
        trace = record('observe')['effects']['charging']['abnormal']
        count = 0
        for _ in range(trace['threshold']-1):
            result = replay_presence(count, True, -110, None)
            self.assertEqual(result['retry_ticks'], trace['check_delay_ticks'])
            count = result['count']
        result = replay_presence(count, True, -5, None)
        self.assertTrue(result['attempt_error_message'] and result['attempt_plugin_work'])
        self.assertEqual(result['count'], 0)
        self.assertFalse(result['physical_absence_verified'])

    def test_presence_recovers_or_guard_clears(self):
        for args in [(True, 0, True), (False, None, None)]:
            self.assertEqual(replay_presence(9, *args)['count'], 0)
        self.assertTrue(replay_presence(9, True, 0, False)['attempt_plugin_work'])
        with self.assertRaises(ValueError):
            replay_presence(9, True, 0, None)

    def test_completion_without_refresh(self):
        glink = record('charge')['charger']['glink']
        self.assertEqual(glink['battery_reply_sizes'], [24, 144])
        for event in ('skip', 'ack', 'string', 'other_property'):
            result = replay_output(True, 1, event)
            self.assertEqual(result['get_status'], 0)
            self.assertTrue(result['returned_bit'])
            self.assertFalse(result['updated'] or result['fresh_verified'])

    def test_output_polarity_and_no_identity(self):
        for suspend in (True, False):
            sent = int(not suspend)
            result = replay_output(suspend, 0, 'property24', sent)
            self.assertEqual(result['set_bit'], sent)
            self.assertEqual(result['returned_bit'], not suspend)
            self.assertTrue(result['updated'])
            self.assertFalse(result['fresh_verified'] or result['cutoff_verified'])
        self.assertTrue(replay_output(True, 0, 'property24', 2)['returned_bit'])
        self.assertIsNone(replay_output(False, 1, 'timeout')['returned_bit'])
        with self.assertRaises(ValueError):
            replay_output(False, 1, 'ack', 1)
