"""Injected ring publication, ADC resend and reporting lifecycle on the host."""
from itertools import product
import json
from pathlib import Path
import unittest

from controller.publication import replay_batches, replay_pending, replay_upload
from controller.waffle_hal import WaffleHal
from test_protection import record


class PublicationTests(unittest.TestCase):
    def test_post_reset_publication(self):
        batches = [[0xff], [0x30, 0x31], [0x22, 0x35], [], [0x31]]
        self.assertEqual(replay_batches(batches, 3), [0x30, 0x31, 0x22, 0x35])
        self.assertEqual(replay_batches(batches, 4), [0x31])
        self.assertEqual(replay_batches([[], [0x30]], 3), [])

    def test_incomplete_or_unknown_events(self):
        for batches in ([], [[0xff]], [[0x80], []]):
            with self.assertRaises(ValueError):
                replay_batches(batches, 3)

    def test_irq_resend(self):
        for pending, busy, allowed, scheduled in product([True, False], repeat=4):
            result = replay_pending(pending=pending, replaying=busy, hierarchy_result=0,
                                    software_allowed=allowed, scheduled=scheduled)
            if busy or not pending:
                self.assertEqual(result['pending'], pending)
                self.assertEqual(result['replaying'], busy)
            elif not allowed:
                self.assertEqual(result['route'], 'rejected')
                self.assertFalse(result['replaying'])
            else:
                self.assertEqual(result['route'], 'coalesced' if scheduled else 'tasklet')
                self.assertTrue(result['replaying'])
                self.assertFalse(result['pending'])

    def test_hierarchy_suppresses_tasklet(self):
        result = replay_pending(pending=True, replaying=False, hierarchy_result=1,
                                software_allowed=True, scheduled=False)
        self.assertEqual(result, dict(route='hierarchy', pending=False, replaying=True))

    def test_shared_retry_budget(self):
        evidence = record('observe')['effects']['charging']['message']['cancellation']
        for final in (0, -5):
            result = replay_upload([-5]*3 + [final], timeout=bool(final), pending=False)
            self.assertEqual(result['waits'], [evidence['retry_ticks']]*evidence['initial_retries'])
            self.assertEqual(result['complete'], final == 0)
            self.assertIsNone(result['cancel_target'])
        with self.assertRaises(ValueError):
            replay_upload([-5]*5, timeout=True, pending=False)

    def test_cancellation_scope(self):
        message = record('observe')['effects']['charging']['message']
        for timeout, pending in product([False, True], repeat=2):
            result = replay_upload([-5], timeout=timeout, pending=pending)
            self.assertEqual(result['cancel_target'], 0x850 if timeout and pending else None)
            self.assertNotEqual(result['cancel_target'], message['queued_work_offset'])
            self.assertFalse(result['abnormal_work_drained'])

    def test_attribute_and_routing_changes_block_binding(self):
        product_file = Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json'
        device = json.loads(product_file.read_text())
        for target in ('attribute', 'cancellation', 'irq'):
            trees, observe = record('trees'), record('observe')
            message = observe['effects']['charging']['message']
            if target == 'attribute':
                message['attribute']['declared_mode'] = '0666'
            elif target == 'cancellation':
                message['cancellation']['timeout_target'] = message['queued_work_offset']
            else:
                trees['topology']['protection']['irq_specifiers'][0][-1] = 4
            with self.assertRaises(ValueError):
                WaffleHal(device, trees, observe)

    def test_declared_mode_does_not_prove_access(self):
        message = record('observe')['effects']['charging']['message']
        self.assertEqual(message['attribute']['declared_mode'], '0644')
        self.assertFalse(message['attribute']['effective_access_verified'])
        self.assertIn('reporting_access_verified', record('usb-service')['missing'])

    def test_additional_input_names(self):
        names = record('observe')['cache']['named_adc']
        for key in ('iin_adc_scale', 'ibus_adc_scale', 'iin_rsns', 'usb_ibus', 'rsns_milliohm',
                    'sense_res_uohm', 'shunt_res_mohm', 'shunt_res_uohm'):
            self.assertEqual(names[key], [])

    def test_raw_board_names(self):
        from controller.recovery import board_sense_names
        sample = (b'earsense,tx-rx-num\0pm8550b_iin_fb\0board,rsense-uohm\0'
                  b'pm8550b_iin_fb\0vendor,USB-in-scale\0earsense,shunt\0')
        self.assertEqual(board_sense_names(sample), {b'pm8550b_iin_fb', b'board,rsense-uohm',
                                                   b'vendor,USB-in-scale', b'earsense,shunt'})
