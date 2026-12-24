"""Read pinned evidence and inject host-only lifecycle events."""
from dataclasses import replace
import json
from pathlib import Path
import unittest

from controller.lifecycle import replay_reactivation, replay_ring, replay_tracking
from controller.link import Isolation, Link
from controller.usb_service import UsbService
from controller.waffle_hal import WaffleHal, exercise
from test_protection import record


class LifecycleTests(unittest.TestCase):
    def test_stale_marks_only_matching_prefix(self):
        events = [(0, 0x31), (1, 0x35), (0, 0x36)]
        late = [(0, 0x31)]
        self.assertEqual(replay_ring(0, events, late, reset_ok=True),
                         [(0, 255), (1, 0x35), (0, 255)] + late)
        self.assertEqual(replay_ring(0, events, late, reset_ok=False), events + late)

    def test_pending_across_unmask(self):
        for enabled in [None, 0, 4]:
            for delivered in [True, False]:
                for eoc in [0, 1, 2, 3]:
                    result = replay_reactivation(2, enabled, eoc, delivered=delivered)
                    self.assertEqual(result['pair'] is None, enabled == 4)
                    self.assertEqual(result['completion'], delivered and eoc in (1, 3))
                    self.assertFalse(result['fresh_verified'])

    def test_queue_without_execution(self):
        self.assertIsNone(replay_tracking(12, None, allocated=True, slot6=0)['unlocker'])
        self.assertTrue(replay_tracking(12, None, allocated=False, slot6=0)['owner_matches'])
        with self.assertRaises(ValueError):
            replay_tracking(12, 24, allocated=False, slot6=0)

    def test_lock_ownership_independent_of_mask(self):
        for worker in (12, 24):
            for mask in [0, 1 << 16, 1 << 17, 1 << 18]:
                result = replay_tracking(12, worker, allocated=True, slot6=mask)
                self.assertEqual(result['owner_matches'], worker == 12)
                self.assertEqual(result['mask_allows'], mask == 1 << 17)
        with self.assertRaises(ValueError):
            replay_tracking(12, 24, allocated=True, slot6=-1)


class WaffleTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[2]
        self.product = json.loads((root/'platform/oneplus12/waffle.json').read_text())
        self.trees, self.observe = record('trees'), record('observe')
        self.hal = WaffleHal(self.product, self.trees, self.observe)

    def test_real_profile_stays_quarantined(self):
        result = exercise(self.product, self.trees, self.observe)
        self.assertEqual(result, record('usb-service'))
        self.assertEqual(result['isolation'], 'QUARANTINED')
        self.assertFalse(result['driver_load_permitted'] or result['data_enabled'])
        self.assertEqual(len(result['missing']), 12)

    def test_wrong_identity_or_provider(self):
        for key in ('model', 'soc', 'vendor_device', 'product', 'device', 'abi'):
            with self.assertRaises(ValueError):
                WaffleHal({**self.product, key: 'other'}, self.trees, self.observe)
        self.trees['topology']['switch_bus']['dma_provider'] = '/soc/qcom,gpi-dma@800000'
        with self.assertRaises(ValueError):
            WaffleHal(self.product, self.trees, self.observe)

    def test_drain_requires_all_evidence_and_current_generation(self):
        proof = replace(self.hal.snapshot(), callbacks_drained=True, interrupt_clean=True,
                        worker_owner_verified=True, late_events_excluded=True,
                        irq_replay_excluded=True, reporting_work_drained=True)
        for key in ('callbacks_drained', 'interrupt_clean', 'worker_owner_verified',
                    'late_events_excluded', 'irq_replay_excluded', 'reporting_work_drained', None):
            for ok in (False, True):
                evidence = replace(proof, **{key: 1}) if key else proof
                class FakeHal:
                    def snapshot(self):
                        return evidence
                link = Link.from_board(self.trees['topology']['usb2'])
                service = UsbService(link, FakeHal())
                link.vbus(False)
                link.vbus(True)
                epoch = link.vbus(False)
                link.finish_step(epoch, Isolation.DISCONNECT_GADGET, True)
                service.finish_drain(epoch - 1, True)
                self.assertIs(link.isolation, Isolation.DRAIN_CALLBACKS)
                service.finish_drain(epoch, ok)
                expected = Isolation.REQUEST_OPEN if ok and not key else Isolation.QUARANTINED
                self.assertIs(link.isolation, expected)

    def test_input_names(self):
        names = self.observe['cache']['named_adc']
        for key in ('iin_monitor', 'iin_scale_factor', 'iin_sense_gain', 'input_current_sense',
                    'rsense_milliohm', 'rsns_microohm', 'shunt_micro_ohm', 'usb_in_imon', 'ibus_rsns'):
            self.assertEqual(names[key], [])
