"""Replay simulated callbacks against the pinned board evidence."""
import json
from pathlib import Path
import unittest

from controller.charge import check_sequence, function_body, reset_checks
from controller.link import CurrentLimit, Isolation, Link, Route, SwitchSample

RECORD = Path(__file__).resolve().parents[2] / 'docs/07-m1'


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.board = json.loads((RECORD / 'controller-trees.json').read_text())['topology']['usb2']
        self.link = Link.from_board(self.board)
        self.good = {k: lo for k, (lo, _) in self.link.limits.items()}
        self.good.update(ucsi='sink-peripheral', protection=True, domain=True,
                         current_limit=CurrentLimit('simulated-input-limiter', 50000, 20000, 20000),
                         readback=SwitchSample(Route.OPEN, 'simulated-route-sensor', True))
        self.connected = SwitchSample(Route.USB2, 'simulated-route-sensor', True)

    def verify_disconnect(self):
        epoch = self.link.generation
        for step in (Isolation.DISCONNECT_GADGET, Isolation.DRAIN_CALLBACKS, Isolation.REQUEST_OPEN):
            self.assertIs(self.link.isolation, step)
            self.link.finish_step(epoch, step, True)
        self.assertIs(self.link.isolation, Isolation.VERIFY_OPEN)
        self.link.finish_step(epoch, Isolation.VERIFY_OPEN, self.good['readback'])
        self.assertIs(self.link.isolation, Isolation.IDLE)

    def attach(self, omit=None):
        if self.link.isolation is not Isolation.IDLE:
            self.verify_disconnect()
        self.link.vbus(False)
        epoch = self.link.vbus(True)
        for name, value in self.good.items():
            if name != omit:
                self.link.notify(epoch, name, value)
        return epoch

    def test_active_failure_blocks_data_before_disconnect_ack(self):
        old = self.attach()
        self.link.notify(old, 'switch_ack', True)
        self.link.notify(old, 'readback', self.connected)
        self.assertTrue(self.link.data_enabled)
        self.link.notify(old, 'readback', None)
        self.assertFalse(self.link.data_enabled)
        self.assertEqual(self.link.isolation, Isolation.DISCONNECT_GADGET)
        self.link.finish_step(old, Isolation.DISCONNECT_GADGET, True)
        self.link.notify(old, 'readback', self.connected)
        self.link.vbus(False)
        self.link.vbus(True)
        self.assertFalse(self.link.attached)
        self.verify_disconnect()
        self.link.vbus(True)
        self.assertFalse(self.link.attached)
        self.assertNotEqual(self.attach(), old)
        self.assertFalse(self.link.data_enabled)
        self.assertEqual(self.link.route, Route.PENDING)

    def test_failure_or_timeout_at_each_teardown_step(self):
        steps = [Isolation.DISCONNECT_GADGET, Isolation.DRAIN_CALLBACKS,
                 Isolation.REQUEST_OPEN, Isolation.VERIFY_OPEN]
        for index, step in enumerate(steps):
            for bad in (False, None, 1, -22, self.connected, SwitchSample(Route.OPEN, 'cache', True),
                        SwitchSample(Route.OPEN, 'simulated-route-sensor', False)):
                with self.subTest(step=step, result=bad):
                    self.link = Link.from_board(self.board)
                    old = self.attach()
                    self.link.notify(old, 'switch_ack', False)
                    ticket = self.link.generation
                    for previous in steps[:index]:
                        self.link.finish_step(ticket, previous, True)
                    self.link.finish_step(ticket, step, bad)
                    self.link.finish_step(ticket, step, True)
                    self.link.finish_step(ticket, Isolation.VERIFY_OPEN, self.good['readback'])
                    self.link.vbus(False)
                    self.link.vbus(True)
                    self.assertIs(self.link.isolation, Isolation.QUARANTINED)
                    self.assertFalse(self.link.data_enabled or self.link.attached or self.link.armed)

    def test_out_of_order_or_duplicate_disconnect_ack(self):
        for early in (True, False):
            self.link = Link.from_board(self.board)
            epoch = self.attach()
            self.link.notify(epoch, 'timeout', True)
            ticket = self.link.generation
            if early:
                self.link.finish_step(ticket, Isolation.VERIFY_OPEN, self.good['readback'])
            else:
                self.link.finish_step(ticket, Isolation.DISCONNECT_GADGET, True)
                self.link.finish_step(ticket, Isolation.DISCONNECT_GADGET, True)
            self.assertIs(self.link.isolation, Isolation.QUARANTINED)

    def test_vbus_bounce_and_late_ack(self):
        epoch = self.attach()
        self.assertEqual(self.link.route, Route.PENDING)
        self.link.vbus(False)
        self.assertEqual(self.link.route, Route.OPEN)
        self.verify_disconnect()
        self.link.vbus(False)
        new = self.link.vbus(True)
        for name, value in reversed(self.good.items()):
            self.link.notify(new, name, value)
        self.link.notify(epoch, 'switch_ack', True)
        self.assertEqual(self.link.route, Route.PENDING)
        self.link.notify(new, 'switch_ack', True)
        self.assertEqual(self.link.route, Route.VERIFYING)
        self.link.notify(epoch, 'readback', self.connected)
        self.assertEqual(self.link.route, Route.VERIFYING)
        self.link.notify(new, 'readback', self.connected)
        self.assertEqual(self.link.route, Route.USB2)
        self.link.vbus(False)
        self.assertEqual(self.link.route, Route.OPEN)

    def test_recovery_after_ucsi_loss_requires_fresh_attach(self):
        epoch = self.attach()
        self.link.notify(epoch, 'ucsi', None)
        self.link.vbus(True)
        self.assertFalse(self.link.attached)
        new = self.attach()
        self.link.notify(epoch, 'switch_ack', True)
        self.assertEqual(self.link.route, Route.PENDING)
        self.link.notify(new, 'switch_ack', True)
        self.assertEqual(self.link.route, Route.VERIFYING)
        self.link.notify(epoch, 'readback', self.connected)
        self.assertEqual(self.link.route, Route.VERIFYING)
        self.link.notify(new, 'readback', self.connected)
        self.assertEqual(self.link.route, Route.USB2)

    def test_missing_input(self):
        for name in self.good:
            with self.subTest(missing=name):
                epoch = self.attach(omit=name)
                self.assertEqual(self.link.route, Route.OPEN)
                self.link.notify(epoch, 'switch_ack', True)
                self.assertEqual(self.link.route, Route.OPEN)

    def test_ucsi_loss_and_faults(self):
        faults = [('ucsi', None), ('ucsi', 'source-host'), ('ucsi', 'audio'),
                  ('protection', False), ('domain', False), ('current_limit', None),
                  ('fast_charge', True), ('timeout', True), ('switch_ack', False)]
        for name, (lo, hi) in self.link.limits.items():
            faults.extend((name, value) for value in (lo - 1, hi + 1, None))
        for phase in (Route.PENDING, Route.VERIFYING, Route.USB2):
            for event, value in faults:
                with self.subTest(phase=phase, event=event, value=value):
                    epoch = self.attach()
                    if phase != Route.PENDING:
                        self.link.notify(epoch, 'switch_ack', True)
                    if phase == Route.USB2:
                        self.link.notify(epoch, 'readback', self.connected)
                    self.assertEqual(self.link.route, phase)
                    self.link.notify(epoch, event, value)
                    self.assertEqual(self.link.route, Route.OPEN)
                    self.assertFalse(self.link.attached)
                    self.link.vbus(True)
                    for name, sample in self.good.items():
                        self.link.notify(epoch, name, sample)
                    self.link.notify(epoch, 'switch_ack', True)
                    self.assertEqual(self.link.route, Route.OPEN)

    def test_unknown_vbus_and_cold_start(self):
        self.link.vbus(True)
        self.assertFalse(self.link.attached)
        self.attach()
        self.link.vbus(None)
        self.assertEqual(self.link.route, Route.OPEN)
        self.assertFalse(self.link.armed)

    def test_untrusted_limit_sources_and_mismatches(self):
        invalid = [True, CurrentLimit('phy_generic', 100000, 100000, 100000),
                   CurrentLimit('vendor-vote', 100, 10, 10),
                   CurrentLimit('simulated-input-limiter', 10, 11, 11),
                   CurrentLimit('simulated-input-limiter', 10, 5, 6),
                   CurrentLimit('simulated-input-limiter', 10, 0, 0),
                   CurrentLimit('simulated-input-limiter', 10, True, 1)]
        for sample in invalid:
            with self.subTest(sample=sample):
                epoch = self.attach(omit='current_limit')
                self.link.notify(epoch, 'current_limit', sample)
                self.assertFalse(self.link.attached)

    def test_limit_revoked_during_transfer(self):
        epoch = self.attach()
        self.link.notify(epoch, 'switch_ack', True)
        self.link.notify(epoch, 'readback', self.connected)
        self.assertEqual(self.link.route, Route.USB2)
        reduced = CurrentLimit('simulated-input-limiter', 10000, 20000, 20000)
        self.link.notify(epoch, 'current_limit', reduced)
        self.assertEqual(self.link.route, Route.OPEN)
        self.link.notify(epoch, 'current_limit', self.good['current_limit'])
        self.assertFalse(self.link.attached)

    def test_faulty_or_cached_readback(self):
        for sample in (None, 0, True, self.good['readback'],
                       SwitchSample(Route.USB2, 'cached', True),
                       SwitchSample(Route.USB2, 'simulated-route-sensor', False)):
            for active in (False, True):
                with self.subTest(sample=sample, active=active):
                    epoch = self.attach()
                    self.link.notify(epoch, 'switch_ack', True)
                    if active:
                        self.link.notify(epoch, 'readback', self.connected)
                    self.link.notify(epoch, 'readback', sample)
                    self.assertEqual(self.link.route, Route.OPEN)
                    self.assertFalse(self.link.attached)

    def test_no_assumed_default_or_early_success(self):
        for omit in ('readback', None):
            epoch = self.attach(omit)
            self.link.notify(epoch, 'readback', self.connected)
            self.assertFalse(self.link.attached)

    def test_reset_branch_evidence(self):
        body = ('CALL26 regmap_read 4874: 35001480 cbnz w0, 4b04 ' * 11 +
                'CALL26 regmap_update_bits_base ' * 3 + 'CALL26 regmap_read ' +
                '4b04: 2a1f03f3 mov w19, wzr 4b3c: 2a1303e0 mov w0, w19 ')
        self.assertEqual(reset_checks(body)['error_branches_to_zero'], 11)
        for field in ('cbnz', 'wzr', 'regmap_update_bits_base'):
            self.assertRaises(ValueError, reset_checks, body.replace(field, 'unknown', 1))

    def test_shared_supply_missing(self):
        del self.board['supplies']['wcd_usbss_i2c/vdd-usb-cp-supply']
        self.assertRaises(ValueError, Link.from_board, self.board)

    def test_evidence_requires_order_and_unique_owner(self):
        block = '0001 <worker>:\n  1: lookup\n  2: set\n\n'
        body = function_body(block, 'worker')
        check_sequence(body, 'lookup', 'set')
        self.assertRaises(ValueError, check_sequence, body, 'set', 'lookup')
        self.assertRaises(ValueError, function_body, block + block, 'worker')

    def test_function_index_tracks_listing_and_exact_name(self):
        first = '0001 <work>:\n  1: start\n\n0002 <work.isra.0>:\n  2: other\n\n'
        second = first.replace('start', 'stop')
        self.assertEqual(function_body(first, 'work'), '1: start')
        self.assertEqual(function_body(first, 'work.isra.0'), '2: other')
        self.assertRaises(ValueError, function_body, first, 'workXisraX0')
        self.assertEqual(function_body(second, 'work'), '1: stop')
        self.assertEqual(function_body(first, 'work'), '1: start')
