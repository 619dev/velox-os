"""Synthetic failures only. No device, kernel, GPIO or regmap access."""
import json
import struct
from pathlib import Path
import unittest

from controller.link import CurrentLimit, Isolation, Link, Route, SwitchSample
from controller.protection import replay_disconnect, sense_names, transfer_result


def record(name):
    path = Path(__file__).resolve().parents[2] / 'docs/07-m1' / ('controller-' + name + '.json')
    return json.loads(path.read_text())


class ProtectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.board = record('trees')['topology']
        cls.trace = record('observe')['protection']

    def test_bus_retry_counts(self):
        for op, expected in [('read', 2), ('write', 1)]:
            self.assertTrue(transfer_result(op, [expected])['complete'])
            for first in [-110, -5, *range(expected)]:
                for last in [-110, -5, *range(expected+1)]:
                    result = transfer_result(op, [first, last])
                    self.assertEqual(result['complete'], last == expected)
                    self.assertEqual(result['callback_status'], 0 if last == expected else last)
                    self.assertFalse(result['physical_open_verified'])
            for invalid in ([], [True], [0], [expected, 0], [0, 0, 0], [-4096, 0], [0, expected+1]):
                self.assertRaises(ValueError, transfer_result, op, invalid)

    def test_zero_message_page_and_read(self):
        bus = self.trace['bus']
        self.assertEqual(bus['volatile_scan_registers'], [0x401, 0x402, 0x406, 0x407, 0x417])
        self.assertFalse(bus['diagnostic_freshness_verified'])
        self.assertTrue(bus['page_cache_can_diverge'])
        for op in ('read', 'write'):
            result = transfer_result(op, [-5, 0])
            self.assertEqual(result['callback_status'], 0)
            self.assertFalse(result['complete'])
            self.assertFalse(result['physical_open_verified'])

    def test_no_confirmed_usb_subscriber(self):
        trace = self.trace['feedback']
        self.assertEqual(trace['inventory']['modules'], 374)
        self.assertEqual([n for n, event in trace['event_filters'].items() if event == 2], ['pm8008_ldo_cb'])
        self.assertFalse(self.board['protection']['pm8008_compatible_present'])
        self.assertFalse(self.board['protection']['dpdm_supply_present'])
        self.assertFalse(trace['usb_ocp_subscriber_verified'])
        self.assertFalse(trace['independent_discharge_feedback_verified'])

    def test_sense_candidates(self):
        ratio = 'oplus,buck_ic_current_ratio'
        names = b'shunt-resistor\0earsense,tx-rx-num\0oplus,buck_ic_current_ratio\0'
        blob = struct.pack('>10I', 0xd00dfeed, 40+len(names), 0, 40, 0, 17, 16, 0, len(names), 0) + names
        self.assertEqual(sense_names(blob), [ratio, 'shunt-resistor'])
        self.assertRaises(ValueError, sense_names, blob[:-1])
        expected = {f'board{i}.dtbo': [ratio] for i in range(3, 24, 4)}
        self.assertEqual(self.trace['sense_name_candidates'], dict(expected, **{'base2.dtb': []}))

    def test_irq_ack_is_distinct_from_conversion_cleanup(self):
        adc = self.trace['adc']
        wiring = self.board['protection']
        self.assertEqual(wiring['irq_specifiers'], [[0, 144, 1, 1], [0, 145, 1, 1]])
        for bank, irq in zip(wiring['adc_banks'], wiring['irq_specifiers']):
            self.assertEqual(bank, irq[1] << 8)
            self.assertEqual(1 << irq[2], 2)
            offsets = [adc[k] for k in ('arb_ack_offset', 'eoc_status', 'conversion_tail', 'fault_tail')]
            self.assertEqual(offsets, [0x14, 0x4a, 0x4b, 0x4e])
        for key in ('write_one_to_clear_verified', 'eoc_deassertion_verified', 'irq_drain_verified'):
            self.assertFalse(adc[key])

    def test_inner_update_error_masked(self):
        for first, second in [(-5, 0), (0, -5), (-5, -110), (0, 0)]:
            result = replay_disconnect(first, second, [0] * 26)
            self.assertEqual(result['dpdm_return'], second)
            self.assertEqual(result['switch_return'], 0)
            self.assertEqual(result['failed'], bool(first or second))
            self.assertFalse(result['physical_open_verified'])

    def test_every_diagnostic_read_failure(self):
        scan = self.trace['switch']
        for index in range(scan['scan_reads']):
            codes = [0] * scan['scan_reads']
            codes[index] = -5
            result = replay_disconnect(0, 0, codes)
            self.assertTrue(result['failed'])
            self.assertEqual(result['switch_return'], -5 if 0x400 + index == scan['return_status_register'] else 0)
            self.assertFalse(result['physical_open_verified'])
        for codes in ([0] * 25, [0] * 27, [True] * 26, [1] * 26, [-4096] * 26):
            self.assertRaises(ValueError, replay_disconnect, 0, 0, codes)

    def test_software_success_cannot_release_isolation(self):
        for source in ('regmap-0x419', 'gpio6', 'ocp_log', 'adc-cache', 'switch_return'):
            link = Link.from_board(self.board['usb2'])
            link.vbus(False)
            link.vbus(True)
            link.disconnect()
            ticket = link.generation
            for step in (Isolation.DISCONNECT_GADGET, Isolation.DRAIN_CALLBACKS, Isolation.REQUEST_OPEN):
                link.finish_step(ticket, step, True)
            link.finish_step(ticket, Isolation.VERIFY_OPEN, SwitchSample(Route.OPEN, source, True))
            self.assertIs(link.isolation, Isolation.QUARANTINED)
            self.assertFalse(link.data_enabled)

    def test_rail_notifications_invalidate_active_link(self):
        wiring = self.board['protection']
        link = Link.from_board(self.board['usb2'])
        self.assertEqual(set(wiring['ocp_rail_refs']), set(link.limits))
        for rail, refs in wiring['ocp_rail_refs'].items():
            self.assertEqual(len(refs), 1)
            link = Link.from_board(self.board['usb2'])
            link.vbus(False)
            ticket = link.vbus(True)
            events = {name: lo for name, (lo, _) in link.limits.items()}
            events.update(ucsi='sink-peripheral', protection=True, domain=True,
                          current_limit=CurrentLimit('simulated-input-limiter', 100, 50, 50),
                          readback=SwitchSample(Route.OPEN, 'simulated-route-sensor', True))
            for name, value in events.items():
                link.notify(ticket, name, value)
            link.notify(ticket, 'switch_ack', True)
            link.notify(ticket, 'readback', SwitchSample(Route.USB2, 'simulated-route-sensor', True))
            self.assertTrue(link.data_enabled)
            link.notify(ticket, 'overcurrent', rail)
            self.assertFalse(link.data_enabled)
            self.assertIs(link.isolation, Isolation.DISCONNECT_GADGET)

    def test_no_independent_input_confirmation(self):
        topology = self.board['protection']
        self.assertEqual(topology['usb_temperature'], dict(usb_temp_adc_l=0x74b, usb_temp_adc_r=0x749))
        self.assertEqual(topology['child_discharge_ids'], [])
        self.assertTrue(self.trace['thermal']['temperature_cache_on_error'])
        self.assertTrue(self.trace['thermal']['gpio_error_nonzero_possible'])
        self.assertFalse(self.trace['thermal']['hardware_cutoff_verified'])
        self.assertFalse(topology['physical_shunt_verified'] or self.trace['load_permitted'])
        for source in (topology['bcl'], topology['discharge_provider'], *topology['ocp_logs']):
            self.assertFalse(CurrentLimit(source, 100, 50, 50).confirmed())
