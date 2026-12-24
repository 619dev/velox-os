"""No device access. Exercise scaling, status identity and observation boundaries."""
import json
from pathlib import Path
import unittest

from controller.link import CurrentLimit, LimitReplay, Reply, Route, SwitchSample
from controller.observe import feedback_value, notifier_owner, replay_status, wired_ma

ROOT = Path(__file__).resolve().parents[2] / 'docs/07-m1'


def report(name):
    return json.loads((ROOT / ('controller-' + name + '.json')).read_text())


class ObservationTests(unittest.TestCase):
    def test_same_name_different_heads(self):
        block = ('00000100 <oplus_get_audio_switch_status>:\n'
                 '  110: R_AARCH64_ADD_ABS_LO12_NC .bss+0xbb30\n\n')
        other = block.replace('0100', '0200').replace('bb30', 'bb18')
        self.assertEqual(notifier_owner(other + block, '.bss+0xbb30')[0], 256)
        for invalid in (other, block + block):
            self.assertRaises(ValueError, notifier_owner, invalid, '.bss+0xbb30')

    def test_query_errors_and_masks(self):
        trace = report('observe')['status']
        states = report('definitions')['software_states']['switch']
        timeout = replay_status(states['INVALID_PARAM'])
        self.assertFalse(timeout['query_advanced'])
        self.assertIsNone(timeout['cache_write'])
        self.assertEqual(timeout['returned'], trace['timeout_result'])
        for error in (timeout['returned'], trace['callback_error']):
            self.assertEqual(error & trace['mode_mask'], states['AUDIO'])
            self.assertTrue(error & states['STANDBY'])
        for value in (states['I2C_ERR'], states['INVALID_PARAM'] | states['SUPPORT'], trace['callback_error']):
            self.assertEqual(replay_status(value)['cache_write'], value)
        self.assertEqual(states['I2C_ERR'] & trace['mode_mask'], states['DPDM'])
        for bad in (True, None, 2**31, -2**31-1):
            self.assertRaises(ValueError, replay_status, bad)

    def test_shared_cache_separate_sequences(self):
        trace = report('observe')['status']
        self.assertNotEqual(trace['setter_sequence_offset'], trace['getter_sequence_offset'])
        self.assertEqual(replay_status(-22, request=0, setter_result=0)['returned'], -22)
        for result in (1, -22):
            interrupted = replay_status(-22, request=0, setter_result=result)
            self.assertTrue(interrupted['setter_advanced'])
            self.assertEqual(interrupted['returned'], 0)
            timeout = replay_status(0x200, request=1, setter_result=result)
            self.assertEqual(timeout['cache_write'], 1)
            self.assertEqual(timeout['returned'], -14)
        self.assertFalse(trace['request_identity_verified'])

    def test_feedback_binding_and_effects(self):
        config = report('observe')['adc']['spmi']
        tree = report('trees')['topology']
        channel = tree['current_channels']['pm8550b_iin_fb']
        self.assertEqual((channel['sid'], channel['input_id']), (7, 0x17))
        self.assertEqual(channel['direct_io_channel_refs'], [])
        self.assertEqual(channel['channel_overrides'], [])
        definitions = report('definitions')
        self.assertEqual(config['calibration_selector'], definitions['adc_calibration']['ADC5_ABSOLUTE_CAL'])
        self.assertEqual(config['scale'], definitions['adc_scales']['SCALE_HW_CALIB_CUR'])
        self.assertNotEqual(config['scale'], definitions['adc_scales']['SCALE_HW_CALIB_PM5_GEN3_USB_IN_I'])
        self.assertEqual(tree['virtual_buck']['ratio'], [report('observe')['wired']['icl_ratio_divisor']])
        self.assertFalse(config['physical_shunt_verified'] or config['sense_point_verified'])
        effects = config['effects']
        self.assertEqual(effects['relative_write_offsets'], [79, 229, 75, 80, 229])
        self.assertEqual(effects['write_lengths'], [7, 1, 1, 1, 1])
        self.assertEqual(effects['tail_skipped_on'], [-110, -22])
        self.assertEqual(effects['isr_write_sites'], 3)
        self.assertFalse(effects['restoration_verified'])

    def test_feedback_scaling(self):
        config = report('observe')['adc']['spmi']
        self.assertEqual(config['channel'], report('trees')['topology']['current_channels']['pm8550b_iin_fb']['channel'])
        self.assertFalse(config['board_current_unit_verified'])
        self.assertEqual(feedback_value(0), 0)
        self.assertEqual(feedback_value(1), 200)
        self.assertEqual(feedback_value(28900), 5859375)
        for raw in range(1, 32768):
            intermediate = raw * config['numerator'] // config['full_scale']
            expected = intermediate * config['ratio'][1] // config['ratio'][0]
            self.assertEqual(feedback_value(raw), expected)
            self.assertEqual(feedback_value(65536-raw), -expected)
        for invalid in (True, None, -1, 0x8000, 65536):
            self.assertRaises(ValueError, feedback_value, invalid)

    def test_wired_rounding(self):
        for raw, ma in [(0, 0), (499, 0), (500, 1), (1499, 1), (1500, 2), (1234567, 1235)]:
            self.assertEqual(wired_ma(raw), ma)
            self.assertEqual(wired_ma(-raw), -ma)
        for raw in (True, None, -2**31, 2**31-1):
            self.assertRaises(ValueError, wired_ma, raw)

    def test_current_is_not_a_limit(self):
        trace = report('observe')['wired']
        self.assertEqual(trace['usb_index'], report('definitions')['current_id'])
        self.assertEqual(trace['function_id'], report('trees')['topology']['virtual_buck']['input_current_id'])
        self.assertEqual(trace['function_id'], report('charge')['charger']['icl_dispatch']['paths']['get_input_curr']['function_id'])
        replay = LimitReplay()
        replay.observe(replay.start(True), Reply(0x32, trace['usb_index'], 100000))
        self.assertTrue(replay.quarantined)
        for sensor in report('trees')['topology']['current_channels']:
            self.assertFalse(CurrentLimit(sensor, 100000, 50000, 50000).confirmed())

    def test_status_is_not_hardware_confirmation(self):
        mode = report('observe')['status']
        states = report('definitions')['software_states']
        self.assertEqual(mode['mode_mask'], states['charger']['MASK'])
        self.assertEqual(1 << mode['standby_bit'], states['switch']['STANDBY'])
        self.assertFalse(SwitchSample(Route.USB2, mode['callback'], True).verifies(Route.USB2))
