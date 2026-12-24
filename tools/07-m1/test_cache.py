"""Replay only. A software hit never establishes physical switch position."""
import unittest

from controller.cache import replay_refill, replay_stale, replay_sync, replay_write_read
from test_protection import record


class CacheTests(unittest.TestCase):
    def test_initial_pass_and_retry(self):
        trace = record('observe')['cache']
        entries = {int(k, 16): (v, v) for k, v in trace['selected_defaults'].items()}
        entries[0x415] = (0, 0xc0)
        first = replay_sync(entries, marked=True, fail_at=0x415)
        self.assertEqual(first['attempted'], [0x415])
        self.assertTrue(first['dirty'])
        retry = replay_sync(entries, marked=first['no_sync_defaults'])
        self.assertEqual(retry['attempted'], [0xa1, 0x403, 0x415, 0x419])
        self.assertFalse(retry['dirty'] or retry['physical_open_verified'])

    def test_sync_stops_on_first_error(self):
        entries = {4: (0, None), 3: (0, 1), 2: (1, 1)}
        self.assertEqual(replay_sync(entries, marked=True, fail_at=3)['attempted'], [3])
        self.assertEqual(replay_sync(entries, marked=True)['attempted'], [3, 4])
        self.assertRaises(ValueError, replay_sync, entries, marked=True, fail_at=2)
        self.assertRaises(ValueError, replay_sync, {3: (256, None)}, marked=True)

    def test_short_read_can_reach_cache(self):
        for end in (-110, 0, 1, 2):
            for volatile in (True, False):
                for fill in (True, False):
                    result = replay_stale([-5, end], 0x98, volatile=volatile, fill_ok=fill)
                    self.assertEqual(result['possible_stale_sample'], 0x98 if end == 0 else None)
                    self.assertEqual(result['possible_stale_hit'], end == 0 and not volatile and fill)
                    self.assertFalse(result['release_allowed'])

    def test_named_adc_evidence(self):
        names = record('observe')['cache']['named_adc']
        for channel in ('iin_fb', 'ichg_fb'):
            self.assertEqual(names[channel], ['qcom_spmi_adc5_gen3'])
        binding = record('trees')['topology']['named_feedback']
        for key in binding['factory_paths']:
            self.assertEqual(names[key.split(',')[1]], [])
        self.assertFalse(set(binding['channel_names']) & {'vph_pwr', 'vbat_sns_qbg'})
        self.assertFalse(binding['factory_reader_verified'] or binding['independent_input_verified'])

    def test_write_failure_drops_inclusive_range(self):
        entries = {0x403: 0x98, 0x404: 0x14, 0x405: 1}
        for reg in entries:
            result = replay_write_read(entries, 0x403, 0, [-5, -110], reg, [] if reg == 0x405 else [2])
            self.assertEqual(result['dropped'], [0x403, 0x404])
            self.assertEqual(result['cache_hit'], reg == 0x405)
            self.assertEqual(result['write_status'], -110)
            self.assertFalse(result['release_allowed'])
        self.assertEqual(entries[0x403], 0x98)

    def test_reuse_after_failed_write_and_zero_read(self):
        for last in (-5, 0, 1, 2):
            result = replay_write_read({}, 0x403, 0x98, [-5, -5], 0x415, [-5, last])
            self.assertFalse(result['cache_hit'])
            self.assertEqual(result['possible_reused_byte'], 0x98 if last == 0 else None)
            self.assertFalse(result['release_allowed'])

    def test_zero_write_count_and_sync_bypass(self):
        entries = {0x403: 0x98}
        for bypass, writes, expected in [(False, [-5, 0], 0), (True, [-5, -5], 0x98)]:
            result = replay_write_read(entries, 0x403, 0, writes, 0x403, [], bypass=bypass)
            self.assertFalse(result['write_complete'] or result['release_allowed'])
            self.assertTrue(result['cache_hit'])
            self.assertEqual(result['possible_reused_byte'], expected)
            self.assertEqual(result['dropped'], [])

    def test_invalid_write_replay(self):
        for writes, reads in [([-5, -524], [2]), ([1], [2]), ([-5, -110], [])]:
            self.assertRaises(ValueError, replay_write_read, {}, 0x403, 0, writes, 0x403, reads)

    def test_iio_inventory(self):
        inventory = record('trees')['topology']['iio']
        self.assertEqual(len(inventory['consumers']), 10)
        channels = [entry for group in inventory['consumers'].values() for entry in group]
        self.assertEqual(len(channels), 15)
        self.assertTrue(all(name == 'thermal' or 'temp' in name or 'therm' in name for name, _ in channels))
        self.assertFalse({channel for _, channel in channels} & {0x717, 0x7a1, 0x78e, 0x78f, 0x18e})
        self.assertEqual(record('observe')['cache']['named_adc']['iio_map_array'], [])
        self.assertFalse(record('observe')['recovery']['kernel']['runtime_iio_mapping_verified'])

    def test_repacked_write_does_not_drop(self):
        for attempts, status in [([], -12), ([-5, -110], -110), ([-5, -524], -524),
                                 ([-5, 0], 0), ([1], 0)]:
            result = replay_write_read({0x403: 0x98}, 0x403, 0, [-5, -524], 0x403, [], fallback=attempts)
            self.assertTrue(result['fallback'] and result['cache_hit'])
            self.assertEqual(result['write_status'], status)
            self.assertEqual(result['write_complete'], attempts == [1])
            self.assertEqual(result['possible_reused_byte'], 0)
            self.assertEqual(result['dropped'], [])
            self.assertFalse(result['release_allowed'])

    def test_fallback_requires_final_error(self):
        self.assertRaises(ValueError, replay_write_read, {}, 0x403, 0, [-524, 1], 0x403, [], fallback=[1])
        self.assertRaises(ValueError, replay_write_read, {}, 0x403, 0, [-524, -524], 0x403, [])
        bypass = replay_write_read({0x403: 0x98}, 0x403, 0, [-5, -524], 0x403, [],
                                   fallback=[-5, -5], bypass=True)
        self.assertEqual(bypass['possible_reused_byte'], 0x98)

    def test_cache_refill_after_eviction(self):
        for retry in (-110, 0, 1, 2):
            for fill in (True, False):
                outcome = replay_refill(0x98, [-5, retry], 0 if retry == 2 else None, fill_ok=fill)
                self.assertEqual(outcome['next_hit'], fill and retry in (0, 2))
                self.assertEqual(outcome['possible_stale_hit'], fill and retry == 0)
                self.assertEqual(outcome['parsed'], {0: 0x98, 2: 0}.get(retry))
                self.assertEqual(outcome['next_value'], outcome['parsed'] if fill else None)
                self.assertFalse(outcome['release_allowed'])
        self.assertRaises(ValueError, replay_refill, 0, [2], None)
        self.assertRaises(ValueError, replay_refill, 0, [0, 0], 1)

    def test_thermal_consumers_and_scale(self):
        thermal = record('trees')['topology']['thermal_adc']
        self.assertEqual(len(thermal['zones']), 11)
        self.assertEqual(thermal['zones']['/soc/thermal-zones/usb-therm'], 0x747)
        self.assertEqual(thermal['monitors']['usb_con_therm_adc'], thermal['monitors']['pm8550b_usb_therm'])
        self.assertTrue(all(v == 5 for v in thermal['scales'].values()))
        self.assertFalse({0x717, 0x7a1} & set(thermal['zones'].values()))
        spmi = record('observe')['adc']['spmi']
        self.assertEqual([spmi['scale'], spmi['thermal']['charge_selector'],
                          spmi['thermal']['usb_current_selector']], [19, 20, 25])
        self.assertEqual(spmi['thermal']['gen3_usb_selector_matches'], 0)
        self.assertFalse(spmi['thermal']['independent_input_verified'])
