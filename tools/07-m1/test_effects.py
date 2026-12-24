"""Synthetic transfer, probe and voting failures. Never touch a device."""
import unittest
from itertools import product

from controller.cache import replay_write_read
from controller.effects import (replay_election, replay_feedback, replay_irq, replay_monitors,
                                replay_registration, replay_rerun, replay_reset, replay_stop,
                                replay_teardown, replay_votes, replay_zone)
from controller.stage import has_adc_name
from test_protection import record


class EffectsTests(unittest.TestCase):
    def test_last_callback_selects_fallback(self):
        bus = record('observe')['effects']['bus']
        self.assertFalse(bus['actual_fallback_source_verified'])
        reject = bus['core_rejection_status']
        for writes, reads, fallback in [([-524, reject], [2], None), ([reject, -524], [], [-5, -5]),
                                        ([-524, 1], [], None)]:
            result = replay_write_read({}, 0x403, 0, writes, 0x403, reads, fallback=fallback)
            self.assertEqual(result['fallback'], writes[-1] == -524)
            self.assertEqual(result['cache_hit'], writes[-1] != -95)
            self.assertFalse(result['release_allowed'])

    def test_monitor_pairs(self):
        groups = record('trees')['topology']['thermal_adc']['duplicate_groups']
        for name, channel in [('usb-therm', 0x747), ('batt-therm', 0x744)]:
            self.assertEqual(groups[name]['sensor_id'], channel)
            self.assertEqual(len(set(groups[name]['declarations'])), 2)
            self.assertFalse(groups[name]['runtime_count_verified'])

    def test_probe_abort_precedes_lookup(self):
        for outcomes in ([-5], [0, -17]):
            self.assertEqual(replay_registration(outcomes), dict(probe_error=outcomes[-1], lookup_error=None))
        for outcomes in ([-5, 0], [0], [0, False]):
            with self.assertRaises(ValueError):
                replay_registration(outcomes)

    def test_ambiguous_only_if_both_visible(self):
        thermal = record('observe')['effects']['thermal']
        self.assertFalse(thermal['duplicate_registration_verified'])
        self.assertEqual(replay_registration([0, 0]), dict(probe_error=0, lookup_error=thermal['ambiguous_name']))

    def test_independent_vote_failures(self):
        trace = record('observe')['effects']['charging']
        self.assertNotEqual(trace['client'], trace['error_work_client'])
        for outcomes in product((None, -5, 0), repeat=2):
            expected = {(name, trace['client']) for name, status in zip(trace['requests'], outcomes) if status == 0}
            for cleanup in (False, True):
                result = replay_votes(*outcomes, default_suspend=True, clear_default=cleanup)
                prior = set() if cleanup else {('WIRED_CHARGE_SUSPEND', trace['error_work_client'])}
                self.assertEqual(result['acknowledged'], expected | prior)
                self.assertFalse(result['hardware_cutoff_verified'] or result['release_allowed'])

    def test_irq_overwrite_order(self):
        flags = sum(1 << bit for bit in (1, 2, 5, 12, 13))
        bus = record('observe')['effects']['bus']
        self.assertEqual(replay_irq(flags), bus['irq_status_literals'][1:])
        self.assertEqual(replay_irq((1 << 12) | (1 << 5)), [-71, -110])
        self.assertFalse(bus['irq_generation_verified'])
        with self.assertRaises(ValueError):
            replay_irq(flags | 8)

    def test_allocation_by_record_not_sensor(self):
        adc = record('trees')['topology']['thermal_adc']
        records = list(adc['monitors'].values())
        slots, eligible = replay_monitors([r[1] for r in records], 2)
        self.assertEqual(len(slots), adc['allocation']['counted'])
        self.assertEqual(len(eligible), 12)
        for group in adc['duplicate_groups'].values():
            self.assertEqual(sum(records[i][0] == group['sensor_id'] for i in eligible), 2)

    def test_counting_and_registration_are_distinct(self):
        slots, eligible = replay_monitors([0, 1, 2, 3], 1)
        self.assertEqual(slots, {1: (0, 1), 3: (0, 2)})
        self.assertEqual(eligible, [1, 2])
        slots, _ = replay_monitors([1]*15, 2)
        self.assertEqual((slots[7], slots[14]), ((1, 0), (1, 7)))
        with self.assertRaisesRegex(ValueError, 'overflow'):
            replay_monitors([1]*15 + [3], 2)

    def test_exit_while_another_client_remains(self):
        trace = record('observe')['effects']['charging']
        fast, other = trace['client'], trace['error_work_client']
        history = replay_election([(fast, True, 0), (other, True, None),
                                   (fast, False, None), (other, False, 0)])
        self.assertEqual([step['callback'] for step in history], [True, False, False, True])
        self.assertTrue(history[2]['effective'])
        self.assertFalse(history[3]['effective'])

    def test_failed_callback_followed_by_identical_request(self):
        fast = 'FASTCHG_VOTER'
        history = replay_election([(fast, True, -5), (fast, True, None), (fast, False, -110)])
        self.assertEqual([step['status'] for step in history], [-5, 0, -110])
        self.assertFalse(history[1]['callback'])
        self.assertFalse(any(step['hardware_verified'] for step in history))
        with self.assertRaises(ValueError):
            replay_election([(fast, True, -5), (fast, True, 0)])

    def test_cancel_then_abort(self):
        bus = record('observe')['effects']['bus']
        self.assertEqual(replay_stop(True)['wait_offsets'], [0x500])
        self.assertEqual(replay_stop(False, True)['stop_status'], 0)
        failed = replay_stop(False, False)
        self.assertEqual(failed['wait_offsets'], [0x500, 0x4e0])
        self.assertEqual(failed['stop_status'], bus['double_timeout_status'])
        self.assertEqual(failed['sampled_error'], -110)
        self.assertFalse(bus['stop_result_checked_at_3ce0'])
        for pair in ((True, True), (False, None)):
            with self.assertRaises(ValueError):
                replay_stop(*pair)

    def test_late_irq_can_replace_timeout(self):
        for outcomes in [(True, None), (False, True), (False, False)]:
            result = replay_stop(*outcomes, late_irq=1 << 1)
            self.assertEqual(result['status_history'], [-110, -5])
            self.assertFalse(result['irq_drain_verified'])

    def test_second_zone_failure_stage(self):
        for register, enable, error in [(-12, None, -12), (0, -5, -5), (0, 0, 0)]:
            zone = replay_zone(register, enable)
            self.assertEqual(zone['unregister'], enable == -5)
            self.assertEqual(zone['attached'], error == 0)
            pair = replay_registration([0, zone['status']])
            self.assertEqual(pair['probe_error'], error)
            self.assertEqual(pair['lookup_error'], None if error else -17)
        with self.assertRaises(ValueError):
            replay_zone(-17, 0)

    def test_exit_flag_is_not_a_release_receipt(self):
        trace = record('observe')['effects']['charging']
        self.assertTrue(trace['exit_clear_flag_after_break_8'])
        self.assertFalse(trace['exit_clear_flag_after_break_5'])
        self.assertTrue(trace['separate_suspend_clear_after_5'])
        self.assertFalse(trace['automatic_release_verified'])

    def test_explicit_rerun_after_failure(self):
        fast = 'FASTCHG_VOTER'
        failed, repeated = replay_election([(fast, True, -5), (fast, True, None)])
        self.assertFalse(repeated['callback'])
        replay = replay_rerun(int(failed['effective']), -110)
        self.assertEqual(replay['dispatched'], 1)
        self.assertEqual(replay['status'], -110)
        self.assertFalse(replay['hardware_verified'])

    def test_rerun_precedence_and_missing_callback(self):
        self.assertEqual(replay_rerun(1, 0, alternate=0)['dispatched'], 0)
        self.assertEqual(replay_rerun(0, 0, alternate=1, forced=0)['dispatched'], 0)
        self.assertEqual(replay_rerun(1, None), dict(dispatched=None, status=0, hardware_verified=False))
        with self.assertRaises(ValueError):
            replay_rerun(1, True)

    def test_late_signal_can_consume_reset_wait(self):
        for old in ('transfer', 'abort'):
            result = replay_reset([old], [old, 'reset'])
            self.assertEqual(result['discarded'], 1)
            self.assertEqual(result['injected_origin'], old)
            self.assertEqual(result['unconsumed'], 1)
            self.assertTrue(result['awakened'])
            self.assertFalse(result['reset_verified'])

    def test_reset_timeout_and_invalid_order(self):
        self.assertFalse(replay_reset(['transfer'], [])['awakened'])
        self.assertTrue(replay_reset([], ['reset'])['awakened'])
        with self.assertRaises(ValueError):
            replay_reset(['reset'], [])

    def test_failed_mode_changes(self):
        for enable, disable in [(-5, None), (0, -110), (0, 0)]:
            result = replay_teardown(enable, disable)
            self.assertEqual(result['enable_update_gate'], enable == 0)
            self.assertEqual(result['disable_update_gate'], disable == -110)
            self.assertTrue(result['unregistered'] and result['zone_work_cancelled'])
            self.assertFalse(result['adc_quiescence_verified'])
        with self.assertRaises(ValueError):
            replay_teardown(-5, 0)

    def test_power_function_bindings(self):
        ids = record('trees')['topology']['virtual_buck']['power_ids']
        paths = record('charge')['charger']['icl_dispatch']['paths']
        names = ['input_present', 'input_suspend', 'input_is_suspend', 'output_suspend', 'output_is_suspend']
        self.assertEqual(ids, [paths[name]['function_id'] for name in names])
        for name in names:
            self.assertEqual(paths[name]['selectors']['oplus_chg_8350_buck_get_func'], 'oplus_chg_8350_'+name)
        feedback = record('observe')['effects']['feedback']
        self.assertFalse(feedback['input_getter_writes_result'])
        self.assertNotEqual(feedback['presence_properties'], feedback['output_properties'])

    def test_suspend_cache_survives_write_error(self):
        result = replay_feedback(-110, True)
        self.assertFalse(result['local_enabled'])
        self.assertIsNone(result['output_sample'])
        self.assertFalse(result['hardware_verified'])

    def test_getters_cannot_prove_cutoff(self):
        for status, request, word in product((0, -5), (True, False), (None, 0, 1)):
            result = replay_feedback(status, request, word)
            self.assertIsNone(result['input_sample'])
            self.assertEqual(result['output_sample'], None if word is None else word != 0)
            self.assertFalse(result['hardware_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay_feedback(0, True, -5)

    def test_current_unit_not_maximum(self):
        self.assertFalse(has_adc_name(b'get_iin_max', 'iin_ma'))
        self.assertTrue(has_adc_name(b'wired_ibus_ma=%d', 'ibus_ma'))
        self.assertTrue(has_adc_name(b'iin_max, iin_ma', 'iin_ma'))
