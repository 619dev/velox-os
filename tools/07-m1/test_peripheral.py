"""One timed-out conversion followed by a synthetic retry. Host tests only."""
import json
from pathlib import Path
import unittest

from controller.callbacks import replay_irq
from controller.link import CurrentLimit, Route, SwitchSample
from controller.peripheral import handshake_replays, retry_after_timeout


def report(name):
    folder = Path(__file__).resolve().parents[2] / 'docs/07-m1'
    return json.loads((folder / ('controller-' + name + '.json')).read_text())


class PeripheralTests(unittest.TestCase):
    def test_clear_and_drain_are_distinct_assumptions(self):
        completion = report('observe')['adc']['spmi']['effects']['completion']
        counts = completion['conditional_stale_wakes']
        self.assertEqual(counts, dict(unconstrained=15, clear_only=6, drain_only=9, clear_and_drain=0))
        for clear, drain, name in [(False, False, 'unconstrained'), (True, False, 'clear_only'),
                                   (False, True, 'drain_only'), (True, True, 'clear_and_drain')]:
            schedules = handshake_replays(clear, drain)
            self.assertEqual(len(schedules), counts[name])
            for steps in schedules:
                self.assertLess(steps.index('reset'), steps.index('irq_return'))
                self.assertLess(steps.index('irq_return'), steps.index('wait'))
                if clear:
                    self.assertLess(steps.index('irq_read'), steps.index('idle_e5'))
                if drain:
                    self.assertGreater(steps.index('irq_read'), steps.index('idle_e5'))
        self.assertFalse(completion['hardware_clear_verified'] or completion['irq_drained_verified'])

    def test_handshake_blocks_retry(self):
        config = report('observe')['adc']['spmi']['effects']['completion']
        self.assertEqual(config['handshake_checks'], [[0x45, 1], [0xe5, 0]])
        for busy in [(0, 0), (3, 0), (1, 1)]:
            failed = [busy] * config['max_polls']
            self.assertEqual(retry_after_timeout(failed + [(1, 0)], 'during_wait'), ['handshake_timeout'])
            passed = failed[:-1] + [(1, 0)]
            self.assertEqual(retry_after_timeout(passed, 'none', new_irq=True)[-1], 'read_result')
        for samples in ([], [(0, 0)], [(True, 0)], [(1, -1)], [(256, 0)], [None]):
            self.assertRaises(ValueError, retry_after_timeout, samples, 'none')

    def test_before_reset_signal_is_discarded(self):
        self.assertEqual(retry_after_timeout([(1, 0)], 'before_reset'),
                         ['old_complete', 'reset', 'trigger', 'poll_done', 'timeout'])
        events = retry_after_timeout([(1, 0)], 'before_reset', new_irq=True)
        self.assertEqual(events[-2:], ['wake_new_complete', 'read_result'])
        self.assertEqual(retry_after_timeout([(1, 0)], 'none', polled_done=True)[-2:],
                         ['poll_done', 'read_result'])

    def test_late_signal_can_bypass_poll(self):
        self.assertNotIn(('complete',), replay_irq(0, 0, 0))
        self.assertIn(('complete',), replay_irq(1, 0, 0))
        for phase in ('before_trigger', 'during_wait'):
            events = retry_after_timeout([[1, 0]], phase)
            self.assertEqual(events[-2:], ['wake_old_complete', 'read_result'])
            self.assertNotIn('poll_done', events)
            self.assertNotIn('new_complete', events)
            self.assertLess(events.index('reset'), events.index('old_complete'))
            self.assertEqual(events.index('old_complete') < events.index('trigger'), phase == 'before_trigger')
        config = report('observe')['adc']['spmi']['effects']['completion']
        self.assertFalse(config['safe_retry_verified'] or config['stale_sample_observed'])

    def test_switch_request_is_not_confirmation(self):
        route = report('observe')['peripheral']
        self.assertEqual(route['switch_on'], [0, 1])
        self.assertEqual(route['dpdm_on'], [1, 1])
        self.assertEqual(route['switch_off'], [0, 0])
        self.assertEqual(route['dpdm_off_both_one'], [0, 0])
        self.assertEqual(route['dpdm_off_other'], [1, 0])
        for key in ('enable_result_checked', 'runtime_path_verified', 'safe_supply_verified'):
            self.assertFalse(route[key])
        for source in ('wcd_usbss_switch_update', 'wcd_usbss_dpdm_switch_update', 'usb_role_switch_set_role'):
            self.assertFalse(SwitchSample(Route.USB2, source, True).verifies(Route.USB2))

    def test_aicl_is_overlay_specific(self):
        trees = report('trees')
        policies = trees['aicl_by_overlay']
        self.assertEqual(set(policies), set(trees['candidates']))
        self.assertEqual({k for k, v in policies.items() if v['enhance']}, {'board11.dtbo', 'board23.dtbo'})
        charger = report('charge')['charger']
        function = charger['icl_dispatch']['paths']['get_usb_aicl_enhance']['function_id']
        for name, policy in policies.items():
            self.assertEqual(policy['enhance'], policy[f'function_{function}_declared'])
            project = trees['candidates'][name]
            self.assertEqual({v['enhance'] for k, v in policies.items()
                              if trees['candidates'][k] == project}, {True, False})
        self.assertFalse(charger['aicl']['hardware_readback'])
        self.assertFalse(trees['active_board_identified'])

    def test_icl_execution_is_not_readback(self):
        trace = report('charge')['charger']['execution']
        self.assertEqual(trace['vote_object_offset'], report('definitions')['wired_vote_offsets']['icl_votable'])
        self.assertEqual(trace['no_aicl_zero_substitute'] * trace['request_multiplier'], 300000)
        for key in ('callback_skippable', 'done_possible_after_error',
                    'voltage_cache_on_error', 'collapse_zero_on_error'):
            self.assertTrue(trace[key])
        self.assertFalse(trace['effective_limit_verified'])
        for source in (trace['callback'], 'icl_done', 'vbus_collapse', 'charger_voltage_now'):
            self.assertFalse(CurrentLimit(source, 50000, 50000, 50000).confirmed())

    def test_vote_target_matches_worker_layout(self):
        layout = report('definitions')['wired_vote_offsets']
        vote = report('charge')['charger']['aicl']
        base = layout['gauge_update_work']
        self.assertEqual(base + vote['vote_relative_offset'], layout['icl_votable'])
        self.assertEqual(base + vote['prerequisite_relative_offset'], layout['output_suspend_votable'])
        self.assertEqual(vote['conditional_value'], 500)
        self.assertFalse(vote['effective_limit_verified'])

    def test_ratings_and_votes_do_not_grant_current(self):
        paths = report('trees')['topology']['wired_paths']
        self.assertEqual(paths['connector_properties'], [])
        self.assertFalse(paths['physical_split_verified'])
        vote = report('charge')['charger']['aicl']
        sources = [vote['property'], vote['voter']]
        for branch in paths['pumps'].values():
            sources.extend([branch['target'], branch['virtual']])
        for source in sources:
            self.assertFalse(CurrentLimit(source, 100000, 100000, 100000).confirmed())
