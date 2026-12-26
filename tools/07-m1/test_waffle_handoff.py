"""Host-only fault injection for the waffle HAL. No vendor code runs."""
import unittest

from controller.waffle_hal import WaffleHal as Hal
from input_markers import check_input_markers


class HandoffTests(unittest.TestCase):
    def test_forwarded_handle_needs_unique_topic_and_grace(self):
        def forward(handles, key, events=('detach', 'grace')):
            return Hal.replay_dual_return(handles, topic='vooc', forwarded=key, events=events)

        for handles, key in (((1, 2), 1), ((2, 2), 2), ((1, -12), -12), ((1, 0), 0)):
            self.assertFalse(forward(handles, key)['matched'])
        row = forward((1, 2), 2, ('enter', 'detach'))
        self.assertTrue(row['matched'])
        self.assertFalse(row['drained'])
        row = forward((1, 2), 2, ('enter', 'detach', 'return', 'grace'))
        self.assertTrue(row['drained'])
        self.assertFalse(row['device_unsubscribe_verified'] or row['release_allowed'])

    def test_spmi_cursor_splits_gate_and_key(self):
        old = (9, 1, 2, 7)
        for cursor, words in ((None, old), (0x60324690, (0, 1, 2, 7)),
                              (0x6032b2f8, (0, 0, 0, 7)), (0x603fd940, (0, 0, 0, 0))):
            row = Hal.replay_spmi_clear(old, cleared_until=cursor)
            self.assertEqual(row['words'], words)
            self.assertEqual(row['complete'], cursor == 0x603fd940)
            self.assertFalse(row['warm_entry_verified'])
        for cursor in (0x6032b2f4, 0x602f8ff8, 0x603fd948):
            with self.assertRaises(ValueError):
                Hal.replay_spmi_clear(old, cleared_until=cursor)

    def test_fault_receiver_and_continuation_must_both_match(self):
        args = dict(faulting=8, observer=9, priority=2, continuation=0xfe002a70, outgoing=1)
        for queues, owner, candidate in (({}, 9, False), ({1: ((8, 4),)}, 8, False),
                                         ({1: ((8, 0xfe0029fc),)}, 8, True)):
            row = Hal.replay_fault_handoff(queues, **args)
            self.assertEqual((row['saved_pc_owner'], row['context_candidate']), (owner, candidate))
            self.assertFalse(row['restore_verified'] or row['receiver_resumed_verified'])

    def test_cep_late_external_sender_after_cancel(self):
        for src in ('msg', 'raw_data', 'data'):
            trace = (('enter', src), 'stop', 'cancel', 'return', ('queue', src))
            row = Hal.replay_cep_shutdown(trace)
            self.assertTrue(row['pending'])
            self.assertFalse(row['drained'])
            row = Hal.replay_cep_shutdown(trace + ('cancel', 'return'))
            self.assertTrue(row['drained'])
            self.assertFalse(row['producer_drain_verified'] or row['release_allowed'])

    def test_cep_retry_during_cancel_and_invalid_return(self):
        trace = (('enter', 'msg'), ('queue', 'msg'), 'start', 'stop', 'cancel')
        with self.assertRaises(ValueError):
            Hal.replay_cep_shutdown(trace + ('return',))
        with self.assertRaises(ValueError):
            Hal.replay_cep_shutdown(trace + (('enter', 'data'),))
        self.assertFalse(Hal.replay_cep_shutdown(trace + ('retry', 'return'))['drained'])
        self.assertTrue(Hal.replay_cep_shutdown(trace + ('exit', 'return'))['drained'])

    def test_two_callers_of_one_sender_hold_separate_references(self):
        trace = (('enter', 'msg'), ('enter', 'msg'), ('queue', 'msg'), 'stop', 'cancel', 'return')
        row = Hal.replay_cep_shutdown(trace)
        self.assertEqual((row['producers'], row['drained']), (1, False))
        self.assertTrue(Hal.replay_cep_shutdown(trace + (('queue', 'msg'),))['pending'])

    def test_cep_queue_rejection_keeps_existing_work(self):
        row = Hal.replay_cep_shutdown((('enter', 'data'), ('enter', 'raw_data'),
                                       ('queue', 'data'), ('reject', 'raw_data'), 'stop'))
        self.assertEqual((row['producers'], row['pending'], row['drained']), (0, True, False))

    def test_method13_zero_default_is_not_a_provider_observation(self):
        for write, table in ((None, 0x22c0a8), (2, 0x22c0a8), (3, 0x22c0b0)):
            row = Hal.replay_service_query(12, 0, flag_write=write)
            self.assertEqual((row['table'], row['output_observed']), (table, write is not None))
            self.assertFalse(row['provider_verified'])
        row = Hal.replay_service_query(12, -1, flag_write=1)
        self.assertEqual((row['table'], row['close_attempt'], row['flag_consumed']), (None, 12, False))

    def test_usb_alias_to_unrelated_path_and_sentinel(self):
        for key, value, alias in ((2**32+7, 7, True), (2**32-1, None, False), (2**31, -2**31, False)):
            row = Hal.replay_path_dependency(b'/devices/soc/usb', key+1,
                                              ((b'/devices/other', 7), (b'/devices/soc', key)))
            self.assertEqual((row['narrowed'], row['alias'], row['sentinel']), (value, alias, value is None))
            self.assertTrue(row['resync'])
            self.assertIsNone(row['parent'])

    def test_usb_resync_requires_stable_next_snapshot_and_idle_callbacks(self):
        trace = (('add', 1), ('pop', 1), ('add', 2, 1), ('add', 2))
        scan = (('cold', 8, b'usb'), 'join', ('snapshot', 9))
        args = dict(epoch=4, snapshot_epoch=5, stopped=True, scan=scan)
        self.assertFalse(Hal.replay_usb_resync(trace, **args)['accept_events'])
        trace += (('finish', 1),)
        for change in (dict(stopped=False), dict(scan=scan[:-1]), dict(snapshot_epoch=4),
                       dict(scan=scan + (('live', 8, b'other'),)),
                       dict(scan=scan + (('live', 10, b'usb'),)),
                       dict(scan=scan + (('live', 10, b'usb'), 'pop', ('finish', 10)))):
            row = Hal.replay_usb_resync(trace, **dict(args, **change))
            self.assertEqual((row['epoch'], row['accept_events'], row['resync']), (4, False, True))
        row = Hal.replay_usb_resync(trace, **args)
        self.assertEqual((row['epoch'], row['indexed'], row['ready'], row['accept_events']), (5, (), (), True))
        self.assertFalse(row['release_allowed'])

    def test_input_aliases_trigger_review(self):
        for name in (b'usbin-ocp-irq-status', b'vbus_efuse_tripped', b'ibus-rsense-nanohms',
                     b'usbin-sense-resistor-uohm', b'vbus-shunt-gain-cal'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_failed_vooc_registration_can_still_request_check(self):
        row = Hal.replay_dual_rollback((5, -12), online=True, mode=0x13, readers=('detach', 'grace'))
        self.assertEqual((row['failed'], row['rollback_slot'], row['check_requested']), ('vooc', 56, True))
        self.assertTrue(row['reader_drained'])
        self.assertFalse(row['device_rollback_verified'] or row['work_drained_verified'])
        row = Hal.replay_dual_rollback((0, 7), online=False, mode=3, readers=('select', 'unlock', 'detach', 'grace'))
        self.assertTrue(row['grace'])
        self.assertEqual((row['rollback_slot'], row['reader_drained'], row['check_requested']), (64, False, False))

    def test_rcu_snapshot_can_outlast_grace(self):
        trace = ('select', 'detach')
        with self.assertRaises(ValueError):
            Hal.replay_mms_snapshot(trace + ('grace',))
        trace += ('unlock', 'grace')
        self.assertEqual(Hal.replay_mms_snapshot(trace)['selected'], 1)
        self.assertFalse(Hal.replay_mms_snapshot(trace + ('call',))['callbacks_drained'])
        self.assertTrue(Hal.replay_mms_snapshot(trace + ('call', 'return'))['callbacks_drained'])

    def test_spmi_lock_init_stops_before_flag(self):
        words = (6, 1, 2, 12)
        warm = Hal.replay_spmi_entry(words, cleared_until=None, lock_init=True)
        self.assertEqual(warm['words'], (254, 1, 2, 12))
        self.assertFalse(warm['warm_entry_verified'])
        fresh = Hal.replay_spmi_entry(words, cleared_until=0x603fd940, lock_init=True)
        self.assertEqual(fresh['words'], (254, 0, 0, 0))
        with self.assertRaises(ValueError):
            Hal.replay_spmi_entry(words, cleared_until=0x60324690, lock_init=True)

    def test_observer_slot_consumed_once(self):
        trace = (('register', 5), ('register', 7))
        row = Hal.replay_fault_observer(trace)
        self.assertEqual((row['slot'], row['continuation'], row['busy']), (5, 0xfe0018c4, (7,)))
        for first in ('notice', 'fault'):
            row = Hal.replay_fault_observer(trace + ((first, 9), ('fault', 10)))
            self.assertEqual(row['deliveries'], ((first, 9, 5),))
            self.assertIsNone(row['slot'])
            self.assertFalse(row['receiver_resumed_verified'])

    def test_debug_item_is_a_word_and_requeue_can_fail(self):
        row = Hal.replay_cep_override(0, item=256, valid=True, send_ok=True, queued=False)
        self.assertEqual((row['cep'], row['retry_ms'], row['pending']), (256, 3000, False))
        row = Hal.replay_cep_override(0, item=0xfffffffc, valid=True, send_ok=True, queued=False,
                                      already_pending=True)
        self.assertEqual((row['cep'], row['pending']), (-4, True))
        self.assertFalse(row['independent_feedback_verified'])
        row = Hal.replay_cep_override(4, item=0x80000000, valid=True, send_ok=True, queued=True)
        self.assertEqual(row['retry_ms'], 1000)

    def test_invalid_debug_record_falls_back_to_byte(self):
        row = Hal.replay_cep_override(255, item=100, valid=False, send_ok=False, queued=None)
        self.assertEqual((row['cep'], row['outcome'], row['override_used']), (-1, 'send_error', False))
        with self.assertRaises(ValueError):
            Hal.replay_cep_override(4, item=None, valid=False, send_ok=True, queued=None)

    def test_method13_descriptor_and_copied_flags(self):
        for descriptors, expected in (((), 0), ((1, 0x200), 0), ((0, 0x100, 2), 1)):
            row = Hal.replay_method13(4, record=(8, 0x40000003), descriptor_words=descriptors)
            self.assertEqual(row['outputs'], (8, 12, expected))
            self.assertEqual(row['table'], 0x22c0b0 if expected else 0x22c0a8)
            self.assertFalse(row['provider_verified'])
        row = Hal.replay_method13(4, record=(1, 3), flags=7)
        self.assertEqual((row['registration_site'], row['outputs']), (0x78e08, (1, 12, 7)))
        with self.assertRaises(ValueError):
            Hal.replay_method13(4, record=(1, 3), flags=7, descriptor_words=(1,))

    def test_erase_all_equal_dependencies_without_waking_neighbor(self):
        trace = (('add', 4), ('add', 5), ('add', 6, 4), ('add', 7, 5), ('add', 8, 4),
                 ('pop', 4), ('finish', 4))
        row = Hal.replay_usb_index(trace)
        self.assertEqual(row['erased'], ((4, (6, 1)), (4, (8, 1))))
        self.assertEqual(row['ready'], ((5, 1), (6, 1), (8, 1)))
        self.assertEqual(row['wakes'], (4, 5, 4))

    def test_buffered_scan_replays_only_newer_identical_once(self):
        scan = (('cold', 2, b'a'), ('live', 2, b'a'), ('live', 6, b'b'), 'join',
                ('snapshot', 4), ('live', 5, b'c'), ('live', 6, b'b'))
        args = dict(stopped=True, epoch=4, snapshot_epoch=5)
        row = Hal.replay_usb_buffered_scan((), scan=scan, **args)
        self.assertEqual((row['replay'], row['duplicates']), (((6, b'b'), (5, b'c')), 2))
        for events, batch in (((), scan + (('live', 2, b'x'),)), ((('add', 1), ('pop', 1)), scan),
                              ((), scan[:-3])):
            row = Hal.replay_usb_buffered_scan(events, scan=batch, **args)
            self.assertEqual((row['epoch'], row['resync'], row['replay']), (4, True, ()))

    def test_more_input_feedback_names(self):
        for name in (b'usbin-ocp-rt-sts', b'vbus_efuse_fault_n', b'ibus-shunt-cal-ppm',
                     b'usb_in_sns_resistor', b'ibus-sense-resistor-nohm'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')
