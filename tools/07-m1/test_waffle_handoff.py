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

    def test_mms_links_retained_until_unlink(self):
        trace = (('sync', 1), ('unlock', 1), ('call', 1), ('return', 1))
        row = Hal.replay_mms_nodes(trace)
        self.assertTrue(row['callbacks_done'])
        self.assertEqual(row['owners'], {176: 1})
        with self.assertRaises(ValueError):
            Hal.replay_mms_nodes(trace + (('sync', 2),))
        self.assertTrue(Hal.replay_mms_nodes(trace + (('unlink', 1),))['nodes_drained'])

    def test_mms_distinct_nodes_same_subscription(self):
        trace = (('sync', 1), ('async', 2), ('unlock', 2), ('call', 2))
        self.assertEqual(Hal.replay_mms_nodes(trace)['owners'], {176: 1, 160: 2})
        with self.assertRaises(ValueError):
            Hal.replay_mms_nodes(trace + (('unlink', 2),))

    def test_already_arrived_fault_consumes_registration(self):
        trace = (('fault', 8), ('fault', 9), ('register', 3))
        row = Hal.replay_fault_observer(trace)
        self.assertEqual((row['slot'], row['pending'], row['deliveries']), (None, (9,), (('fault', 8, 3),)))
        row = Hal.replay_fault_observer(trace + (('register', 5), ('register', 6)))
        self.assertEqual((row['slot'], row['pending'], row['deliveries'][-1]), (6, (), ('fault', 9, 5)))
        self.assertFalse(row['receiver_resumed_verified'])

    def test_fault_list_node_cannot_be_shared(self):
        for event in ('register', 'fault'):
            with self.assertRaises(ValueError):
                Hal.replay_fault_observer((('fault', 7), (event, 7)))

    def test_cep_replacement_invalidates_consumption(self):
        trace = ('publish', 'lookup', 'unlock', 'validate', 'remove', 'grace_free', 'publish', 'consume')
        row = Hal.replay_cep_queue(trace, item=5, pending=False, delay=250)
        self.assertEqual((row['first_stale'], row['admitted'], row['value']), ('consume', None, None))

    def test_cep_old_pending_bit_selects_no_new_route(self):
        trace = ('publish', 'lookup', 'unlock', 'validate', 'consume')
        for pending, delay, route in ((False, 0, 'direct'), (False, 250, 'timer'), (True, 250, None)):
            row = Hal.replay_cep_queue(trace, item=1, pending=pending, delay=delay)
            self.assertEqual((row['admitted'], row['route']), (not pending, route))
            self.assertFalse(row['execution_verified'])

    @staticmethod
    def process_tables():
        import struct
        directory, config = bytearray(0x2604), bytearray(0x26b3c)
        struct.pack_into('<I', config, 0x231c8, 0xf01035f8)
        struct.pack_into('<I', directory, 0x2600, 0xf03d8f60)
        struct.pack_into('<I', config, 0x25f68, 3)
        struct.pack_into('<H', config, 0x25f7c, 0x298)
        struct.pack_into('<36sI12xII', config, 0x269c0, b'charger_process', 0x60000000, 15, 5)
        for i in range(15):
            struct.pack_into('<4I', config, 0x269fc+i*16, 0x60000+i*256, 0x1400+i*256, 256, 0x70205)
        return directory, config

    def test_charger_process_static_table_and_entry(self):
        from ota_policy import charger_process
        process = charger_process(*self.process_tables())
        args = dict(opened_name=b'charger_process', method12_status=0, copy_results=(0,)*5)
        row = Hal.replay_charger_open(process, 3, **args)
        self.assertEqual((row['outputs'], row['entry_candidate']), ((1, 60, 0), 0x60000000))
        self.assertFalse(row['provider_verified'] or row['warm_entry_verified'])
        for override in (dict(method12_status=-1), dict(copy_results=(0, 0, -1, 0, 0))):
            self.assertIsNone(Hal.replay_charger_open(process, 3, **dict(args, **override))['entry_candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_charger_open(process, 3, **dict(args, opened_name=b'charger_process2'))

    def test_charger_directory_and_descriptor_drift(self):
        from ota_policy import charger_process
        for segment, offset in ((0, 0x2600), (1, 0x231c8), (1, 0x25f7c), (1, 0x269c0),
                                (1, 0x269e4), (1, 0x26a09), (1, 0x26a0c)):
            tables = self.process_tables()
            tables[segment][offset] ^= 1
            with self.assertRaises(ValueError):
                charger_process(*tables)

    def test_listener_replacement_filters_old_tail(self):
        scan = ((7, ('live', 20, b'old')), (8, ('live', 20, b'new')), (8, 'join'), (8, ('snapshot', 19)))
        args = dict(epoch=7, stopped=True, previous_floor=19, scan=scan, loss=False)
        row = Hal.replay_listener_replacement((), **args)
        self.assertEqual((row['late'], row['epoch'], row['replay']), (1, 8, ((20, b'new'),)))
        for change in (dict(loss=True), dict(stopped=False), dict(previous_floor=21),
                       dict(scan=scan[:-1] + ((7, ('snapshot', 20)),))):
            row = Hal.replay_listener_replacement((), **dict(args, **change))
            self.assertEqual((row['epoch'], row['resync'], row['replay']), (7, True, ()))

    def test_listener_unknown_generation(self):
        with self.assertRaises(ValueError):
            Hal.replay_listener_replacement((), epoch=2, previous_floor=0, loss=False,
                                            stopped=True, scan=((4, 'join'),))

    def test_independent_protection_review_markers(self):
        for name in (b'usb-in-overcurrent-irq', b'vbus-ocp-irq-status', b'usbin_efuse_latched',
                     b'ibus-shunt-nanohms', b'usb_input_sense_gain_ppm', b'vbus-rsns-milliohm'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_old_only_event_above_snapshot_requires_rescan(self):
        scan = ((4, 'join'), (4, ('snapshot', 10)), (4, ('live', 12, b'new')))
        for key in (10, 11):
            row = Hal.replay_listener_replacement((), epoch=3, previous_floor=9, loss=False,
                                                    stopped=True, scan=scan + ((3, ('live', key, b'old')),))
            self.assertEqual((row['gap'], row['resync']), (key > 10, key > 10))
            self.assertEqual(row['replay'], () if key > 10 else ((12, b'new'),))

    def test_subscriber_grace_with_two_outstanding_links(self):
        trace = (('sync', 1), ('async', 2), 'detach', ('unlock', 1), ('unlock', 2), 'grace')
        for owner in (1, 2):
            trace += (('call', owner), ('return', owner))
            self.assertFalse(Hal.replay_mms_retire(trace)['retirement_ready'])
            trace += (('unlink', owner),)
        self.assertTrue(Hal.replay_mms_retire(trace)['retirement_ready'])

    def test_bad_retirement_fences(self):
        for trace in (('detach', ('sync', 1)), (('async', 1), 'detach', 'grace'), ('grace',)):
            with self.assertRaises(ValueError):
                Hal.replay_mms_retire(trace)

    def launch(self, **changes):
        from ota_policy import charger_process
        args = dict(opened_name=b'charger_process', method12_status=0, copy_results=(0,)*5,
                    generations=(1, 1), created=7, start_status=0)
        return Hal.replay_charger_launch(charger_process(*self.process_tables()), 3, **dict(args, **changes))

    def test_charger_start_cleanup(self):
        self.assertEqual(self.launch()['process_handle'], 7)
        self.assertFalse(self.launch(created=0, start_status=None)['cleanup_requested'])
        row = self.launch(start_status=-1)
        self.assertTrue(row['cleanup_requested'])
        self.assertFalse(row['cleanup_verified'])
        self.assertIsNone(row['entry_candidate'])
        with self.assertRaises(ValueError):
            self.launch(created=0)

    def test_successful_start_does_not_certify_copies_or_directory(self):
        self.assertEqual(self.launch()['entry_candidate'], 0x60000000)
        self.assertIsNone(self.launch(generations=(1, 3))['entry_candidate'])
        for i in range(5):
            self.assertIsNone(self.launch(copy_results=(0,)*i + (-1,) + (0,)*(4-i))['entry_candidate'])

    def test_observer_priority_and_fifo(self):
        pair = (('fault', 8), ('register', 3))
        for index, selected in ((1, 9), (2, 9), (3, 3)):
            row = Hal.replay_paired_schedule(pair, {index: ((9, 12),)}, priority=2, outgoing=1)
            self.assertEqual(row['selected'], selected)
            self.assertFalse(row['restore_verified'] or row['receiver_selected'])

    def test_pair_without_runnable_observer(self):
        pair = (('fault', 8), ('register', 3))
        row = Hal.replay_paired_schedule(pair, {}, priority=255, outgoing=1)
        self.assertFalse(row['linked'] or row['observer_selected'])
        with self.assertRaises(ValueError):
            Hal.replay_paired_schedule(pair[:1], {}, priority=1, outgoing=1)

    def test_pending_reused_during_cancel(self):
        for result in ('timer', 'queued'):
            row = Hal.replay_cep_cancel(('retry', 'wait', result), running=True, flushed=True, late_queue=True)
            self.assertTrue(row['cancel_result'] and row['pending_after_clear'])
            self.assertFalse(row['quiet_at_return'])

    def test_idle_pending_with_running_worker(self):
        for flushed in (False, True):
            row = Hal.replay_cep_cancel(('idle',), running=True, flushed=flushed, late_queue=False)
            self.assertFalse(row['cancel_result'])
            self.assertEqual(row['quiet_at_return'], flushed)

    def test_usb_exit_and_snapshot_both_required(self):
        for exits, floor, valid in (((1,), 12, False), ((2, 1), 11, False), ((2, 1), 12, True)):
            scan = ((8, 'join'), (8, ('snapshot', floor)), (8, ('live', 13, b'new')))
            row = Hal.replay_usb_recovery((), workers=(1, 2), exits=exits, previous_floor=10,
                                          missing_through=12, epoch=7, scan=scan, loss=False)
            self.assertEqual(row['accept_events'], valid)
            self.assertEqual(row['replay'], ((13, b'new'),) if valid else ())

    def test_usb_duplicate_and_foreign_exits(self):
        for exits in ((1, 1), (1, 3)):
            with self.assertRaises(ValueError):
                Hal.replay_usb_recovery((), workers=(1, 2), exits=exits, previous_floor=10,
                                        missing_through=12, epoch=7, scan=(), loss=False)

    def test_additional_input_feedback_names(self):
        for name in (b'usb-in-ocp-raw-status', b'vbus_fault_latched', b'ibus-trip-irq',
                     b'usbin-shunt-nohm', b'ibus_rsns_cal_ppm', b'usb-in-current-sense-ratio'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_external_holder_outlives_unlink(self):
        for kind in ('sync', 'async'):
            trace = ((kind, 1), ('hold', 1), ('unlock', 1), 'detach', 'grace',
                     ('call', 1), ('return', 1), ('unlink', 1))
            row = Hal.replay_mms_retire(trace)
            self.assertEqual((row['nodes_drained'], row['holders'], row['retirement_ready']),
                             (True, (1,), False))
            row = Hal.replay_mms_retire(trace + (('put', 1),))
            self.assertTrue(row['retirement_ready'])
            self.assertFalse(row['external_refs_verified'] or row['release_allowed'])

    def test_mms_late_get_and_early_put(self):
        for trace in ((('unlock', 2), ('hold', 2)), ('detach', ('hold', 2)),
                      (('hold', 2), ('put', 2)), (('hold', 2), ('hold', 2))):
            with self.assertRaises(ValueError):
                Hal.replay_mms_retire((('sync', 2),) + trace)

    def test_trap103_return_does_not_confirm_completion(self):
        self.assertFalse(self.launch()['execution_verified'])
        for status in (None, 0, 12):
            row = self.launch(start_status=12, cleanup_status=status)
            self.assertEqual(row['cleanup_status'], status)
            self.assertTrue(row['cleanup_requested'])
            self.assertFalse(row['cleanup_verified'])
            self.assertIsNone(row['entry_candidate'])
        with self.assertRaises(ValueError):
            self.launch(cleanup_status=0)

    def test_relocation_partial_overlap_and_neighbour(self):
        for start, size in ((0xf03d61c7, 2), (0xf0103603, 1), (0xf03d8f68, 1),
                            (0xf03d8f7d, 1), (0xf03d99c0, 1), (0xf03d9b3b, 1)):
            row = self.launch(writes=((start, size),))
            self.assertTrue(row['directory_touched'])
            self.assertIsNone(row['entry_candidate'])
        row = self.launch(writes=((0xf03d61c0, 8), (0xf03d9b3c, 4)))
        self.assertEqual(row['entry_candidate'], 0x60000000)
        for span in ((0xffffffff, 2), (1, 0), (True, 1)):
            with self.assertRaises(ValueError):
                self.launch(writes=(span,))

    def test_glink_context_dispatch_after_observer(self):
        for flags, level, selected, linked in ((0, 1, 5, True), (0, 2, 3, True),
                                               (2, 1, 3, False), (0, 255, 3, False)):
            row = Hal.replay_paired_schedule((('fault', 8), ('register', 3)), {}, priority=2,
                                             outgoing=1, context=(5, flags, level, 0xfe0029fc))
            self.assertEqual((row['selected'], row['context_linked']), (selected, linked))
            self.assertFalse(row['receiver_resumed_verified'] or row['release_allowed'])

    def test_glink_context_rejects_ambiguous_identity(self):
        for tid in (3, 8, 0):
            with self.assertRaises(ValueError):
                Hal.replay_paired_schedule((('fault', 8), ('register', 3)), {}, priority=2,
                                           outgoing=1, context=(tid, 0, 1, 12))

    def test_cep_post_clear_waiters_need_final_drain(self):
        for source in ('msg', 'raw_data', 'data'):
            trace = (('enter', source), ('queue_wait', source), 'stop', 'cancel', 'return')
            row = Hal.replay_cep_shutdown(trace)
            self.assertEqual((row['pending'], row['waiting'], row['drained']), (False, 1, False))
            trace += (('finish', source),)
            self.assertFalse(Hal.replay_cep_shutdown(trace)['drained'])
            self.assertTrue(Hal.replay_cep_shutdown(trace + ('cancel', 'return'))['drained'])

    def test_cep_cannot_retire_a_different_sender(self):
        with self.assertRaises(ValueError):
            Hal.replay_cep_shutdown((('enter', 'msg'), ('queue_wait', 'msg'), ('finish', 'data')))

    def restart(self, lifecycle, loss=False):
        return Hal.replay_usb_restart((), lifecycle=lifecycle, workers=(1,), previous_floor=8,
                                      missing_through=10, epoch=2, loss=loss,
                                      scan=((3, 'join'), (3, ('snapshot', 10)), (3, ('live', 11, b'new'))))

    def test_usb_move_is_not_exit_and_join_is_not_rescan(self):
        trace = (('move', 1),)
        self.assertEqual(self.restart(trace)['waiting'], (1,))
        trace += (('exit', 1), ('join', 1), ('destroy', 1))
        self.assertEqual(self.restart(trace)['replay'], ())
        self.assertEqual(self.restart(trace + ('rescan',))['replay'], ((11, b'new'),))
        self.assertFalse(self.restart(trace + ('rescan',), True)['accept_events'])

    def test_listener_premature_destruction(self):
        for trace in ((('move', 1), ('destroy', 1)), (('exit', 1), 'rescan'), (('join', 1),)):
            with self.assertRaises(ValueError):
                self.restart(trace)

    def test_latch_and_scale_marker_variants(self):
        for marker in (b'usbin-ocp-latch-sts', b'vbus-efuse-trip-irq', b'usb-in-fault-readback',
                       b'ibus-shunt-resistance-uohm', b'usbin-rsns-scale', b'vbus-isense-gain-ppm'):
            with self.assertRaises(ValueError):
                check_input_markers(marker, 'test')

    def test_rejected_queue_can_still_leave_sender_waiting(self):
        trace = (('enter', 'msg'), ('queue', 'msg'), ('enter', 'msg'), ('reject_wait', 'msg'),
                 'stop', 'cancel', 'return')
        row = Hal.replay_cep_shutdown(trace)
        self.assertEqual((row['pending'], row['waiting'], row['drained']), (False, 1, False))
        self.assertTrue(Hal.replay_cep_shutdown(trace + (('finish', 'msg'), 'cancel', 'return'))['drained'])

    def test_private_allocation_needs_both_subscriptions_and_no_waiters(self):
        done = ('detach', 'grace')
        args = dict(allocation=(1234, 7), registered=(1234, 7), pending_topics=())
        self.assertTrue(Hal.replay_dual_device(done, done, **args)['owner_quiescent'])
        self.assertFalse(Hal.replay_dual_device(done, (), **args)['owner_quiescent'])
        for changes in (dict(registered=(1234, 6)), dict(pending_topics=('common',))):
            row = Hal.replay_dual_device(done, done, **dict(args, **changes))
            self.assertFalse(row['owner_quiescent'] or row['device_release_verified'])

    def test_first_trace_is_not_entry_confirmation(self):
        for priority, expected in ((1, 10), (2, 20), (255, 20)):
            row = Hal.replay_first_dispatch(new=(10, priority, 11, 12), current=(20, 2, 21, 22))
            self.assertEqual((row['selected'], row['trace_word'], row['continuation']),
                             (expected, expected+1, expected+2))
            self.assertFalse(row['execution_verified'])
            if priority == 255:
                self.assertIsNone(row['queued'])

    def test_deferred_notice_identity_and_priority(self):
        args = dict(handle=5, total=1, alternate_count=0, stored_handle=5, linked=True, permitted=True,
                    state=1, primary=False, counts=(2, 1), auxiliary=False, priority_pending=False,
                    waiter=True, marked=False, backlog=())
        for change, remaining, delivered in (({}, (), True), (dict(backlog=(7,)), (7,), False),
                                             (dict(waiter=False), (7,), False),
                                             (dict(priority_pending=True), (7,), False),
                                             (dict(marked=True), (), False), (dict(state=4), (), False),
                                             (dict(marked=True, backlog=(8,)), (8,), False)):
            row = Hal.replay_deferred_cleanup(7, **dict(args, **change))
            self.assertEqual((row['remaining'], row['current_delivered']), (remaining, delivered))
            self.assertFalse(row['cleanup_verified'])

    def test_successor_context_selected_once(self):
        args = dict(events=(('fault', 8), ('register', 3)), queues={}, priority=2, outgoing=1,
                    primary=(100, 1, 8, 1, 12), successor=(101, 1, 5, 1, 13), back_link=101)
        row = Hal.replay_context_chain(**args)
        self.assertEqual((row['fallback'], row['selected']), (True, 5))
        for change in (dict(successor=(100, 1, 5, 1, 13)), dict(successor=(101, 0, 5, 1, 13)),
                       dict(back_link=100)):
            with self.assertRaises(ValueError):
                Hal.replay_context_chain(**dict(args, **change))
        row = Hal.replay_context_chain(**dict(args, primary=(100, 3, 6, 1, 14), back_link=100))
        self.assertFalse(row['fallback'] or row['context_linked'])

    def test_cep_overlapping_clears_protect_new_owner(self):
        for old, new, overlap in (('msg', 'data', 8), ('raw_data', 'msg', 7), ('data', 'raw_data', 7)):
            trace = ((old, 1), ('timeout', 1), (new, 2), ('clear', 1), ('reply', 1))
            row = Hal.replay_cep_generations(trace)
            self.assertEqual((row['waiting'], row['protected'], row['stale']), ((2,), overlap, 1))
            self.assertEqual(set(row['owners'].values()), {2})
            self.assertFalse(Hal.replay_cep_generations(trace + (('reply', 2), ('clear', 2)))['owners'])

    def test_cep_rejects_early_clear_and_token_reuse(self):
        for action in ('clear', 'msg', 'data'):
            with self.assertRaises(ValueError):
                Hal.replay_cep_generations((('msg', 1), (action, 1)))

    def test_diagnostic_directory_and_wrap(self):
        from ota_policy import diagnostic_rings
        import struct
        directory = self.process_tables()[0]
        struct.pack_into('<I', directory, 0x25f8, 0xf0101000)
        struct.pack_into('<5I', directory, 36, 0xf04b1b70, 3, 0xf04b1c00, 8, 0xf04b1dc0)
        struct.pack_into('<HH', directory, 232, 0x705, 3)
        struct.pack_into('<3I', directory, 0x1c14, 1024, 1024, 8192)
        rings = diagnostic_rings(directory)
        self.assertEqual(rings, ((0xf04b1dc0, 1024), (0xf04b21c0, 1024), (0xf04b25c0, 8192)))
        for base, size in rings:
            spans = Hal.ring_copy_spans(base, size, size-4, 8)
            self.assertEqual(spans, ((base+size-4, 4), (base, 4)))
            self.assertFalse(self.launch(writes=spans)['directory_touched'])
        directory[0x1c14] ^= 1
        with self.assertRaises(ValueError):
            diagnostic_rings(directory)

    def test_relocated_ring_second_copy_hits_root(self):
        spans = Hal.ring_copy_spans(0xf03d61c8, 1024, 1020, 8)
        self.assertFalse(self.launch(writes=spans[:1])['directory_touched'])
        self.assertIsNone(self.launch(writes=spans)['entry_candidate'])
        with self.assertRaises(ValueError):
            Hal.ring_copy_spans(0xfffffff0, 1024, 1020, 8)

    def test_scan_followup_conditions(self):
        for site, found, missing in ((0xd9798, 1, 0), (0xda1d8, 0, 2)):
            self.assertFalse(Hal.replay_usb_scan_caller(site, before=found)['listen'])
            for after in (None, missing, found):
                row = Hal.replay_usb_scan_caller(site, before=missing, after=after)
                self.assertEqual((row['timeout_argument'], row['satisfied']), (10000, after == found))
                self.assertFalse(row['rescan_verified'])
            with self.assertRaises(ValueError):
                Hal.replay_usb_scan_caller(site, before=found, after=found)

    def test_independent_trip_and_shunt_variants(self):
        for name in (b'usbin-ocp-irq-latched', b'vbus-trip-status-raw', b'usb-in-efuse-status',
                     b'ibus-shunt-ratio-ppm', b'usbin-rsense-scale', b'usb-in-shunt-uohm'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_listener_retries_reuse_the_deadline(self):
        events = ((100, 'error'), (600, 'ready'), 'discard', 'continue', 'empty', (10000, 'timeout'))
        row = Hal.replay_usb_scan_wait(0xd9798, 0, events)
        self.assertEqual((row['state'], row['budgets']), ('done', (9900, 9400, 0)))
        self.assertFalse(row['completion_verified'] or row['rescan_verified'])
        self.assertEqual(Hal.replay_usb_scan_wait(0xda1d8, 2, ((10001, 'expired'),))['budgets'], ())

    def test_invalid_listener_retry(self):
        for events in (((0, 'ready'), 'stop', 'continue'), ((30, 'error'), (20, 'ready')),
                       ((10001, 'ready'),), ('discard',)):
            with self.assertRaises(ValueError):
                Hal.replay_usb_scan_wait(0xd9798, 0, events)

    def test_late_reply_after_last_sender_cleared(self):
        row = Hal.replay_cep_generations((('msg', 8), ('timeout', 8), ('clear', 8), ('reply', 8)))
        self.assertEqual((row['stale'], row['waiting'], row['owners']), (1, (), {}))
