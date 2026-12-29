"""Host-only fault injection for the waffle HAL. No vendor code runs."""
import struct
import unittest

from controller.link import Reply
from controller.waffle_hal import WaffleHal as Hal
from input_markers import check_input_markers


class HandoffTests(unittest.TestCase):
    def test_array_and_cached_callback_generations(self):
        args = dict(checked=(1, 1), cached=(1, 1), current=(1, 1), captured=(2, 1),
                    installed=(2, 1), model=53, observed=1, status=0)
        self.assertEqual(Hal.replay_pt_generation(**args)['candidate_bit'], 1)
        for change in (dict(current=None), dict(current=(1, 2)), dict(checked=(3, 1)),
                       dict(installed=None), dict(installed=(2, 2)), dict(cached=(1, 2))):
            row = Hal.replay_pt_generation(**(args | change))
            self.assertEqual(row['returned'], 1)
            self.assertIsNone(row['candidate_bit'])
            self.assertFalse(row['same_generation'] or row['trip_verified'] or row['latch_clear_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_pt_generation(**(args | dict(captured=(2, False))))

    def test_method82_shared_source_snapshots(self):
        args = dict(raw=None, status=11, following=((49, 34, None, 0), (52, 8, 900, 0)),
                    source=(1, 1), copied=(1, 1), allocation=(2, 1), copy_result=0,
                    tx_result=0, callback=(2, (2, 1)))
        for times, expected, origin in (
                ((0, 0, 0, 0), (48, 24, 0, 512), 0),
                ((0, 0, 0, 1), (48, 24, 0, 0), 0),
                ((1, 1, 1, 1), (49, 34, 0, 0), 0),
                ((0, 0, 2, 2), (48, 24, 900, 0), 2)):
            row = Hal.replay_property24_copy(**args, samples=times)
            self.assertEqual(row['allocated_bytes'], 40)
            self.assertEqual(row['sampled_fields'], expected)
            self.assertEqual(row['value_origin'], origin)
            self.assertEqual(row['mixed'], times[0] != times[-1])
            self.assertFalse(row['delivery_verified'] or row['exact_length_verified'])
            self.assertFalse(row['original_sample_candidate'])
        success = args | dict(raw=1, status=0)
        self.assertTrue(Hal.replay_property24_copy(**success)['original_sample_candidate'])
        late = Hal.replay_property24_copy(**success, samples=(0, 0, 0, 1))
        self.assertFalse(late['original_sample_candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_property24_copy(**args, samples=(0, 0, 0, 3))

    def test_method82_rejection_and_nonnegative_return(self):
        for result, tx, freed in ((-1, None, True), (0, -1, True), (1, 0, False)):
            row = Hal.replay_property24_copy(raw=1, status=0, source=(1, 1), copied=(1, 2),
                                             allocation=(2, 1), copy_result=result, tx_result=tx,
                                             callback=None)
            self.assertEqual(row['inline_free'], freed)
            self.assertFalse(row['source_matches'] or row['release_allowed'])

    def test_glink_rearm_after_poll(self):
        poll = Hal.replay_transport_poll(queue=1, results=((False, None),), pending=True)
        self.assertTrue(poll['notification_attempted'])
        for pending, queued in ((False, bool(poll['remaining'])), (True, False)):
            row = Hal.replay_glink_rearm(capacity=64, cursor=0, reader=0, pending=pending, queued=queued)
            self.assertTrue(row['pending'])
            self.assertIsNone(row['command13_fits'])

    def test_glink_peer_cursor_resampled(self):
        args = dict(capacity=64, cursor=48, pending=False, queued=False)
        for retry, fits in ((63, False), (0, True), (64, False), (48, True)):
            row = Hal.replay_glink_rearm(**args, reader=16, retry_reader=retry)
            self.assertTrue(row['pending'])
            self.assertEqual(row['command13_fits'], fits)
        for reader, budget in ((17, 1), (48, 32)):
            row = Hal.replay_glink_rearm(**args, reader=reader)
            self.assertEqual(row['payload_budget'], budget)
            self.assertFalse(row['pending'])
        with self.assertRaises(ValueError):
            Hal.replay_glink_rearm(**args, reader=16)

    def test_glink_reset_after_control_rejection(self):
        for reset, count in ((False, 0), (True, 0), (True, 2)):
            row = Hal.replay_control_requeue(command_ok=False, reset=reset, arrivals=count)
            self.assertEqual(row['enqueue_status'], 0)
            self.assertEqual(row['remaining'], count if reset else 1)
            self.assertFalse(row['callbacks_drained'])

    def test_first_attach_shared_count(self):
        for a, b in ((0, 1), (1, 0)):
            self.assertEqual(Hal.replay_dal_first_attach((a, a, b, b))['initializers'], (a,))
            for tail in ((a, b), (b, a)):
                self.assertEqual(Hal.replay_dal_first_attach((a, b) + tail)['initializers'], ())
        with self.assertRaises(ValueError):
            Hal.replay_dal_first_attach((0, 1, 1, 1))

    def test_trap_number_does_not_select_vector(self):
        for offset, target in ((8, 0xfe001550), (32, 0xfe001790)):
            row = Hal.replay_trap39_vector(evb=0xfe001400, offset=offset)
            self.assertEqual(row['target'], target)
            self.assertEqual(row['save_candidate'], offset == 32)
            self.assertFalse(row['actual_vector_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_trap39_vector(evb=0xfe001400, offset=39)

    def test_passthrough_status_is_not_an_independent_trip(self):
        for model, register in ((53, 0x2710), (57, 0x2710), (89, 0x2410)):
            for byte in (0, 1, 0xfe, 0xff):
                row = Hal.replay_pt_overcurrent(model=model, status=0, observed=byte)
                self.assertEqual((row['register'], row['candidate_bit']), (register, byte & 1))
                self.assertFalse(row['input_direction_verified'] or row['trip_verified'])

    def test_passthrough_missing_and_error_defaults(self):
        run = Hal.replay_pt_overcurrent
        self.assertEqual(run(model=None)['returned'], 0)
        skipped = run(model=84, status=0, observed=1)
        self.assertEqual(skipped['returned'], 1)
        self.assertIsNone(skipped['register'])
        self.assertIsNone(skipped['candidate_bit'])
        for status, byte, returned in ((0, None, 1), (512, None, 1), (512, 0, 0), (11, 1, 1)):
            row = run(model=89, status=status, observed=byte)
            self.assertEqual(row['returned'], returned)
            self.assertIsNone(row['candidate_bit'])
        with self.assertRaises(ValueError):
            run(model=None, status=0)
        with self.assertRaises(ValueError):
            run(model=71, status=0, observed=1)

    def test_failed_property24_is_not_a_zero_reading(self):
        for status in (1, 512, 0xffff):
            failed = Hal.replay_property24_buffer(raw=None, status=status)
            self.assertEqual(failed['original'], Reply(48, 24, 0, 512))
            self.assertFalse(failed['sample_available'])
            row = Hal.replay_output_query(soccp=False, sent=True, cached=1, request_epoch=2,
                                          received=((2, failed['original']),))
            self.assertEqual(row['cached'], 1)
            self.assertFalse(row['updated'] or row['completed'])
        zero = Hal.replay_property24_buffer(raw=0, status=0)
        self.assertEqual(zero['original'], Reply(48, 24, 0, 0))
        self.assertTrue(zero['sample_available'])

    def test_property24_delayed_observation_across_ack_and_other_reads(self):
        following = ((49, 34, None), (52, 8, 900), (53, 8, None))

        def observe(after):
            return Hal.replay_property24_buffer(raw=1, status=0, following=following,
                                                sampled_after=after)
        self.assertFalse(observe(0)['reused'])
        ack = observe(1)
        self.assertTrue(ack['reused'] and ack['value_retained'])
        self.assertEqual(ack['observed']['opcode'], 49)
        self.assertTrue(ack['observed']['stale_word'])
        for after in (2, 3):
            row = observe(after)
            self.assertEqual(row['observed']['word16'], 900)
            self.assertFalse(row['value_retained'] or row['delivery_verified'])
        with self.assertRaises(ValueError):
            observe(4)

    def test_scan_modes_do_not_override_ready(self):
        run = Hal.replay_scan_entry
        for modes in ((15,), (9, 16)):
            for ready in (True, False):
                row = run(skip=True, modes=modes, prerequisites=(0,)*4, ready=ready)
                self.assertTrue(row['entered'])
                self.assertEqual(row['scan'], not ready)
                self.assertFalse(row['retry_verified'])
        self.assertFalse(run(skip=True, modes=(16, 15), prerequisites=(0,), ready=False)['entered'])
        self.assertTrue(run(skip=False, modes=(0, 0), prerequisites=(0,)*4, ready=False)['scan'])

    def test_scan_prerequisite_failures_stop_before_registration(self):
        for i in range(4):
            row = Hal.replay_scan_entry(skip=False, modes=(15,) if i else (),
                                        prerequisites=(0,)*i + (1,), ready=False)
            self.assertFalse(row['scan'] or row['entered'])
        for modes, statuses in (((15, 16), (0,)*4), ((16,), (0,)), ((15,), (0, 1, 0))):
            with self.assertRaises(ValueError):
                Hal.replay_scan_entry(skip=True, modes=modes, prerequisites=statuses, ready=False)

    def test_transport_poll_can_return_zero_with_a_pending_head(self):
        for result in ((True, False), (False, None)):
            poll = Hal.replay_transport_poll(queue=3, results=((True, None), result), pending=True)
            self.assertEqual((poll['retired'], poll['remaining']), (1, 2))
            self.assertTrue(poll['notification_attempted'] and poll['publish_attempted'])
            self.assertEqual(poll['cursor_restored'], result[0])
            close = Hal.replay_transport_close(connected=True, close_status=0,
                                               polls=((False, poll['poll_status']),), callbacks=())
            self.assertTrue(close['unregister_attempted'])
            self.assertFalse(close['callback_drain_verified'] or poll['callbacks_drained'])
        for invalid in ((), ((False, True),), ((False, None), (True, None))):
            with self.assertRaises(ValueError):
                Hal.replay_transport_poll(queue=2, results=invalid, pending=True)

    def test_transport_poll_empty_and_recycled_heads(self):
        for size in (0, 2):
            row = Hal.replay_transport_poll(queue=size, results=((True, True),)*size, pending=False)
            self.assertEqual(row['retired'], size)
            self.assertEqual(row['publish_attempted'], bool(size))
            self.assertFalse(row['callbacks_drained'] or row['notification_attempted'])

    def test_dal_attach_before_device_clear(self):
        serial = Hal.replay_dal_init_window(interleave=False)
        race = Hal.replay_dal_init_window(interleave=True)
        self.assertTrue(serial['balanced'])
        self.assertEqual((race['device'], race['driver'], race['client']), (1, 2, 2))
        self.assertFalse(race['balanced'] or race['overlap_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_dal_init_window(interleave=1)

    def test_sdam_error_record_key_collision_and_wrap(self):
        key = (1, 0, 7, 0x2646, 1)

        def run(current, status=11):
            return Hal.replay_sdam_error(started=key, current=current, status=status,
                                         count=65535, cursor=4, attempts=257)
        for status in (11, 25, 27, 30, 31):
            row = run(key, status)
            self.assertEqual((row['slot'], row['attempt_byte']), (0, 1))
            self.assertEqual(row['counter'], 0 if status <= 30 else 65535)
            self.assertFalse(row['attribution_verified'])
        for i in range(5):
            row = run(key[:i] + (key[i] ^ 1,) + key[i+1:])
            self.assertTrue(row['mismatch_flag'])
            self.assertIsNone(row['recorded_status'])
            self.assertEqual((row['counter'], row['slot'], row['returned']), (65535, 0, 11))

    def test_trap39_vector_and_saved_continuation(self):
        def run(ssr, inherited, pc=0x600102ac):
            return Hal.replay_trap39_entry(ssr=ssr, inherited=inherited, elr=pc, r28=1,
                                           thread40=128, r7=9, sp=16, trapped=(1, 1),
                                           restored=(1, 2), pc=pc, link=0x6000c708)
        for vector in range(3):
            row = run(0, vector)
            self.assertEqual((row['vector'], row['initial_entry']), (vector, 0xfe004679))
            self.assertTrue(row['saved_continuation'])
            self.assertFalse(row['context_matches'] or row['save_path_verified'])
        self.assertEqual(run(1 << 19, 255)['vector'], 0)
        self.assertFalse(run(0, 1, 0x600102b8)['saved_continuation'])
        with self.assertRaises(ValueError):
            run(0, 3)

    def test_property24_exact_one_and_failure(self):
        for raw in range(256):
            reply = Hal.property24_reply(raw=raw, status=0)
            self.assertEqual(reply, Reply(48, 24, int(raw == 1)))
        self.assertIsNone(Hal.property24_reply(raw=None, status=512))
        with self.assertRaises(ValueError):
            Hal.property24_reply(raw=1, status=512)

    def test_output_query_late_same_index_can_update_cache(self):
        for soccp, reply in ((False, Hal.property24_reply(raw=1, status=0)), (True, Reply(769, 70, 1))):
            for epoch in (1, 2):
                row = Hal.replay_output_query(soccp=soccp, cached=0, sent=True,
                                              request_epoch=2, received=((epoch, reply),))
                self.assertTrue(row['completed'] and row['updated'] and row['host_boolean'])
                self.assertEqual(row['matched_in_lab'], epoch == 2)
                self.assertFalse(row['freshness_verified'] or row['trip_verified'])

    def test_output_query_unrelated_completion_and_skipped_send(self):
        def run(*events, sent=True):
            return Hal.replay_output_query(soccp=False, cached=2, sent=sent,
                                           request_epoch=2, received=events)
        self.assertTrue(run(sent=False)['host_boolean'])
        for rx in (Reply(48, 23, 0), Reply(49, 24, 0), Reply(769, 70, 0)):
            row = run((2, rx))
            self.assertTrue(row['host_boolean'] and row['completed'])
            self.assertFalse(row['updated'])
        for rx in (Reply(48, 24, 0, 512), Reply(48, 70, 0), Reply(48, 24, 0, size=23)):
            self.assertIsNone(run((2, rx))['host_boolean'])
        with self.assertRaises(ValueError):
            run((2, Reply(48, 24, 0)), (2, Reply(49, 24, 0)))

    def test_repeated_device7_scan_with_equal_sid(self):
        fail = (1, (8,), b'')

        def scan(index, model):
            ok = (1, (1,), bytes((1, 2, 3, 4, 5, model, 2)))
            return (fail,)*index + (ok,) + (fail,)*(12-index)

        first = scan(7, 71)
        for reset in ('none', 'count', 'cold'):
            row = Hal.replay_charger_rescan(first, scan(6, 32), reset=reset)
            self.assertEqual(row['residual'], reset != 'cold')
            self.assertEqual(row['sid'], 0 if reset == 'cold' else 7)
            self.assertFalse(row['rewritten'] or row['binding_verified'])
        row = Hal.replay_charger_rescan(first, scan(7, 32), reset='count')
        self.assertEqual((row['sid'], row['table'], row['rewritten']), (7, 0x7e90, True))
        failed = Hal.replay_charger_rescan(first, (fail,)*14, reset='none')
        self.assertEqual((failed['sid'], failed['model'], failed['table']), (7, 92, None))

    def test_transport_close_poll_and_unchecked_release(self):
        row = Hal.replay_transport_retirement(connected=True, close_status=0,
                                              polls=((True, 0), (False, -8), (False, 0)),
                                              callbacks=('post', 'start', 'stop', 'retire'),
                                              list_hit=False, free_status=2**63+2)
        self.assertEqual((row['unlink_status'], row['running'], row['rejected']), (-1, 1, 1))
        self.assertTrue(row['free_attempted'])
        self.assertEqual((row['provider_status'], row['wrapper_status']), (0, 0))
        self.assertFalse(row['host_retired'] or row['callback_drain_verified'])
        clean = Hal.replay_transport_retirement(connected=False, close_status=None, polls=(),
                                                callbacks=('stop', 'retire'), list_hit=True, free_status=0)
        self.assertTrue(clean['host_retired'])
        self.assertFalse(clean['unregister_verified'])

    def test_transport_close_refusal_and_unfinished_poll(self):
        for status, polls, expected in ((-7, (), 0), (0, ((True, 0),)*1024, None)):
            row = Hal.replay_transport_close(connected=True, close_status=status, polls=polls,
                                             callbacks=())
            self.assertFalse(row['unregister_attempted'])
            self.assertEqual(row['wrapper_status'], expected)
        with self.assertRaises(ValueError):
            Hal.replay_transport_close(connected=True, close_status=0, callbacks=(),
                                       polls=((False, 0), (True, 0)))

    def test_uart_rate_errors_are_hidden_by_dispatch(self):
        for rate, clock in ((115200, 7372800), (3000000, 48000000)):
            for result in (0, 1, 256):
                row = Hal.replay_uart_rate(rate=rate, callback=True, busy=(True, False), result=result)
                self.assertEqual(row['callback_clock'], clock)
                self.assertEqual(row['helper_status'] == 0, result == 1)
                self.assertEqual(row['dispatch_status'], 0)
                self.assertFalse(row['wire_complete'])
        self.assertTrue(Hal.replay_uart_rate(rate=0, callback=True)['helper_status'])
        self.assertIsNone(Hal.replay_uart_rate(rate=115200, callback=True, busy=(True,))['dispatch_status'])
        with self.assertRaises(ValueError):
            Hal.replay_uart_rate(rate=115200, callback=False, result=1)

    def test_trap39_save_and_resume_are_distinct(self):
        for pc in (0x600102ac, 0x600102b8):
            row = Hal.replay_lock_save(elr=0x600102ac, r28=9, thread40=128, r7=9, sp=16,
                                       trapped=(100, 1), restored=(100, 1), pc=pc, link=0x6000c708)
            self.assertEqual(row['saved_pc'], 0x600102ac)
            self.assertEqual(row['slot_changed'], pc != row['saved_pc'])
            self.assertFalse(row['save_path_verified'] or row['resumed_verified'])

    def test_charger_initializer_and_device_are_separate(self):
        fail = (1, (8,), b'')

        def run(model, phase, index=7):
            ok = (1, (1,), bytes((1, 2, 3, 4, 5, model, 2)))
            reads = (fail,)*index + (ok,) + (fail,)*(12-index)
            return Hal.replay_charger_row7(bytes(113), reads, selected=index,
                                           phase=phase, prior=(0x7e90, 3, True))

        for model, table in ((32, 0x7e90), (41, 0x7ef8), (46, 0x7e90), (50, 0x7f60),
                             (71, 0x7fc8), (76, 0x8030), (89, 0x8030)):
            row = run(model, 'active', 0)
            self.assertEqual((row['peripheral'], row['device'], row['table'], row['sid']),
                             (7, 0, table, 0))
            self.assertFalse(row['binding_verified'])
        for phase, expected in (('table', (0x7fc8, 3, True)), ('sid', (0x7fc8, 7, True)),
                                ('unlink', (None, 7, True)), ('inactive', (None, 7, False))):
            row = run(71, phase)
            self.assertEqual((row['table'], row['sid'], row['active']), expected)
        with self.assertRaises(ValueError):
            run(68, 'active')

    def test_charger_skipped_scan_can_retain_old_sid(self):
        previous = bytearray(113)
        previous[57], previous[63] = 71, 11
        fail = (1, (8,), b'')
        ok = (1, (1,), bytes((1, 2, 3, 4, 5, 71, 2)))
        row = Hal.replay_charger_row7(bytes(previous), (fail,)*6 + (ok,) + (fail,)*6,
                                       selected=7, phase='active')
        self.assertFalse(row['rewritten'])
        self.assertEqual((row['sid'], row['register']), (11, 0x2646))

    def test_enable_getter_is_not_a_trip_sensor(self):
        for table in (0x7e90, 0x7ef8, 0x7f60, 0x7fc8, 0x8030):
            slots = ((table, 1),)*3

            def read(trace=slots, sid=7, status=0, output=1):
                return Hal.replay_enable_readback(write=(1, slots, 7), read=(trace, sid),
                                                  status=status, output=output, previous=1)
            row = read()
            self.assertEqual(row['read_register'], 0x1042 if table < 0x7f60 else 0x2646)
            self.assertTrue(row['agrees'])
            self.assertFalse(row['write_confirmed'] or row['trip_verified'])
            self.assertIs(read(output=0)['agrees'], False)
            failed = read(status=512, output=None)
            self.assertEqual(failed['stored'], 1)
            self.assertIsNone(failed['agrees'])
            for changed in (read(sid=3), read(((table, 2),)*3), read(((table, 2),)+slots[1:])):
                self.assertIsNone(changed['agrees'])
            with self.assertRaises(ValueError):
                read(status=512)
            with self.assertRaises(ValueError):
                read((None,), None)

    def test_glink_counter_width_and_reply_limit(self):
        run = Hal.replay_glink_poll
        for stage in ('link', 'open', 'submit', 'tx', 'close'):
            row = run(stage=stage, retries=999, completed=False)
            self.assertEqual((row['counter'], row['wraps'], row['waiting']), (231, 3, True))
            row = run(stage=stage, retries=1024, completed=True)
            self.assertEqual(row['counter'], 0)
            self.assertFalse(row['timeout_branch'] or row['waiting'] or row['drained_verified'])
        self.assertTrue(run(stage='reply', retries=1000, completed=False)['timeout_branch'])
        self.assertFalse(run(stage='reply', retries=999, completed=True)['timeout_branch'])
        with self.assertRaises(ValueError):
            run(stage='reply', retries=1000, completed=True)

    def test_glink_notifications_around_clear(self):
        rx = (0x800a, 49, 24)
        row = Hal.replay_notification_clear(before=(rx, rx), racing=((0x800a, 7, 16, 3),),
                                            late=(rx, (0x800b, 19, 16, 128)))
        self.assertTrue(row['observed'] and row['pending_after_clear'])
        self.assertEqual((row['coalesced'], row['cleared_unseen'], row['next_submit_clears']),
                         (1, 1, 1))
        self.assertFalse(row['drained_verified'])

    def test_uart_indirect_control_is_not_tx_completion(self):
        run = Hal.replay_serial_control
        self.assertTrue(run(source=0x28b84, event=1, busy=(True,))['waiting'])
        row = run(source=0x28b84, event=1, busy=(True, False))
        self.assertEqual(row['target'], 0x28364)
        self.assertFalse(row['waiting'] or row['tx_refill'] or row['wire_complete'])
        self.assertEqual(run(source=0x28bac, event=2, subtype=1)['target'], 0x28434)
        self.assertIsNone(run(source=0x28bac, event=2, subtype=2)['command'])
        with self.assertRaises(ValueError):
            run(source=0x28b84, event=1, busy=(False, True))

    def test_refill_failure_does_not_reset_enumeration(self):
        for warm in (False, True):
            for error in (11, 25, 27):
                row = Hal.replay_sdam_refill(warm=warm, enumerated=True,
                                             entries=((0, None), (0x70700, error), (0x21200, 0)))
                self.assertEqual((row['failed'], row['scan_status']), ((1,), 0))
                self.assertEqual(row['setup_repeated'], not warm)
                self.assertFalse(row['enumerate_if_called'] or row['binding_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_sdam_refill(warm=True, enumerated=False, entries=((0, 0),))

    def test_trap_caller_requires_the_same_saved_context(self):
        for r7, pc in ((8, 0x600102b8), (9, 0x600102ac)):
            def run(generation=1, link=0x6000c708):
                return Hal.replay_lock_resume(r7=r7, sp=16, trapped=(100, 1),
                                              restored=(100, generation), pc=pc, link=link)
            row = run()
            self.assertTrue(row['caller_matches'])
            self.assertFalse(row['lock_recovered'] or row['resumed_verified'])
            self.assertFalse(run(2)['caller_matches'])
            self.assertFalse(run(link=0x60001734)['caller_matches'])

    def test_dal_two_attach_interleavings(self):
        run = Hal.replay_dal_increments
        serial = run(initial=(1,)*3, order=(0,)*6 + (1,)*6)
        self.assertEqual((serial['counts'], serial['lost']), ((3,)*3, ()))
        race = run(initial=(1,)*3, order=(0, 1)*6)
        self.assertEqual((race['counts'], race['lost']), ((2,)*3, (0, 1, 2)))
        self.assertFalse(race['runtime_overlap_verified'])
        with self.assertRaises(ValueError):
            run(initial=(1,)*3, order=(0,)*12)

    def test_platform_old_handle_and_last_driver_reference(self):
        run = Hal.replay_platform_refs
        final = run(counts=(1, 1, 1))
        self.assertEqual(final['callbacks'], (0x140c5c,))
        self.assertTrue(final['device_cleared'] and final['client_unlinked'])
        shared = run(counts=(1, 1, 1), attach=True)
        self.assertEqual(shared['before_release'], (2, 2, 2))
        self.assertEqual(shared['counts'], (1, 1, 1))
        self.assertFalse(shared['callbacks'] or shared['readers_drained'])
        wrapped = run(counts=(0xffffffff,)*3, attach=True)
        self.assertTrue(wrapped['skipped'])
        self.assertFalse(wrapped['client_unlinked'] or wrapped['cache_invalidated'])

    def test_property34_mask_for_each_static_table(self):
        for table in (0x7e90, 0x7ef8, 0x7f60, 0x7fc8, 0x8030):
            for enabled in (False, True):
                tx = Hal.replay_charger_enable(enable=enabled, ready=True, poll_status=0)
                self.assertEqual(tx['sent'][4], 34)
                row = Hal.replay_property34(value=tx['sent'][5], snapshots=((table, 1),)*3,
                                            sid=5, observed=0xab)
                self.assertEqual(row['register'], 0x1042 if table < 0x7f60 else 0x2646)
                self.assertEqual(row['proposed'], 0xaa | int(enabled))
                self.assertFalse(row['binding_verified'] or row['hardware_verified'])

    def test_property34_reload_and_unavailable_read(self):
        a, b = (0x7e90, 1), (0x7fc8, 2)
        for last in (b, (0x7e90, 2)):
            row = Hal.replay_property34(value=0x100, snapshots=(a, a, last), sid=7, observed=3)
            self.assertTrue(row['table_changed'])
            self.assertEqual(row['register'], 0x2646 if last == b else 0x1042)
            self.assertEqual(row['proposed'], 2)
        for slots in ((None,), (a, None), (a, b, None), (a, a, b)):
            row = Hal.replay_property34(value=1, snapshots=slots,
                                        sid=None if slots[-1] is None else 7, observed=None)
            self.assertIsNone(row['proposed'])
        with self.assertRaises(ValueError):
            Hal.replay_property34(value=0, snapshots=(a, None, b), sid=7, observed=2)

    def test_other_notifications_share_enable_wait(self):
        def run(rx):
            return Hal.replay_charger_enable(enable=True, ready=True, poll_status=0, misses=2, rx=rx)
        for owner, op in ((0x800a, 7), (0x800b, 19)):
            for code in (0, 127, 128, 129, 130, 131):
                row = run((owner, op, 16, code))
                excluded = 128 <= code <= 130
                self.assertEqual(row['returned'], 0x8000000000000007 if excluded else 0)
                self.assertEqual(row['misses'], 0 if excluded else 2)
                self.assertFalse(row['logged_fields'] or row['reply_correlated'])
        self.assertTrue(run((0x800a, 7, 20))['signalled'])
        with self.assertRaises(ValueError):
            run((0x800a, 7, 16))

    def test_sdam_owner_flag_after_clear_or_reuse(self):
        for cleared in (True, False):
            for bit in (0, 1):
                row = Hal.replay_sdam_owner(prior=0xff, removed=cleared,
                                            owner_word=0x93, mapping_word=bit << 24)
                self.assertEqual(row['byte'], 0xc3 | (32 if bit or not cleared else 0))
                self.assertEqual(row['lookup_owner'], 3)
                self.assertEqual(row['retained_bit5'], not cleared and not bit)
                self.assertFalse(row['coherent_snapshot'] or row['rollback_verified'])

    def test_overwritten_sid_record_can_pass_presence_check(self):
        def replay(count):
            return Hal.replay_sid_record(bank=1, sid=13, count_byte=count,
                                         record_index=0, before=(0, 0, 0, 0))
        self.assertFalse(replay(2)['record_present'])
        row = replay(3)
        self.assertEqual(row['record'], (14, 15, 0, 0))
        self.assertTrue(row['record_present'])
        self.assertFalse(row['binding_verified'] or row['measurement_verified'])

    def test_lock_trap_unsigned_frame_boundary(self):
        for sp, r7, expected in ((16, 8, True), (16, 9, False), (4, 0xfffffffc, True),
                                 (4, 0xffffffff, False)):
            row = Hal.replay_lock_trap(sp=sp, r7=r7)
            self.assertEqual(row['trap'], 0x102b4 if expected else 0x102a8)
            self.assertEqual(row['fallthrough'], row['trap']+4)
            self.assertFalse(row['resumed_verified'] or row['release_allowed'])

    def test_dal_replacement_keeps_old_detach_independent(self):
        devices = (None, 4) + (None,)*30
        for tagged, refs, offsets in ((False, 1, (24, 8)), (True, 1, (8,)), (False, 2, (8,))):
            row = Hal.replay_dal_replacement(devices=devices, properties=devices, device_key=4,
                                             property_key=4, cached=15, replacement=5,
                                             tagged=tagged, references=refs)
            self.assertEqual(row['devices'][:2], (5, None))
            self.assertEqual(row['old_callbacks'], offsets)
            self.assertEqual(row['cached'], 15)
            self.assertFalse(row['old_handle_validated'] or row['readers_drained'])

    def test_serial_interrupt_refill_precedes_completion(self):
        def run(*events, busy=False, callback=True):
            return Hal.replay_serial_tx(length=10, depth=2, occupied=1, busy=busy,
                                        callback=callback, interrupts=events)
        partial = run()
        self.assertEqual((partial['reported'], partial['staged']), (8, 4))
        self.assertTrue(partial['active'])
        self.assertFalse(partial['irq_registration_verified'])
        done = run((0x400c0001, 1))
        self.assertEqual(done['ack_masks'], (0x40000001,))
        self.assertEqual((done['callback_count'], done['remaining']), (8, 2))
        self.assertFalse(done['active'] or done['wire_complete'])
        self.assertEqual(run((1, 1))['callback_count'], 4)
        self.assertEqual(run((1 << 30, 0), (1, 2))['callback_count'], 8)
        self.assertEqual(run(busy=True, callback=False)['reported'], 0)
        self.assertIsNone(run((1, 1), callback=False)['callback_count'])
        with self.assertRaises(ValueError):
            run((1, 2), (1, 0))

    def test_sc8517_disable_can_return_zero_without_send(self):
        query = Hal.replay_sc8517_consumer(site=0x169628, checks=((0, 1), (0, 1)),
                                           supported=True, opened=True, reads=((0, 1, 0),))
        self.assertTrue(query['disable_requested'])
        row = Hal.replay_charger_enable(enable=False, ready=False)
        self.assertEqual(row['returned'], 0)
        self.assertIsNone(row['sent'])
        self.assertFalse(row['hardware_verified'])

    def test_glink_enable_shared_notification_and_timeout_counter(self):
        def run(misses, length=None, status=0):
            return Hal.replay_charger_enable(enable=False, ready=True, misses=misses,
                                             rx=None if length is None else (0x800a, 49, length),
                                             poll_status=status)
        first = run(0)
        self.assertEqual(first['sent'], (0x800a, 1, 49, 0, 34, 0))
        self.assertEqual((first['returned'], first['misses']), (0, 1))
        short = run(first['misses'], 20)
        self.assertTrue(short['signalled'])
        self.assertFalse(short['logged_fields'] or short['reply_correlated'])
        self.assertEqual(short['misses'], 1)
        second = run(short['misses'])
        third = run(second['misses'])
        self.assertEqual((third['returned'], third['misses']), (0x8000000000000007, 0))
        self.assertTrue(run(0, 24)['logged_fields'])
        self.assertEqual(run(0, 24, 1)['returned'], third['returned'])

    def test_sdam_sid_match_survives_owner_miss_and_bypasses_remap(self):
        def lookup(*rows, head=0, transfer=3):
            records = b''.join(struct.pack('<BB2xH', *row) for row in rows)
            return Hal.replay_sdam_lookup(head=head, records=records, sid=7, owner=3,
                                          transfer_owner=transfer)
        miss = lookup((7, 1, 1), (7, 2, 1024))
        self.assertEqual((miss['status'], miss['transfer_channel']), (0, 1))
        self.assertFalse(miss['owner_match'] or miss['remap_candidate'])
        changed = lookup((7, 3, 1), (7, 3, 1024), transfer=4)
        self.assertEqual(changed['transfer_channel'], 0)
        self.assertTrue(changed['owner_match'] and changed['owner_changed'])
        self.assertFalse(changed['binding_verified'])
        for row in (lookup(head=1024), lookup((6, 3, 1024))):
            self.assertEqual(row['status'], 28)
            self.assertTrue(row['remap_candidate'])
        for row in (lookup((7, 1, 0)), lookup((6, 3, 1))):
            self.assertIsNone(row['status'])
            self.assertIsNone(row['transfer_channel'])

    def test_sdam_mapping_before_software_replacement(self):
        for remove, install in ((False, None), (True, False), (True, True)):
            row = Hal.replay_sdam_remap(sid=7, address=0x1234, owner=3, enabled=True,
                                         status=28, mapping_written=True, remove_ok=remove,
                                         install_ok=install)
            self.assertEqual((row['owner_bits'], row['mapping']), (3, 0x71200))
            self.assertEqual(row['lookup_required'], bool(install))
            self.assertEqual(row['partial_update'], not install)
            self.assertFalse(row['binding_verified'] or row['release_allowed'])
        row = Hal.replay_sdam_remap(sid=7, address=1, owner=3, enabled=True, status=8,
                                     mapping_written=False, remove_ok=None, install_ok=None)
        self.assertIsNone(row['mapping'])

    def test_sid_spill_can_change_model_and_count_independently(self):
        def read(count, index=0, bank=1):
            return Hal.replay_sid_record(bank=bank, sid=13, count_byte=count,
                                         record_index=index, before=(30, 2, 3, 1))
        self.assertTrue(read(1)['model_branch_30'])
        self.assertEqual(read(0)['record'], (14, 2, 3, 1))
        self.assertFalse(read(0)['model_branch_30'])
        self.assertEqual(read(5)['count_limit'], 17)
        self.assertEqual(read(6, 1)['record'], (18, 2, 3, 1))
        self.assertEqual(read(16, bank=0)['record'], (28, 2, 3, 1))
        self.assertFalse(read(5)['binding_verified'])

    def test_adsp_retry_clears_require_separate_evidence(self):
        for clears, unresolved in (((), (36, 72)), ((36,), (72,)), ((36, 72), ())):
            row = Hal.replay_adsp_retry_slots(failed_at='bind76', cleared=clears)
            self.assertTrue(row['init_attempt'])
            self.assertEqual(row['unresolved'], unresolved)
            self.assertFalse(row['fresh_object_verified'] or row['unregister_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_adsp_retry_slots(failed_at='allocate72', cleared=(72,))

    def test_dal_removal_first_match_and_last_result(self):
        empty = (None,)*32
        duplicates = (9,) + (None,)*30 + (9,)
        for devices, properties, first, last in ((empty, duplicates, -1, 0),
                                                 (duplicates, empty, 0, -1)):
            row = Hal.replay_dal_removal(devices=devices, properties=properties,
                                         device_key=9, property_key=9, cached=15)
            self.assertEqual((row['device_status'], row['returned']), (first, last))
            self.assertEqual(row['properties' if first else 'devices'], empty[:-1]+(9,))
            self.assertEqual(row['cached'], 15)
            self.assertFalse(row['readers_drained'] or row['cache_invalidated'])

    def test_serial_table_precedes_callback(self):
        rows = [Hal.replay_serial_publication(phase=i) for i in range(6)]
        for i, field in enumerate(('counted', 'name_visible', 'version_visible',
                                   'table_visible', 'callback_visible'), 1):
            self.assertEqual([r[field] for r in rows], [False]*i + [True]*(6-i))
        self.assertEqual([i for i, r in enumerate(rows) if r['null_slot_window']], [4])
        with self.assertRaises(ValueError):
            Hal.replay_serial_publication(phase=6)

    def test_serial_fifo_partial_and_tail(self):
        for level, staged, control in ((0, 7, 0x620), (1, 4, 0x61c), (2, 0, 0x61c)):
            row = Hal.replay_serial_fifo(requested=7, depth=2, occupied=level)
            self.assertEqual((row['reported'], row['staged'], row['control_offset']),
                             (7, staged, control))
            self.assertFalse(row['wire_complete'] or row['delivery_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_serial_fifo(requested=1, depth=0, occupied=0)

    def test_named_task_failure_cleanup_retains_prior_fields(self):
        for step, slots in (('allocate36', ()), ('bind36', ('new',)),
                            ('allocate72', (36,)), ('bind72', (36, 'new')),
                            ('allocate76', (36, 72)), ('bind76', (36, 72, 'new')),
                            ('bind68', (36, 72, 76))):
            row = Hal.replay_adsp_task_failure(failed_at=step)
            self.assertEqual(row['cleanup'], slots)
            self.assertEqual(row['uncleared'], tuple(x for x in slots if x != 'new'))
            self.assertEqual((row['status'], row['flags']),
                             (11, 16) if step.startswith('bind') else (10, 8))
            retry = Hal.replay_adsp_repeat(bootstrap=2, lock_present=True, task_flags=row['flags'])
            self.assertTrue(retry['init_attempt'])
            self.assertFalse(row['object_unlinked_verified'] or retry['task_created_verified'])

    def test_bootstrap_null_lock_stops_before_lookup(self):
        run = Hal.replay_adsp_repeat
        row = run(bootstrap=0, lock_present=False, lock_failed=True, task_flags=None)
        self.assertTrue(row['create_lock'] and row['null_lock_diagnostic'])
        self.assertFalse(row['init_attempt'] or row['waiting'] or row['release_allowed'])
        for boot, present, flags in ((2, False, None), (0, True, None), (0, False, 1)):
            with self.assertRaises(ValueError):
                run(bootstrap=boot, lock_present=present, lock_failed=True, task_flags=flags)

    def test_alternate_spmi_read_chunk_and_secondary_status(self):
        run = Hal.replay_spmi_protocol_read
        for length in range(1, 9):
            words = (0x03020100, 0x07060504)[:(length+3)//4]
            row = run(length=length, ready=True, status=1, packed=words)
            self.assertEqual((row['copied'], row['output']), (length, bytes(range(length))))
            self.assertFalse(row['completion_fresh'] or row['count_forwarded'])
        for status, fault, code in ((None, None, 1), (0, True, 2), (2, False, 8),
                                    (15, None, 7), (7, None, 5), (5, None, 6)):
            row = run(length=7, ready=status is not None, status=status, packed=(), fault=fault)
            self.assertEqual((row['code'], row['copied']), (code, 0))
        with self.assertRaises(ValueError):
            run(length=5, ready=True, status=1, packed=(1,))

    def test_sid_group_boundary_and_device_record_overlap(self):
        probe = ((0, bytes((1, 2, 0x51, 76))), (0, bytes(7)))
        skip = ((128, b''), None)
        for bank in (0, 1):
            row = Hal.replay_sid_bank((skip,)*13+(probe,), bank=bank)
            self.assertEqual(row['stop'], 'cross_bank')
            spill = row['spill']
            self.assertEqual((spill['count'], spill['other_bank'], spill['past_table']),
                             (2, 1-bank, bank))
            self.assertEqual(spill['first_past_value'], 14 if bank else None)
            self.assertFalse(row['binding_verified'])
        self.assertEqual(Hal.replay_sid_span(bank=0, sid=0, count_byte=29)['first_past_value'], 28)
        self.assertFalse(Hal.replay_sid_span(bank=1, sid=12, count_byte=2)['crosses'])

    def test_sc8517_zero_consumers_and_failed_query_default(self):
        def query(site, checks=(), reads=((0, 1, 0),)):
            return Hal.replay_sc8517_consumer(site=site, checks=checks, supported=True,
                                              opened=True, reads=reads)
        first = query(0x169628, ((9, 0), (0, 1)))
        self.assertTrue(first['disable_requested'])
        self.assertFalse(first['disable_confirmed'] or first['latch_clear_verified'])
        self.assertFalse(query(0x169628, ((0, 1), (9, 1)))['disable_requested'])
        self.assertFalse(query(0x1699f8)['disable_requested'])
        self.assertFalse(query(0x169628, reads=((1, 0, 0),)*3)['zero_exit'])
        with self.assertRaises(ValueError):
            query(0x1699f8, ((0, 1), (0, 1)))

    def test_platform_partial_cache_skips_fallback_and_retry(self):
        run = Hal.replay_platform_cache
        failed = run(guard=False, ready=False, cached=0, record=15, allocation_failed=True)
        self.assertFalse(failed['ready'])
        self.assertTrue(failed['double_sample'])
        hit = run(guard=failed['guard'], ready=False, cached=failed['mode'])
        self.assertFalse(hit['refresh_attempted'] or hit['cache_freshness_verified'])
        self.assertEqual(hit['mode'], 15)
        self.assertEqual(run(guard=False, ready=False, cached=0, fallback_word=3)['mode'], 16)
        with self.assertRaises(ValueError):
            run(guard=True, ready=False, cached=0, fallback_word=1)

    def test_serial_callback_returns_occupancy_sum_or_requested_length(self):
        def run(drains, **changes):
            args = dict(requested=3, capacity=8, queued=4, disabled=False, synchronous=True)
            return Hal.replay_serial_write(drains=drains, **dict(args, **changes))

        self.assertEqual(run((7,))['returned'], 0)
        self.assertEqual(run((1, 4, 2))['returned'], 8)
        self.assertIsNone(run((0, 0))['returned'])
        dropped = run((), disabled=True, queued=8)
        self.assertEqual((dropped['returned'], dropped['unqueued']), (3, 3))
        async_row = run((2, 1), queued=7, synchronous=False)
        self.assertEqual((async_row['queued'], async_row['returned']), (7, 3))
        self.assertFalse(async_row['delivery_verified'])
        for counts in ((8,), (7, 0), (True,)):
            with self.assertRaises(ValueError):
                run(counts)

    def test_direct_sdam_read_copies_one_low_byte_per_word(self):
        run = Hal.replay_sdam_direct_read
        for size in range(1, 9):
            row = run(length=size, ready=True, status=1,
                      words=tuple(0xab00 + i for i in range(size)))
            self.assertEqual((row['copied'], row['output']), (size, bytes(range(size))))
            self.assertFalse(row['completion_fresh'])
        for status, code in ((None, 1), (0, 8), (6, 8), (7, 5), (5, 6), (15, 7)):
            row = run(length=4, ready=status is not None, status=status, words=())
            self.assertEqual((row['code'], row['copied']), (code, 0))
        with self.assertRaises(ValueError):
            run(length=4, ready=True, status=1, words=(1, 2, 3))

    def test_sid_probe_retains_scratch_across_skips_and_failed_count(self):
        run = Hal.replay_sid_bank
        good = (0, bytes((1, 2, 0x51, 76)))
        first = (good, (0, bytes(6) + b'\x03'))
        skipped = ((128, b''), None)
        stale = ((0, b'\x01'), (128, b''))
        row = run((first, skipped, stale))
        self.assertEqual(row['slots'][:7], (0, 1, 2, None, 4, 5, 6))
        self.assertEqual(row['uncertain'], (4,))
        self.assertFalse(row['binding_verified'])
        self.assertEqual(run(((good, (0, bytes(7))),))['next_sid'], 2)
        self.assertEqual(run(((good, (128, b'')),))['stop'], 'unknown_count')
        self.assertEqual(run((((0, b''), None),))['stop'], 'unknown_type')
        self.assertEqual(run((skipped,)*13 + (first,))['stop'], 'cross_bank')
        with self.assertRaises(ValueError):
            run((skipped,)*15)

    def test_repeat_bootstrap_and_named_task_have_separate_guards(self):
        run = Hal.replay_adsp_repeat
        self.assertTrue(run(bootstrap=0, lock_present=False, task_flags=0)['create_lock'])
        self.assertTrue(run(bootstrap=1, lock_present=True, task_flags=None)['waiting'])
        duplicate = run(bootstrap=2, lock_present=False, task_flags=3)
        self.assertEqual(duplicate['task_status'], 4)
        self.assertFalse(duplicate['create_lock'] or duplicate['init_attempt'])
        for flags in (8, 16, 24):
            row = run(bootstrap=2, lock_present=True, task_flags=flags)
            self.assertTrue(row['init_attempt'])
            self.assertFalse(row['task_created_verified'] or row['unregister_verified'])
        with self.assertRaises(ValueError):
            run(bootstrap=1, lock_present=False, task_flags=1)

    def test_platform_provider_and_fallback(self):
        run = Hal.replay_sc8517_platform
        for bits, mode in enumerate((0, 15, 0, 16)):
            row = run(platform=0, fallback_word=0xfffffffc | bits)
            self.assertEqual((row['mode'], row['double_sample']), (mode, bits == 1))
            self.assertFalse(row['binding_verified'])
        self.assertTrue(run(platform=15)['double_sample'])
        for args in (dict(platform=0), dict(platform=1, fallback_word=0), dict(platform=True)):
            with self.assertRaises(ValueError):
                run(**args)

    def test_serial_return_is_not_a_poll_or_delivery_ack(self):
        args = dict(handle_open=True, reads=((0, 2, 4),)*22, mask=0x80000400, sink=True)
        counts = (32,)*10 + (0, 64) + (32,)*10
        row = Hal.replay_sc8517_log(**args, returns=counts)
        self.assertEqual(row['callback_returns'][10:12], (0, 64))
        self.assertEqual(row['forwarded'][-1], (21, 4))
        self.assertFalse(row['delivery_verified'] or row['latch_clear_verified'])
        for bad in (counts[:-1], (-1,)*22, (False,)*22):
            with self.assertRaises(ValueError):
                Hal.replay_sc8517_log(**args, returns=bad)

    def test_preparation_masks_register_15_only(self):
        run = Hal.replay_sc8517_prepare
        for byte in range(256):
            for statuses in ((0,), (9, 0), (9, 9, 0), (9, 9, 9)):
                row = run(observed=byte, statuses=statuses)
                self.assertEqual((row['register'], row['requested']), (21, byte & 252))
                self.assertEqual(row['close_attempted'], bool(statuses[-1]))
                self.assertEqual(row['outer_status'], 0)
                self.assertFalse(row['latch_clear_verified'])
        for statuses in ((), (0, 0), (1, 1), (True,)):
            with self.assertRaises(ValueError):
                run(observed=1, statuses=statuses)

    def test_bit_two_stops_poll_without_clear_confirmation(self):
        poll = Hal.replay_sc8517_poll
        for n in range(5):
            row = poll(0 if n else 4, ((0, 0),)*(n-1) + ((0, 4),) if n else ())
            self.assertEqual((row['attempts'], row['bit2_seen']), (n, True))
            self.assertFalse(row['latch_clear_verified'])
        self.assertFalse(poll(0, ((0, 1),)*4)['bit2_seen'])
        self.assertTrue(poll(0, ((1, 4), (0, None)))['bit2_seen'])
        with self.assertRaises(ValueError):
            poll(4, ((0, 0),))

    def test_dal_failure_reenters_detach_under_outer_lock(self):
        run = Hal.replay_dal_spmi_attach
        self.assertEqual(run(references=2)['method_offsets'], ())
        self.assertEqual(run(references=1, init_status=0)['method_offsets'], (8,))
        failed = run(references=1, init_status=13)
        self.assertEqual(failed['method_offsets'], (8, 12, 4))
        self.assertTrue(failed['nested_lock'] and failed['handle_cleared'])
        self.assertFalse(failed['readers_drained'])
        with self.assertRaises(ValueError):
            run(references=2, init_status=13)

    def test_sdam_size_short_read_and_sid_correlation(self):
        def trace(**changes):
            args = dict(size_status=0, size_output=0, selector_status=0, selector_output=1,
                        uefi_sid=0, model=76, adsp_sid=0, proposed=1, raw=1000)
            return Hal.replay_sdam_selector_trace(**dict(args, **changes))

        for model in (47, 74, 76):
            row = trace(model=model)
            self.assertTrue(row['byte_equal'])
            self.assertEqual(row['sample']['factor'], 20)
            self.assertFalse(row['write_verified'] or row['same_generation_verified'])
        for changes in (dict(size_status=128), dict(size_output=None), dict(selector_status=128),
                        dict(selector_output=None)):
            row = trace(**changes)
            self.assertEqual((row['size'], row['issued']), (128, True))
            self.assertIsNone(row['sample'])
            self.assertIsNone(row['byte_equal'])
        for sid in range(1, 14):
            self.assertIsNone(trace(uefi_sid=sid, adsp_sid=sid)['byte_equal'])
        self.assertFalse(trace(size_output=3, selector_status=None, selector_output=None)['issued'])
        for changes in (dict(size_output=3), dict(uefi_sid=14), dict(adsp_sid=True),
                        dict(model=71), dict(selector_status=None)):
            with self.assertRaises(ValueError):
                trace(**changes)

    def test_controller_mode_guard_and_split_samples(self):
        mode = Hal.replay_sc8517_mode
        failed = mode(attach_status=5)
        self.assertTrue(failed['guard'])
        self.assertFalse(mode(cached=failed['mode'])['queried'])
        for status in (0, 9):
            observed = mode(attach_status=0, query_status=status, output=15)
            self.assertEqual(observed['query_succeeded'], status == 0)
            self.assertTrue(observed['double_sample'])
            for first, second, aux, code in ((1, 1025, 0, 26), (1, 1024, 2, 25),
                                             (1024, 1, 1, None)):
                row = Hal.replay_sc8517_handoff(
                    deferred=False, lines=3, cleanup=None, start_status=0, old_irq=None,
                    first_irq=first, mode=observed['mode'], reread=second, auxiliary=aux)
                self.assertEqual((row['changed_bits'], row['bit10_error']), (first ^ second, code))
                self.assertFalse(row['hardware_feedback'])
        for args in (dict(cached=15, attach_status=0), dict(attach_status=0),
                     dict(attach_status=5, output=15), dict(cached=False)):
            with self.assertRaises(ValueError):
                mode(**args)

    def test_retained_method_during_retry(self):
        reads = ((1, (1,), bytes((1, 2, 3, 4, 5, 76, 2))),) + ((1, (8,), b''),)*12
        revoked = Hal.replay_adsp_old_reader(
            bytes(113), reads, selected=0, old_model=32, old_sid=7, outcomes=(512,),
            sid_phase=0, base_phase=0, revoke_first=True)
        self.assertIsNone(revoked['active_sid'])
        self.assertEqual((revoked['reader_sid'], revoked['address']), (7, 0x1546))

        def reader(sid, base, outcomes=(0, 0, 0)):
            return Hal.replay_adsp_old_reader(bytes(113), reads, selected=0,
                                              old_model=32, old_sid=7, outcomes=outcomes,
                                              sid_phase=sid, base_phase=base)
        self.assertEqual(reader(0, 0, (512,))['reader_sid'], 7)
        for base in range(5):
            for sid in range(base+1):
                row = reader(sid, base)
                self.assertEqual(row['reader_sid'], 7 if sid < 3 else 0)
                self.assertEqual(row['address'], 0x1546 if base < 2 else 0x2b46)
                self.assertEqual(row['mixed_fields'], sid < 3 and base >= 2)
                self.assertFalse(row['reader_drained'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            reader(1, 2, (512,))
        with self.assertRaises(ValueError):
            reader(3, 2)

    def test_first_sdam_and_selector_comparison(self):
        run = Hal.replay_sdam_readback
        block = (46, 0)
        for skipped in range(72):
            probes = (None,)*skipped + (block,)*min(23, 72-skipped)
            read = (1, 0, 2) if skipped <= 49 else None
            row = run(probes, proposed=2, read=read)
            if read:
                self.assertEqual(row['result']['address'], 0x86bf + 256*skipped)
            else:
                self.assertIsNone(row['result'])
            self.assertIs(row['byte_equal'], True if skipped == 0 else None)
            self.assertFalse(row['write_verified'] or row['release_allowed'])
        self.assertFalse(run((block,)*23, proposed=1, read=(2, 0, 2))['byte_equal'])
        for size, status in ((1, 0), (4, 128)):
            row = run((block,)*22 + ((46, size),), proposed=1, read=(2, status, None))
            self.assertIsNone(row['byte_equal'])
        self.assertEqual(run((None, (1, None)))['fatal_index'], 1)
        self.assertIsNone(run((block,)*22 + (None,) + (block,)*49)['result'])
        for probes in ((None,)*73, (block,)*22, ((1, None), block), ((46, False),)):
            with self.assertRaises(ValueError):
                run(probes)

    def test_irq_handoff_distinguishes_masked_and_repeated_bits(self):
        run = Hal.replay_sc8517_handoff
        args = dict(deferred=True, lines=3, cleanup=(None, None), start_status=0,
                    old_irq=0xc0001, first_irq=0x40001)
        row = run(**args)
        self.assertEqual((row['cleanup_status'], row['ack'], row['masked_overlap']),
                         (47, 1, 0x40000))
        self.assertTrue(row['reassertion_or_residue'])
        self.assertFalse(row['clear_readback'] or row['generation_verified'])
        second = run(**dict(args, mode=15, reread=0))
        self.assertEqual((second['overlap'], second['dispatch_irq']), (0x40001, 0))
        self.assertFalse(second['generation_verified'])
        with self.assertRaises(ValueError):
            run(**dict(args, start_status=35))

    def test_irq_handoff_without_cleanup_has_no_ack_sample(self):
        args = dict(deferred=False, lines=3, cleanup=None, start_status=0,
                    old_irq=None, first_irq=1)
        row = Hal.replay_sc8517_handoff(**args)
        self.assertIsNone(row['overlap'])
        self.assertIsNone(row['ack'])
        for changes in ({'old_irq': 0}, {'mode': 15}, {'reread': 1}, {'first_irq': True}):
            with self.assertRaises(ValueError):
                Hal.replay_sc8517_handoff(**dict(args, **changes))

    def test_short_dump_forwards_value_without_provenance(self):
        run = Hal.replay_sc8517_log
        reads = ((0, 2, 7),)*10 + ((0, 1, None), (5, None, None))
        for mask, sink in ((0x80000400, False), (0x400, True), (0x80000400, True)):
            row = run(handle_open=True, reads=reads, mask=mask, sink=sink)
            self.assertEqual(row['status_sample'], (7, 9, False))
            self.assertEqual(row['failed_at'], 11)
            if mask & 0x80000000 and sink:
                self.assertEqual(row['forwarded'][-1], (10, 7))
                self.assertEqual(row['uncertain'], (10,))
            else:
                self.assertEqual(row['forwarded'], ())
            self.assertFalse(row['delivery_verified'] or row['latch_clear_verified'])

    def test_predecessor_failure_preserves_old_sid_until_explicit_teardown(self):
        reads = ((1, (1,), bytes((1, 2, 3, 4, 5, 76, 2))),) + ((1, (8,), b''),)*12
        run = Hal.replay_adsp_registration_order
        for i, failed in enumerate((0, 2, 4)):
            args = dict(selected=0, old_sid=7, outcomes=(0,)*i + (512,))
            row = run(bytes(113), reads, **args)
            self.assertEqual((row['failed'], row['active_sid']), (failed, 7))
            self.assertFalse(row['row5_called'] or row['rollback_observed'])
            removed = run(bytes(113), reads, unregister=True, **args)
            self.assertEqual(removed['stored_sid'], 7)
            self.assertIsNone(removed['active_sid'])
        success = run(bytes(113), reads, selected=0, outcomes=(0, 0, 0), old_sid=7)
        self.assertEqual(success['active_sid'], 0)
        self.assertFalse(success['retained'])
        with self.assertRaises(ValueError):
            run(bytes(113), reads, selected=0, outcomes=(512, 0))

    def test_old_channel_during_failed_owner_publication(self):
        publish = Hal.replay_spmi_owner_publish(initialized=False, previous_owner=2,
                                                 property_word=3, maps=(False,))
        self.assertFalse(publish['pointer_published'])
        old = Hal.replay_adsp_owner(model=76, sid=7, channels=((0x72b00, 2),),
                                    lookup_owner=2, transfer_owner=publish['owner'])
        self.assertTrue(old['owner_changed'])
        self.assertFalse(old['completion_verified'] or old['release_allowed'])

    def test_spmi_owner_change_precedes_mapping_failure(self):
        run = Hal.replay_spmi_owner_publish
        row = run(initialized=False, previous_owner=3, property_word=0x107, maps=(True, False))
        self.assertTrue(row['owner_written'])
        self.assertEqual(row['owner'], 7)
        self.assertFalse(row['pointer_published'])
        skipped = run(initialized=False, previous_owner=3, property_word=7)
        self.assertTrue(skipped['pointer_published'])
        self.assertFalse(skipped['mapping_verified'])
        warm = run(initialized=True, previous_owner=7)
        self.assertTrue(warm['map_rebuild_attempted'])
        self.assertFalse(warm['owner_written'] or warm['pointer_published'])
        with self.assertRaises(ValueError):
            run(initialized=True, previous_owner=7, property_word=3)

    def test_selector_address_is_conditional_and_does_not_prove_a_shared_sample(self):
        run = Hal.replay_ibat_selector
        args = dict(first_block=0x7000, size_code=0, raw=1000, status=0)
        for code in range(256):
            row = run(**args, selector=code)
            self.assertEqual((row['size'], row['address']), (128, 0x86bf))
            self.assertEqual(row['sample']['factor'],
                             Hal.replay_qbg_scale(raw=code, status=0)['scale_tenths'])
            self.assertFalse(row['same_generation_verified'] or row['shunt_verified'])
        shifted = run(**dict(args, first_block=0x7100), selector=2)
        self.assertEqual(shifted['address'], 0x87bf)
        self.assertFalse(shifted['matches_qbg'])

    def test_selector_bounds_and_read_failure_have_no_ibat_output(self):
        run = Hal.replay_ibat_selector
        for size, status, expected in ((3, 0, 2), (4, 128, 128)):
            row = run(raw=1, first_block=0x7000, size_code=size, status=status, selector=None)
            self.assertEqual(row['error'], expected)
            self.assertIsNone(row['sample'])
        with self.assertRaises(ValueError):
            run(raw=1, first_block=0x7000, size_code=3, status=0, selector=1)

    def test_deferred_restart_clears_flag_even_if_cleanup_fails(self):
        run = Hal.replay_sc8517_restart
        fault = Hal.replay_sc8517_fifo(irq=4096, auxiliary=0, fifo=1, line_checks=(1, 2))
        blocked = run(deferred=fault['deferred'], lines=2)
        self.assertEqual(blocked['admission_error'], 47)
        self.assertTrue(blocked['deferred'])
        row = run(deferred=blocked['deferred'], lines=3, cleanup=(None, 50), start_status=0)
        self.assertEqual(row['cleanup_status'], 47)
        self.assertTrue(row['command_submitted'])
        self.assertFalse(row['deferred'] or row['completion_verified'] or row['release_allowed'])
        again = run(deferred=row['deferred'], lines=7, start_status=35)
        self.assertIsNone(again['cleanup_status'])
        self.assertFalse(again['command_submitted'])
        with self.assertRaises(ValueError):
            run(deferred=False, lines=3, cleanup=(1, None), start_status=0)

    def test_startup_one_shot_and_retained_control_flag(self):
        run = Hal.replay_sc8517_startup
        cold = run(project=24001, cached=None, control_flag=False, already_run=False, mode=0)
        self.assertTrue(cold['control_enabled'])
        for project in (22825, 22877):
            # Inject a reset of the outer and project gates alone.
            next_boot = run(project=project, cached=None, control_flag=cold['control_flag'],
                            already_run=False, mode=0)
            self.assertTrue(next_boot['control_flag'])
            self.assertFalse(next_boot['control_enabled'] or next_boot['dump_called'])
            skipped = run(project=None, cached=None, control_flag=True,
                          already_run=next_boot['already_run'], mode=0)
            self.assertIsNone(skipped['supported'])
        for mode in (35, 36, 38):
            self.assertFalse(run(project=None, cached=None, control_flag=False,
                                 already_run=False, mode=mode)['already_run'])
        hit = run(project=None, cached=True, control_flag=False, already_run=False, mode=0)
        self.assertTrue(hit['dump_called'])
        self.assertFalse(hit['control_enabled'])

    def test_dump_can_log_previous_register_at_status_offset(self):
        run = Hal.replay_sc8517_dump
        reads = tuple((0, 2, i) for i in range(22))
        fresh = run(handle_open=True, reads=reads)
        stale = run(handle_open=True, reads=reads[:10]+((0, 1, None),)+reads[11:])
        self.assertEqual(fresh['status_sample'], (10, 10, True))
        self.assertEqual(stale['status_sample'], (9, 9, False))
        self.assertFalse(fresh['latch_clear_verified'] or stale['hardware_feedback'])

    def test_dump_error_returns_zero_and_stops_before_publication(self):
        run = Hal.replay_sc8517_dump
        row = run(handle_open=True, reads=((0, 2, 1),)*10 + ((5, None, None),))
        self.assertTrue(row['returned_zero'])
        self.assertEqual(row['failed_at'], 10)
        self.assertIsNone(row['status_sample'])
        self.assertFalse(run(handle_open=False, reads=())['returned_zero'])
        with self.assertRaises(ValueError):
            run(handle_open=True, reads=((1, None, None), (0, 2, 1)))

    def test_row5_uses_first_sid_not_the_peripheral_table_index(self):
        fail = (1, (8,), b'')
        current = (1, (1,), bytes((1, 2, 3, 4, 5, 76, 2)))
        reads = (fail,)*7 + (current,) + (fail,)*5
        row = Hal.replay_adsp_row5(bytes(113), reads, selected=7)
        self.assertEqual((row['model'], row['sid'], row['init_status']), (76, 7, 0))
        self.assertTrue(row['rewritten'])
        self.assertFalse(row['binding_verified'])
        self.assertFalse(Hal.replay_adsp_row5(bytes(113), reads, selected=6)['called'])

    def test_skipped_row_can_match_old_sid_or_unsupported_model(self):
        reads = ((1, (1,), bytes((1, 2, 3, 4, 5, 32, 2))),) + ((1, (8,), b''),)*12
        for model in (0, 60, 68, 76):
            old = bytearray(113)
            old[9], old[15] = model, 7
            row = Hal.replay_adsp_row5(bytes(old), reads, selected=1)
            self.assertTrue(row['called'])
            self.assertFalse(row['rewritten'] or row['sid_matches_index'])
            self.assertEqual(row['init_status'], 0 if model == 76 else 513)

    def test_spmi_owner_reload_is_not_an_internal_retry(self):
        args = dict(model=76, sid=7, channels=((0x72b00, 2),))
        first = Hal.replay_adsp_owner(**args, lookup_owner=2, transfer_owner=3)
        self.assertTrue(first['owner_changed'] and first['dispatched'])
        self.assertEqual(first['read_status_offsets'], (0x1450008, 0x1458008))
        self.assertFalse(first['internal_retry'] or first['completion_verified'])
        second = Hal.replay_adsp_owner(**args, lookup_owner=3)
        self.assertEqual((second['candidate'], second['channel'], second['lookup_status']),
                         (0, None, 27))
        self.assertFalse(second['dispatched'] or second['internal_retry'])
        with self.assertRaises(ValueError):
            Hal.replay_adsp_owner(**args, lookup_owner=3, transfer_owner=3)

    def test_ibat_matches_signed_high_multiply_for_entire_adc_range(self):
        for external, selector, factor in ((False, None, 10), (True, 1, 20), (True, 2, 25)):
            for raw in range(-32768, 32768):
                product = raw * factor * 366222
                adjusted = product + ((product * (0xd6bf94d5e57a42bd - (1 << 64))) >> 64)
                expected = (adjusted >> 23) + int(adjusted < 0)
                sample = Hal.replay_uefi_ibat(raw=raw, external=external, selector=selector)
                self.assertEqual(sample['ibat_ma'], expected)

    def test_ibat_scale_field_alone_cannot_verify_shunt(self):
        for scale in (None, 0, 1, 5000):
            row = Hal.replay_uefi_ibat(raw=-1000, external=True, selector=3, adc_scale=scale)
            self.assertEqual(row['ibat_ma'], -366)
            self.assertFalse(row['shunt_verified'] or row['input_current_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_uefi_ibat(raw=32768, external=False)

    def test_fifo_error_preempts_completion_and_rx(self):
        run = Hal.replay_sc8517_fifo
        for bit, status in ((10, 26), (12, 24), (13, 27), (24, 18), (25, 16),
                            (28, 17), (29, 19), (1, 20), (4, 47), (5, 47), (2, 21)):
            irq = (1 << bit) | (1 << 26) | 1 | 0xc0000
            row = run(irq=irq, auxiliary=0, fifo=1, recovery=(0, None), ack_snapshot=irq)
            self.assertEqual((row['state'], row['status'], row['count_after_poll']),
                             (6, status, 2))
            self.assertEqual(row['ack'], irq & ~0xc0000)
            self.assertFalse(row['copy'] or row['transport_complete'] or row['latch_clear_verified'])
        row = run(irq=0x1401, auxiliary=1, fifo=1, prior=1, recovery=(0, None))
        self.assertEqual((row['error'], row['progress']), (25, 1))
        self.assertFalse(row['transport_complete'])

    def test_fifo_line_recheck_and_changed_ack_snapshot(self):
        run = Hal.replay_sc8517_fifo
        for last in range(8):
            row = run(irq=0x1001, auxiliary=0, fifo=1, line_checks=(1, last),
                      ack_snapshot=0xc0020)
            self.assertTrue(row['recovery_skipped'])
            self.assertEqual(row['deferred'], last & 3 != 3)
            self.assertEqual((row['ack'], row['count_after_poll'], row['status']), (32, 1, 24))
        ready = run(irq=4096, auxiliary=0, fifo=1, line_checks=(7,), recovery=(0, None))
        self.assertIsNone(ready['ack'])
        self.assertFalse(ready['deferred'] or ready['recovery_skipped'])
        for invalid in ((0,), (3, 3), (True, 0)):
            with self.assertRaises(ValueError):
                run(irq=4096, auxiliary=0, fifo=1, line_checks=invalid)

    def test_fifo_poll_last_iteration_and_abort_status(self):
        for recovery, fallback, status in (((49, None), False, 24), ((50, 0), True, 24),
                                           ((None, 49), True, 24), ((None, 50), True, 47),
                                           ((50, None), True, 47)):
            row = Hal.replay_sc8517_fifo(irq=4096, auxiliary=0, fifo=0, recovery=recovery)
            self.assertEqual((row['fallback'], row['error'], row['status']), (fallback, 24, status))
        for bad in (None, (1, 1), (51, None), (None, False)):
            with self.assertRaises(ValueError):
                Hal.replay_sc8517_fifo(irq=4096, auxiliary=0, fifo=0, recovery=bad)

    def test_fifo_progress_is_not_completion(self):
        run = Hal.replay_sc8517_fifo
        rx = run(irq=1 << 26, auxiliary=0, fifo=0x90000001)
        self.assertTrue(rx['copy'])
        self.assertFalse(rx['transport_complete'])
        self.assertIsNone(rx['status'])
        done = run(irq=1, auxiliary=0, fifo=0, prior=0)
        self.assertTrue(done['transport_complete'])
        self.assertFalse(done['copy'] or done['hardware_feedback'])
        self.assertFalse(run(irq=1, auxiliary=0, fifo=0)['transport_complete'])
        for fifo in (0x90000000, 0xf0000001):
            row = run(irq=1, auxiliary=0, fifo=fifo)
            self.assertTrue(row['malformed'])
            self.assertFalse(row['transport_complete'])

    def test_sc8517_control_skip_and_short_success_cannot_confirm_clear(self):
        run = Hal.replay_sc8517_control
        self.assertTrue(run(flag=2)['skipped'])
        self.assertFalse(run(flag=1, opened=False)['success'])
        for count in (0, 1, 2):
            row = run(flag=1, opened=True, writes=((0, count), (0, 2)))
            self.assertTrue(row['success'])
            self.assertEqual(row['full_writes'], count == 2)
            self.assertFalse(row['latch_clear_verified'] or row['register_readback'])
        for writes in (((5, 0),), ((0, 2), (7, 1))):
            self.assertTrue(run(flag=1, opened=True, writes=writes)['close_attempted'])
        with self.assertRaises(ValueError):
            run(flag=1, opened=True, writes=((1, 0), (0, 2)))

    def test_adsp_source_byte_is_sid_on_controller_zero(self):
        records = ((76, 7, 1),)*2
        channels = ((0x72b00, 2), (0x72b00, 3))
        row = Hal.replay_adsp_local_route(selected=4, records=records, maps=(channels,)*2, owner=3)
        self.assertTrue(row['same_mapping'])
        self.assertEqual([(x['controller'], x['sid'], x['channel'], x['offset'])
                          for x in row['local_routes']], [(0, 7, 1, 70), (0, 7, 1, 9)])
        self.assertFalse(row['runtime_binding_verified'] or row['independent_feedback'])
        with self.assertRaises(ValueError):
            Hal.replay_adsp_local_route(selected=4, records=((76, 23, 1),)*2,
                                        maps=(channels,)*2, owner=3)

    def test_adsp_lookup_rejects_wrong_owner_and_map_replacement(self):
        run = Hal.replay_adsp_local_route
        args = dict(selected=4, records=((32, 2, 1),)*2, owner=3)
        original = ((0x21500, 3),)
        for later in (((0x21500, 2),), ((0x21500, 3), (0x31500, 1))):
            row = run(**args, maps=(original, later))
            self.assertFalse(row['same_mapping'])
            self.assertEqual(row['local_routes'][1]['candidate'], 0)
        miss = run(**args, maps=(original, ((0x21500, 2),)))['local_routes'][1]
        self.assertEqual((miss['channel'], miss['status']), (None, 27))
        row = run(selected=4, records=(None, None), owner=3, maps=(None, None))
        self.assertFalse(row['same_mapping'])

    def test_completion_uses_last_progress_and_prior_lengths(self):
        for completed, progress, total in ((0, 1, 0), (1, 0, 0), (1, 1, 1),
                                           (2, 0, 1), (2, 1, 2)):
            result = Hal.replay_sc8517_completion(((completed, progress, 0, 1),))
            self.assertEqual(result['descriptor_totals'], (total,))
            self.assertEqual(result['reported_count'], (total - 1) & 0xffffffff)
            self.assertEqual(result['transport_complete'], total == 2)
            self.assertFalse(result['hardware_feedback'] or result['release_allowed'])

    def test_completion_retry_requires_new_byte_even_with_full_count(self):
        run = Hal.replay_sc8517_completion
        row = run(((1, 1, 24, 1), (2, 1, 0, None)))
        self.assertEqual((row['descriptor_totals'], row['output']), ((1, 2), 1))
        self.assertFalse(row['transport_complete'])
        self.assertFalse(run(((2, 1, 70, 1),)*3)['transport_complete'])
        self.assertTrue(run(((1, 1, 24, 1), (2, 1, 0, 0)))['transport_complete'])

    def test_completion_rejects_unbounded_progress_and_bad_retries(self):
        for rows in ((), ((3, 0, 0, 1),), ((1, 2, 0, 1),), ((True, 1, 0, 1),),
                     ((1, 0, 24, None),), ((1, 1, 0, 1),)*2):
            with self.assertRaises(ValueError):
                Hal.replay_sc8517_completion(rows)

    def test_adsp_masked_write_and_later_read_have_distinct_targets(self):
        for model in (32, 41, 46, 50, 71, 76, 89):
            result = Hal.replay_adsp_registration(selected=7, records=((model, 2, 1),)*2)
            base = 0x1500 if model < 50 else 0x2b00
            self.assertEqual(result['candidates'], ((2, base+70, 7), (2, base+9, 31)))
            self.assertTrue(result['same_record'])
            self.assertFalse(result['write_confirmed'] or result['hardware_trip_verified']
                             or result['release_allowed'])

    def test_adsp_shared_code_does_not_prove_same_record(self):
        for later in (None, (46, 2, 1), (32, 3, 1), (32, 2, 2), (71, 2, 1)):
            row = Hal.replay_adsp_registration(selected=7, records=((32, 2, 1), later))
            self.assertFalse(row['same_record'] or row['physical_bus_verified'])
            if later is None:
                self.assertIsNone(row['candidates'][1])
        for bad in ((33, 2, 1), (32, 256, 1), (32, 2, 0)):
            with self.assertRaises(ValueError):
                Hal.replay_adsp_registration(selected=7, records=(bad, None))

    def test_sc8517_cache_publication_and_cold_failure(self):
        run = Hal.replay_sc8517_cache
        self.assertEqual(run(project=22825, query_ok=True)['writes'], ((1468, 0), (1464, 1)))
        self.assertEqual(run(project=22851, query_ok=True)['writes'], ((1468, 1), (1464, 1)))
        self.assertIsNone(run(project=None, query_ok=False)['cache'])
        self.assertFalse(run(project=None, cached=False)['lookup'])
        with self.assertRaises(ValueError):
            run(project=22877, cached=True)

    def test_sc8517_count_subtracts_one_address_byte(self):
        run = Hal.replay_sc8517_transfer
        for total, count in ((None, 0xffffffff), (0, 0xffffffff), (1, 0), (2, 1), (3, 2)):
            row = run(((0, total, 3),))
            self.assertEqual(row['reported_count'], count)
            self.assertEqual(row['fresh_byte'], total == 2)
            self.assertEqual(row['output'], 1)
            self.assertFalse(row['hardware_feedback'] or row['latch_verified'])

    def test_sc8517_retry_preserves_output_but_resets_inner_count(self):
        run = Hal.replay_sc8517_transfer
        row = run(((7, 2, 1), (0, None, None)))
        self.assertEqual((row['output'], row['reported_count']), (1, 0xffffffff))
        self.assertFalse(row['fresh_byte'])
        row = run(((1, 2, 0),)*3)
        self.assertFalse(row['count_written'])
        self.assertEqual(row['origin'], 'read_error')
        with self.assertRaises(ValueError):
            run(((0, 2, 1), (0, 2, 1)))

    def test_sc8517_linux_shadow_can_synthesize_bit_zero(self):
        run = Hal.replay_sc8517_irq
        fallback = run(result=-5, data=b'')
        short = run(result=1, data=b'X', residual=b'X\x01abcd')
        observed = run(result=2, data=b'X\x01')
        self.assertEqual([x['returned'] for x in (fallback, short, observed)], [1, 1, 1])
        self.assertEqual([x['fresh_status'] for x in (fallback, short, observed)],
                         [False, False, True])
        self.assertFalse(observed['complete'] or observed['hardware_feedback'])
        with self.assertRaises(ValueError):
            run(result=6, data=b'X')

    def test_adsp_table_reload_preserves_selected_index_only(self):
        args = dict(selected=7, enabled=(True, True))
        run = Hal.replay_adsp_bus
        row = run(**args, snapshots=((10, 1), (10, 2)))
        self.assertEqual(row['entry'], 0x603d6c8c)
        self.assertEqual(row['observations'], ((36, (10, 1)), (0, (10, 2))))
        self.assertFalse(row['same_provider'] or row['physical_bus_verified'])
        self.assertFalse(run(**args, snapshots=(None, None))['same_provider'])
        with self.assertRaises(ValueError):
            run(selected=11, enabled=(True, True), snapshots=(None, None))

    def test_cp_unlock_site_does_not_identify_publisher(self):
        row = Hal.replay_cp_work(queued=True, events=('worker_return',),
                                 publisher=(1, 2), worker=(1, 3))
        self.assertTrue(row['unlock_observed'])
        self.assertFalse(row['same_task'] or row['delivery_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_cp_work(queued=False, events=(), worker=(1, 3))

    def test_proc_parent_removal_does_not_drain_status_file(self):
        run = Hal.replay_proc_rundown
        self.assertFalse(run(readers=0, events=('parent',))['child_drained'])
        events = ('enter', 'child', 'exit', 'exit')
        row = run(readers=1, events=events)
        self.assertTrue(row['signalled'])
        self.assertFalse(row['child_drained'])
        done = run(readers=1, events=events+('wait_return',))
        self.assertTrue(done['child_drained'])
        self.assertFalse(done['object_release_verified'])
        for bad in ('enter', 'wait_return'):
            with self.assertRaises(ValueError):
                run(readers=1, events=('child', bad))

    def test_xbl_nonadjacent_spill_stops_at_clobber(self):
        from ota_policy import xbl_stack_calls
        def run(gap):
            return list(xbl_stack_calls(struct.pack('<7I', 0x01c52283, gap, 0x512623,
                                                    0x13, 0xc12303, 0x13, 0x300e7)))
        self.assertEqual(run(0x13), [(0, 10, 28, 12, 6)])
        for op in (0x113, 0x293, 0x6f, 0x512623):
            self.assertFalse(run(op))

    def test_platform_three_aliases_accumulate_offset(self):
        from ota_policy import platform_cache_store
        # ADD x10,x9,#240, MOV x11,x10, ADD x12,x11,#4, STR w0,[x12].
        chain = (0x9103c12a, 0xaa0a03eb, 0x9100116c, 0xb9000180)
        self.assertTrue(platform_cache_store(chain, 9))
        self.assertFalse(platform_cache_store(chain, 8))
        self.assertFalse(platform_cache_store(chain[:-1]+(0xb9000580,), 9))

    def test_sc8517_projects_and_cached_gate(self):
        gate = Hal.replay_sc8517_gate
        for project in (22825, 22877):
            self.assertFalse(gate(project=project))
        for project in (22635, 22851, 23603):
            self.assertTrue(gate(project=project))
        self.assertTrue(gate(cached=True))
        with self.assertRaises(ValueError):
            gate(cached=False, project=22851)

    def test_sc8517_fallback_one_is_not_a_sample(self):
        run = Hal.replay_sc8517_status
        failed = (1, 0, 0)
        rows = (run(supported=False), run(supported=True, opened=False),
                run(supported=True, opened=True, reads=(failed,)*3),
                run(supported=True, opened=True, reads=((0, 1, 0x81),)))
        self.assertEqual([r['origin'] for r in rows],
                         ['unsupported', 'open_error', 'read_error', 'register'])
        for row in rows:
            self.assertEqual((row['status'], row['output']), (0, 1))
            self.assertFalse(row['hardware_feedback'] or row['release_allowed'])
        self.assertEqual([r['count_is_one'] for r in rows], [False, False, False, True])

    def test_sc8517_retry_and_short_success(self):
        run = Hal.replay_sc8517_status
        error = (1, 0, 0)
        short = (0, 0, 0xfe)
        row = run(supported=True, opened=True, reads=(error, error, short))
        self.assertEqual((row['output'], row['count_is_one']), (0, False))
        for reads in ((error,), (short, error), ((0, 1, 256),)):
            with self.assertRaises(ValueError):
                run(supported=True, opened=True, reads=reads)

    def test_adsp_sid_stride_is_distinct_from_tags(self):
        run = Hal.replay_adsp_scan_step
        for count, stride in ((0, 2), (1, 1), (4, 4)):
            row = run(sid=7, status=0, record=bytes(5)+bytes((91, count)))
            self.assertEqual(row['next_sid'], 7+stride)
            self.assertEqual(row['tagged'], (7,) if stride == 1 else (7, 8))
            self.assertTrue(row['candidate_if_selected'])
            self.assertFalse(row['external_phy_verified'])
        row = run(sid=7, status=5, record=b'')
        self.assertEqual((row['next_sid'], row['tagged']), (8, ()))
        with self.assertRaises(ValueError):
            run(sid=7, status=0, record=bytes(5)+bytes((89, 255)))

    def test_model_41_consumer_checks_revision(self):
        for minor, major, expected in ((1, 2, True), (0, 2, False), (2, 1, False)):
            record = bytes((0, 0, minor, major, 0, 41, 1))
            row = Hal.replay_adsp_scan_step(sid=7, status=0, record=record)
            self.assertEqual(row['candidate_if_selected'], expected)
            self.assertFalse(Hal.replay_adsp_scan_step(
                sid=11, status=0, record=record)['candidate_if_selected'])

    def test_no_unlock_credit_after_cp_queue_refusal(self):
        run = Hal.replay_cp_work
        row = run(queued=False, events=('retry',))
        self.assertEqual((row['unlock_observed'], row['blocked']), (False, 1))
        with self.assertRaises(ValueError):
            run(queued=False, events=('worker_return',))
        old = run(queued=False, already_pending=True, events=('worker_return',))
        self.assertTrue(old['unlock_observed'])
        self.assertFalse(old['delivery_verified'])
        row = run(queued=True, events=('retry', 'worker_return'))
        self.assertTrue(row['unlock_observed'])
        self.assertFalse(row['delivery_verified'])

    def test_selector_reload_skip_preserves_previous_target(self):
        run = Hal.replay_selector6_reload
        args = dict(prior=(0x1000, 64, 0xfe128368, 64), window=64, mask=1)
        for root, extent in ((0, 65), (1, 64)):
            row = run(**args, root=root, extent=extent, replacement=None)
            self.assertFalse(row['target_refreshed'] or row['copy_verified'])
            self.assertEqual(row['requested_slot_bytes'], 4)
        row = run(**args, root=1, extent=65, replacement=(0xfe17bd40, 64))
        self.assertTrue(row['target_refreshed'])
        self.assertEqual(row['requested_slot_bytes'], 0)
        with self.assertRaises(ValueError):
            run(**args, root=0, extent=64, replacement=(0, 0))

    def test_selector6_static_target_misses_glink_slot(self):
        row = Hal.replay_selector6_defaults(source=0x1000)
        self.assertEqual(len(row['spans']), 8)
        self.assertEqual(row['spans'][-1][1:], (0xfe33bd40, 0x40000))
        self.assertEqual(row['requested_slot_bytes'], 0)
        self.assertFalse(row['runtime_binding_verified'] or row['partial_block'])
        self.assertFalse(Hal.replay_selector6_defaults(source=0x1000, mask=256)['spans'])

    def test_xbl_stack_spill_requires_same_slot(self):
        from ota_policy import xbl_stack_calls
        def run(pair):
            return list(xbl_stack_calls(struct.pack('<I', 0x01c52283)+pair+struct.pack('<H', 0x9302)))
        expected = [(0, 10, 28, 12, 6)]
        self.assertEqual(run(struct.pack('<II', 0x512623, 0xc12303)), expected)
        self.assertEqual(run(struct.pack('<HH', 0xc616, 0x4332)), expected)
        self.assertFalse(run(struct.pack('<HH', 0xc616, 0x4322)))
        self.assertFalse(run(struct.pack('<II', 0x612623, 0xc12303)))

    def test_platform_alias_requires_same_page_base(self):
        from ota_policy import platform_alias
        self.assertEqual(platform_alias(0x9103d129, 9), (9, 244))
        self.assertEqual(platform_alias(0xaa0903ea, 9), (10, 0))
        self.assertIsNone(platform_alias(0xaa0903ea, 10))
        self.assertIsNone(platform_alias(0x9143d129, 9))

    def test_adsp_id_alias_and_failed_read_with_old_bytes(self):
        run = Hal.replay_adsp_model
        for raw in (89, 90, 91):
            row = run(status=0, record=bytes(5)+bytes((raw, 50)))
            self.assertEqual((row['raw'], row['model']), (raw, 89))
            self.assertFalse(row['board_verified'])
        for raw in (0, 33, 92, 255):
            self.assertEqual(run(status=0, record=bytes([raw])*7)['status'], 513)
        stale = run(status=7, record=bytes([50])*7)
        self.assertEqual((stale['raw'], stale['model'], stale['status']), (None, 92, 7))
        with self.assertRaises(ValueError):
            run(status=0, record=bytes(6))

    def test_read_can_clear_state_even_on_failed_withdrawal(self):
        run = Hal.replay_version_vote
        row = run(result=0, failures=10, latched=True, vote_status=-5)
        self.assertTrue(row['iic_withdraw_called'])
        self.assertFalse(row['latched'] or row['registration_candidate'] or row['vote_returned_zero'])
        self.assertEqual(row['failures'], 0)
        row = run(result=-5, failures=9, latched=False, vote_status=None)
        self.assertEqual(row['failures'], 10)
        row = run(result=-5, failures=10, latched=False, vote_status=-5)
        self.assertTrue(row['enable_called'] and row['latched'])
        with self.assertRaises(ValueError):
            run(result=-5, failures=10, latched=True, vote_status=0)

    def test_two_cp_admissions_can_share_one_increment(self):
        for overlap, admitted in ((False, 1), (True, 2)):
            row = Hal.replay_cp_quota(count=10, elapsed=86400, overlap=overlap)
            self.assertEqual((row['count'], row['admitted']), (11, admitted))
            self.assertFalse(row['published_verified'])
        self.assertEqual(Hal.replay_cp_quota(count=11, elapsed=86401, overlap=False)['count'], 2)
        self.assertEqual(Hal.replay_cp_quota(count=11, elapsed=86400, overlap=True)['admitted'], 0)

    def test_cp_refetch_is_not_an_event_snapshot(self):
        run = Hal.replay_cp_subscription
        row = run(notification=1, cached=2, payload=b'$$err_reason@@new$$tail', queued=True)
        self.assertEqual(row['reason'], b'new')
        self.assertFalse(row['same_epoch'] or row['delivery_verified'])
        row = run(notification=2, cached=2, payload=b'$$err_reason@@'+b'x'*30, queued=False)
        self.assertEqual(row['reason'], b'x'*23)
        self.assertFalse(row['hardware_feedback'])
        self.assertIsNone(run(notification=2, cached=2, payload=b'\0$$err_reason@@x',
                              queued=True)['reason'])

    def test_vote_unlink_preserves_existing_readers(self):
        obj, task = (1, 1), (2, 1)
        run = Hal.replay_vote_readers
        prefix = (('get', obj, task), ('unlink', obj, None))
        self.assertFalse(run(instance=obj, events=prefix)['drained'])
        row = run(instance=obj, events=prefix+(('put', obj, task),))
        self.assertTrue(row['drained'])
        self.assertFalse(row['vendor_drain_verified'])
        for event in (('put', (1, 2), task), ('get', obj, (3, 1))):
            with self.assertRaises(ValueError):
                run(instance=obj, events=prefix+(event,))

    def test_wait_chain_reload_cannot_cross_generation(self):
        a, b, c = (1, 1), (2, 1), (3, 1)
        first = (((a, 7),), b, b)
        second = (((c, 4), (b, 9)), None, None)
        run = Hal.replay_mask_inheritance
        row = run(owner=a, inherited=2, levels=(first, second))
        self.assertEqual(row['chains'][1], ((b, 2), (c, 4)))
        self.assertEqual(run(owner=a, inherited=7, levels=(first,))['stop'], 'priority')
        row = run(owner=a, inherited=2, levels=((first[0], b, (2, 2)), second))
        self.assertEqual(row['stop'], 'replacement')
        with self.assertRaises(ValueError):
            run(owner=a, inherited=2, levels=((first[0], a, a), first))

    def test_selector6_direction_and_partial_window(self):
        args = dict(source=0x1000, destination=0xfe128328, window=64, target_size=132)
        run = Hal.replay_selector6_ranges
        row = run(**args, source_size=132, mask=6)
        self.assertEqual(row['spans'], ((0x1040, 0xfe128368, 64), (0x1080, 0xfe1283a8, 4)))
        self.assertEqual(row['requested_slot_bytes'], 4)
        self.assertTrue(row['partial_block'])
        self.assertFalse(row['copy_verified'])
        self.assertIsNone(run(**args, source_size=65, mask=2)['requested_slot_bytes'])
        self.assertFalse(run(**args, source_size=64, mask=2)['spans'])

    def test_internal_refusal_leaves_rx_linked(self):
        events = ('submit', 'timeout', 'stop', 'callbacks_done', 'append_refused')
        run = Hal.replay_fv_pending
        row = run(events)
        self.assertEqual((row['accepted'], row['rx_linked']), (0, 1))
        self.assertTrue(row['stranded'] and row['pending'])
        self.assertEqual(run(events+('append',))['coalesced'], 1)
        for event in ('start', 'work_done'):
            with self.assertRaises(ValueError):
                run(events+(event,))

    def test_xbl_two_register_transfers(self):
        from ota_policy import xbl_slot_calls
        code = struct.pack('<IIII', 0x01c52283, 0x28313, 0x30393, 0x380e7)
        self.assertEqual(list(xbl_slot_calls(code, transfer_at=0, second_at=0)), [(0, 10, 28, 7)])
        self.assertFalse(list(xbl_slot_calls(code, transfer_at=0)))
        with self.assertRaises(ValueError):
            list(xbl_slot_calls(code, skip=1, transfer_at=1, second_at=0))

    def test_platform_bulk_store_intervals(self):
        from ota_policy import platform_store_range as span
        self.assertEqual(span(0xad070000), (224, 256))
        self.assertEqual(span(0x3d803c00), (240, 256))
        self.assertEqual(span(0xa93f0000), (-16, 0))
        for word in (0xad470000, 0xa9800000, 0x3dc03c00):
            self.assertIsNone(span(word))

    def test_task_replacement_waits_for_release_success(self):
        run = Hal.replay_cdt_publish
        for status, expected in ((0, 20), (5, 10)):
            row = run(old=10, new=20, state=2, owned=True, release_status=status)
            self.assertEqual((row['pointer'], row['owned']), (expected, status != 0))
            self.assertFalse(row['executed_verified'])
        self.assertFalse(run(old=10, new=10, state=2, owned=True, release_status=None)['published'])
        self.assertTrue(run(old=10, new=20, state=2, owned=False, release_status=None)['published'])
        with self.assertRaises(ValueError):
            run(old=10, new=20, state=2, owned=True, release_status=None)

    def test_spmi_bulk_updates_are_not_samples(self):
        args = dict(source=0x55aa, destination=0x1234, entry=7, current_owner=3)
        for bus, limit in enumerate((896, 128)):
            for owner, mapping, expected in ((35, 256, 6), (32, 256, 7), (3, 256, 7), (35, 1, 7)):
                row = Hal.replay_spmi_channel(bus=bus, channel=limit-1, bitmap=1 << 31,
                                              owner=owner, mapping=mapping, **args)
                self.assertEqual((row['destination'], row['entry']), (0x12aa, expected))
                self.assertFalse(row['input_feedback_verified'])
            with self.assertRaises(ValueError):
                Hal.replay_spmi_channel(bus=bus, channel=limit, bitmap=0, owner=3, mapping=0, **args)
        row = Hal.replay_spmi_channel(bus=0, channel=32, bitmap=2, owner=35, mapping=256, **args)
        self.assertEqual((row['destination'], row['entry']), (0x1234, 6))

    def test_timer_indirect_argument_order_and_epoch(self):
        now, old = (8, 2), (8, 1)
        for kind, args in ((4, (7,)), (5, (11, 7))):
            for queued, registered, callback in ((now, now, 9), (old, now, 9), (now, old, 9), (now, now, 0)):
                row = Hal.replay_timer_callback(owner=now, queued=queued, registered=registered,
                                                kind=kind, callback=callback, data=7, elapsed=11)
                accepted = queued == registered == now and callback != 0
                self.assertEqual(row['args'], args if accepted else ())
                self.assertEqual(row['callback'], 9 if accepted else None)
                self.assertFalse(row['delivered_verified'])

    def test_glink_automatic_reuse_consumes_saved_halfword(self):
        for count, link, expected in ((61441, 65535, 65535), (61441, 8, 8), (61442, 8, 3)):
            row = Hal.replay_glink_reopen(slot=8, head=3, count=count, retained_link=link)
            self.assertEqual((row['handle'], row['successor']), (9, expected))
            self.assertEqual(row['count'], 61441 + int(expected != 65535))
            self.assertFalse(row['generation_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_glink_reopen(slot=8, head=3, count=61441, retained_link=65536)

    def test_reset_waiter_keeps_prior_high_word_without_validating_handle(self):
        for head in (40, 44, 32, 36):
            for selected in (False, True):
                row = Hal.replay_glink_close_wake(head=head, prior_word=0x12345678,
                                                  selected=selected, owner_reset=True)
                self.assertEqual(row['restored'], (44, 0x12345678) if selected else None)
                self.assertFalse(row['handle_valid'])

    def test_retry_then_long_delivery_keeps_short_cache(self):
        trace = Hal.replay_debug_sender(((80, 528, 560, True, False),
                                         (80, 528, 560, True, True),
                                         (448, 528, 560, True, True)))
        header = struct.pack('<3I', 0x800a, 1, 0x10002)
        old = header + bytes(64) + struct.pack('<I', 64)
        row = Hal.replay_debug_fragments(fragments=trace['fragments'], packet=header + bytes(516),
                                         request=(1, 1), reply=(1, 1), previous=old, poll_status=0,
                                         aggregate_status=0, branch_unreliable=False)
        self.assertFalse(row['cache_updated'])
        self.assertEqual(row['cached_length'], 64)
        self.assertIsNone(row['raw'])

    def test_reset_selection_checks_priority_fifo_and_epoch(self):
        args = dict(waiter=(9, 2), current=(9, 2), head=36, prior_word=123,
                    priority=5, continuation=0xfe0018c4, outgoing=1)
        run = Hal.replay_reset_selection
        for priority in (4, 5, 6):
            row = run({priority: ((8, 123),)}, **args)
            self.assertEqual(row['restored'], (44, 123) if priority == 6 else None)
            self.assertFalse(row['release_allowed'] or row['receiver_resumed_verified'])
        for change in (dict(current=(9, 3)), dict(continuation=0xfe0029fc), dict(priority=255)):
            self.assertIsNone(run({}, **dict(args, **change))['restored'])

    def test_timer_cleanup_result_is_separate_from_copy_status(self):
        run = Hal.replay_smb_unregister
        args = dict(register_status=0, arm_status=0, wait_status=0, signal=1, trap_hit=False)
        for status in (0, 7):
            for output in (True, False):
                row = run(input_ok=True, cleanup_status=status, output_ok=output, **args)
                self.assertEqual(row['method_status'], status if output else 6)
                self.assertEqual(row['cleanup_status'], status)
                self.assertFalse(row['release_allowed'] or row['drain_verified'])
        args.update(wait_status=37, signal=None, trap_hit=None)
        self.assertEqual(run(input_ok=False, cleanup_status=None, output_ok=None, **args)['method_status'], 6)
        with self.assertRaises(ValueError):
            run(input_ok=False, cleanup_status=0, output_ok=True, **args)

    def test_transport_selection_uses_returned_mask(self):
        for mask in (0, 2, 5, 7, 0xffffffff):
            row = Hal.replay_transport_binding(mask)
            self.assertEqual(row['alternate_hooks'], bool(mask & 2))
            self.assertTrue(row['queued'])
            self.assertFalse(row['active_instance_verified'])

    def test_worker_rechecks_remaining_before_unlink(self):
        run = Hal.replay_tx_worker
        for states in ((1, 2), (2, 2), (3, 1)):
            row = run(states=states, before=528, recheck=0)
            self.assertTrue(row['unlinked'])
            self.assertFalse(row['local_completion'])
        for result, action in (((-13, 528), 'defer'), ((0, 528), 'yield'), ((-1, 0), 'yield')):
            self.assertEqual(run(states=(3, 2), before=528, result=result)['action'], action)
        for after in (0, 48):
            for recheck in (0, 48):
                row = run(states=(3, 2), before=528, result=(0, after), recheck=recheck)
                self.assertEqual(row['unlinked'], recheck == 0)
                self.assertEqual(row['local_completion'], after == recheck == 0)
                self.assertFalse(row['delivery_verified'])
        with self.assertRaises(ValueError):
            run(states=(3, 2), before=528, result=(0, 0))

    def test_queued_sender_reserves_space_across_wrap(self):
        run = Hal.replay_queued_debug
        for start in range(0, 128, 8):
            reads = tuple(((start+i*112) % 128,)*3 for i in range(6))
            observations = tuple(((start+i*112) % 128, 0) for i in range(1, 6))
            row = run(capacity=128, start=start, peer_reads=reads,
                      observations=observations + (((start+624) % 128, 0),))
            self.assertTrue(row['local_sequence_ok'] and row['descriptor_complete'])
            self.assertEqual(row['fragments'][-1], (48, 0))
            self.assertFalse(row['peer_consumption_verified'])
        row = run(capacity=128, start=0, peer_reads=((0, 0, 0), (0,)), observations=((112, 0),))
        self.assertTrue(row['space_request'])
        self.assertEqual(row['remaining'], 432)
        self.assertFalse(row['descriptor_complete'])
        with self.assertRaisesRegex(ValueError, 'peer passed published cursor'):
            run(capacity=128, start=0, peer_reads=((0, 0, 0), (120, 120, 120)), observations=((112, 0),))
        for invalid in (((0, 0, 8),), ((16, 16, 16),), ((128,),), ((9,),),
                        ((0, 0),), ((32,), (32,))):
            with self.assertRaises(ValueError):
                run(capacity=128, start=0, peer_reads=invalid, observations=())

    def test_command_13_rechecks_space_before_publication(self):
        run = Hal.replay_space_request
        for start in range(0, 128, 8):
            for free in (8, 16, 24, 32):
                args = dict(capacity=128, start=start, peer_reads=(((start+free) % 128,),),
                            observations=())
                for advance in range(free, 129, 8):
                    row = run(control_read=(start+advance) % 128, **args)
                    self.assertEqual(row['command_cursor'], (start+8) % 128 if advance >= 16 else None)
                    self.assertEqual(row['remaining'], 528)
                    self.assertTrue(row['blocked_before_wake'])
                    self.assertFalse(row['retry_verified'] or row['delivery_verified'])
                row = run(control_read=128, **args)
                self.assertFalse(row['control_cursor_valid'])
                self.assertIsNone(row['command_cursor'])
        with self.assertRaises(ValueError):
            run(control_read=0, capacity=128, start=120, peer_reads=((8,),), observations=())
        with self.assertRaises(ValueError):
            run(control_read=0, capacity=128, start=0, peer_reads=(), observations=())

    def test_deferred_channels_rejoin_after_equal_keys(self):
        run = Hal.replay_tx_reinsert
        a, b, c, d = ((1, 1), 2), ((2, 1), 0), ((3, 1), 2), ((4, 1), 0xffffffff)
        self.assertEqual(run(active=(a, b), deferred=(c, d)), (d, a, c, b))
        self.assertEqual(run(active=(), deferred=(c, a)), (c, a))
        for active, deferred in (((b, a), ()), ((a,), (((1, 2), 0),)), ((a,), (a,))):
            with self.assertRaises(ValueError):
                run(active=active, deferred=deferred)

    def test_failed_fcc_parse_leaves_index_but_exits(self):
        old, live = (5, 1), (5, 2)
        for saved in (old, live, None):
            for result in (-1000, -1, 0, 8):
                row = Hal.replay_fcc_node(saved=saved, slot=live, previous_index=7,
                                          parse_result=result, current=live)
                self.assertEqual(row['tree'], saved or live)
                self.assertEqual(row['index'], 7 if result < 0 else result)
                self.assertEqual(row['error_exit'], 512 if result < 0 else None)
                self.assertEqual(row['current_candidate'], result >= 0 and saved != old)
                self.assertFalse(row['hardware_feedback_verified'])

    def test_copied_signal_can_outlive_successful_unregister(self):
        run = Hal.replay_late_signal
        args = dict(register_status=0, arm_status=0, wait_status=0, signal=1, trap_hit=False,
                    input_ok=True, cleanup_status=0, output_ok=True, captured=(8, 1), posted=1)
        for mask in (0, 1, 2):
            row = run(resident=(8, 2), bits=0, mask=mask, **args)
            self.assertEqual(row['possible_bits'], 1)
            self.assertEqual(row['wake_trap'], mask == 1)
            self.assertTrue(row['stale'])
            self.assertFalse(row['callback_allowed'] or row['drain_verified'])
        self.assertIsNone(run(resident=None, bits=None, mask=None, **args)['possible_bits'])
        with self.assertRaises(ValueError):
            run(resident=(9, 1), bits=1, mask=1, **args)

    def test_protocol_reload_cannot_repair_stale_prerequisite(self):
        run = Hal.replay_charger_protocols
        first = dict(status=1, cached=(1, 1), observed=None, published=(1, 2))
        project = dict(status=0, cached=None, observed=(2, 1), published=(2, 1),
                       second_status=0, loads=((2, 1),)*3)
        self.assertIsNone(run(prerequisite=first)['project'])
        with self.assertRaises(ValueError):
            run(prerequisite=first, project=project)
        first.update(observed=(1, 1))
        row = run(prerequisite=first, project=project)
        self.assertTrue(row['project']['getters_reached'])
        self.assertFalse(row['current_candidate'])
        first.update(status=0, observed=(1, 2))
        self.assertTrue(run(prerequisite=first, project=project)['current_candidate'])

    def test_worker_rereads_head_and_keeps_original_on_ties(self):
        candidate, fresh = (7, 1), (8, 1)
        for key in (0, 1, 2, 0xffffffff):
            row = Hal.replay_tx_choice(candidate=(candidate, 1), head=(fresh, key))
            self.assertEqual(row['selected'], fresh if key > 1 else candidate)
            self.assertFalse(row['dispatch_verified'])
        row = Hal.replay_tx_choice(candidate=(candidate, 1), head=((7, 2), 2))
        self.assertIsNone(row['selected'])

    def test_control_head_survives_header_and_payload_failures(self):
        run = Hal.replay_control_retries
        for length in range(1, 65):
            padded = (length + 7) & ~7
            free = padded + 24
            row = run(capacity=128, start=112, queue=(0, length),
                      passes=(((free, None), (free-8, None)), ((free, False),), ((free, True),)))
            self.assertEqual(row['publications'], (120, 120, padded))
            self.assertEqual(row['recycled'], (0, 1))
            self.assertFalse(row['pending'] or row['peer_receipt_verified'])
        row = run(capacity=64, start=8, queue=(0, 1), passes=(((16, None),),))
        self.assertEqual(row['pending'], (0, 1))
        for events in (((16, None), (24, None)), ((24, None),), ((24, True), (16, None)),
                       ((64, None), (32, True)), ((64, None), (64, True)), ((64, None), (56, None))):
            with self.assertRaises(ValueError):
                run(capacity=64, start=0, queue=(0, 1), passes=(events,))

    def test_fcc_aggregate_keeps_error_or_forces_512(self):
        for flags in range(16):
            row = Hal.replay_fcc_startup(following=(3, 4, 8), saved=None,
                                         slot=(7, 1), current=(7, 1), previous_index=5,
                                         parse_result=-1, present=tuple(bool(flags & (1 << n)) for n in range(4)))
            self.assertEqual(row['combined'], 527)
            self.assertEqual(row['returned_word'], 527 if flags == 15 else 512)
            self.assertFalse(row['next_stage'])

    def test_protocol_can_stay_valid_while_record_changes(self):
        first = dict(status=0, cached=None, observed=(1, 1), published=(1, 1))
        project = dict(status=0, cached=None, observed=(2, 1), published=(2, 1),
                       second_status=0, loads=((2, 1),)*3)
        for flags in range(8):
            records = tuple((3, 1 + ((flags >> n) & 1)) for n in range(3))
            row = Hal.replay_project_records(expected=(3, 1), records=records,
                                             prerequisite=first, project=project)
            self.assertEqual(row['current_candidate'], flags == 0)
            self.assertFalse(row['snapshot_verified'])

    def test_device7_pair_checks_both_constructor_results(self):
        owner, replacement = (7, 1), (7, 2)
        for other in (owner, replacement):
            for first in (None, (0, 0), (0, 512)):
                for second in (None, (0, 0), (1, 0)):
                    row = Hal.replay_device7_pair(owner=owner, reads=(owner, other), tails=(first, second))
                    self.assertEqual(row['records'][0], (first is not None, 7, 52))
                    self.assertEqual(row['records'][1], (second is not None, 7, 53))
                    self.assertEqual(row['pair_candidate'], other == owner and first == second == (0, 0))
                    self.assertFalse(row['independent_trip_verified'] or row['release_allowed'])

    def test_mask_clear_can_affect_new_waiter_at_same_address(self):
        for timeout in (False, True):
            for epoch in (1, 2):
                for mask in (0, 1, 0xffffffff):
                    row = Hal.replay_wait_mask_clear(waiting=(5, 1), resident=(5, epoch),
                                                     bits=2, mask=mask, timeout=timeout)
                    self.assertEqual(row['remaining_bits'], 2)
                    self.assertEqual(row['remaining_mask'], 0)
                    self.assertEqual(row['lost_new_mask'], epoch == 2 and bool(mask))
                    self.assertFalse(row['drain_verified'])

    def test_resume_same_address_uses_post_unlock_load(self):
        now, old = (9, 2), (9, 1)
        for out, site in ((None, 0x2c44), ((8, 1), 0x2af8), (now, 0x2c08), (old, 0x2c08)):
            for jumped in (now, old, None):
                row = Hal.replay_resume_capture(outgoing=out, selected=now, at_load=now, at_jump=jumped)
                self.assertEqual(row['load_site'], site)
                self.assertEqual(row['capture_before_unlock'], site != 0x2c08)
                self.assertEqual(row['stale'], out == old or jumped != now)
                self.assertFalse(row['execution_verified'] or row['reclamation_verified'])

    def test_rx_partial_publication_can_block_replacement(self):
        run = Hal.replay_rx_slot
        for vector, hook, status in ((65535, None, -7), (9, -5, -1), (9, 0, 0)):
            row = run(instance=(8, 1), occupied=None, vector=vector, hook_status=hook)
            self.assertEqual(row['status'], status)
            self.assertEqual(row['published_before_failure'], status != 0)
            again = run(instance=(8, 2), occupied=row['slot_after'], vector=9, hook_status=None)
            self.assertEqual((again['status'], again['slot_after']), (-4, (8, 1)))
            self.assertFalse(again['callback_verified'])
        with self.assertRaises(ValueError):
            run(instance=(8, 1), occupied=None, vector=65535, hook_status=0)

    def test_tx_handoff_rechecks_channel_and_descriptor_generation(self):
        for inspected in ((5, 1), (5, 2)):
            for head in (None, (9, 1), (7, 1), (7, 2)):
                for published in (((5, 1), (5, 2)) if head and head[0] == 7 else (None,)):
                    row = Hal.replay_tx_handoff(appended=(5, 1), inspected=inspected, published=published,
                                               descriptor=(7, 1), head=head, retained=published is not None)
                    self.assertEqual(row['insert'], published is not None)
                    self.assertEqual(row['candidate'], head == (7, 1) and inspected == published == (5, 1))

    def test_device7_zero_exit_masks_each_stage(self):
        for bit in range(6):
            a, b, bind, third, mode = (512 if n == bit else 0 for n in range(5))
            row = Hal.replay_device7_exit(owner=(7, 1), reads=((7, 1),)*2, tails=((0, a), (0, b)),
                                          bind_status=bind, third_status=third, mode_status=mode)
            self.assertEqual(row['returned'], 0)
            self.assertEqual(row['error_hidden'], bit != 5)
            self.assertEqual(row['startup_candidate'], bit == 5)
            self.assertFalse(row['rollback_verified'] or row['independent_trip_verified'])

    def test_fcc_failure_can_be_followed_by_success(self):
        for following in (0, 6):
            row = Hal.replay_fcc_failure_exit(stage_status=following, following=(0, 1, 0),
                                               present=(True,)*4, saved=None, slot=(7, 1),
                                               current=(7, 1), previous_index=None, parse_result=-1)
            self.assertEqual(row['returned_word'], 513)
            self.assertEqual(row['wrapper_result'], int(following == 0))
            self.assertFalse(row['startup_verified'])

    def test_wireless_lock_owner_reloaded_before_unlock(self):
        chain = ((1, 1), (2, 1), (3, 1))
        run = Hal.replay_wireless_error_work
        for replacement in (None, ((1, 1), (2, 2), (3, 1)), ((1, 1), (2, 1), (3, 2)), chain):
            for at in range(3):
                captures = [chain]*3
                captures[at] = replacement
                row = run(owner=chain[0], captures=tuple(captures), stopped=True, drained=True)
                self.assertEqual(row['teardown_candidate'], replacement == chain)
                self.assertFalse(row['release_allowed'])
        row = run(owner=chain[0], captures=(chain,)*3, stopped=True, drained=False)
        self.assertTrue(row['matching_lock'])
        self.assertFalse(row['teardown_candidate'])

    def test_queue_insertion_does_not_prove_reference_acquisition(self):
        row = Hal.replay_tx_handoff(appended=(1, 1), inspected=(1, 1), published=(1, 1),
                                    descriptor=(2, 1), head=(2, 1), retained=False)
        self.assertTrue(row['insert'])
        self.assertFalse(row['candidate'])

    def test_empty_wireless_list_reuses_second_load(self):
        chain = ((1, 1), (2, 1), (3, 1))
        row = Hal.replay_wireless_error_work(owner=chain[0], captures=(chain, None),
                                             stopped=True, drained=False, empty=True)
        self.assertFalse(row['matching_lock'] or row['teardown_candidate'])

    def test_existing_wait_mask_diverts_before_store(self):
        for mask in (0, 1, 0x80000000):
            for epoch in (1, 2):
                row = Hal.replay_wait_reentry(waiting=(5, 1), resident=(5, epoch), mask=mask)
                self.assertEqual(row['diagnostic'], 0x10394 if mask else None)
                self.assertEqual(row['wait_candidate'], mask == 0 and epoch == 1)

    def test_equal_context_counters_do_not_prove_reclamation(self):
        run = Hal.replay_context_put
        for flags in (0, 4):
            row = run(first=3, second=2 + bool(flags), flags=flags, reread=(2, 2))
            self.assertTrue(row['equal'])
            self.assertFalse(row['release_verified'] or row['changed'])
        row = run(first=0, second=0, flags=4, reread=(0, 0))
        self.assertTrue(row['equal'] and row['wrapped'] and row['changed'])
        self.assertFalse(row['release_verified'])

    def test_record_135_query_can_reload_another_destination(self):
        for target in (None, (7, 1), (7, 2), (8, 2)):
            row = Hal.replay_project_update(allocated=(7, 2), queried=target, previous=(7, 1), install_status=0)
            self.assertEqual(row['update_candidate'], target == (7, 2))
            self.assertFalse(row['contents_verified'])
            self.assertEqual(row['pointer'], target or (7, 1))

    def test_outer_rx_failure_does_not_undo_slot_publication(self):
        for returned in (True, False):
            row = Hal.replay_rx_cleanup(instance=(9, 1), occupied=None, vector=4,
                                        hook_status=-1, diagnostic_returned=returned)
            self.assertFalse(row['descriptor_cleared'])
            self.assertEqual(row['helper_result'], 1 if returned else None)
            self.assertEqual(row['loop_result'], 0 if returned else None)
            self.assertEqual(row['slot_after'], (9, 1))
            self.assertFalse(row['slot_cleanup_verified'])
        row = Hal.replay_rx_cleanup(instance=(9, 1), occupied=(9, 2), vector=4,
                                    hook_status=None, diagnostic_returned=True)
        self.assertEqual(row['slot_after'], (9, 2))

        missing = Hal.replay_rx_cleanup(service_present=False, diagnostic_returned=None)
        self.assertTrue(missing['descriptor_cleared'])
        self.assertEqual(missing['helper_result'], 0)

    def test_last_put_does_not_prove_matching_acquire(self):
        for count in (0, 1, 2):
            for acquired in (None, (7, 1), (7, 2)):
                for valid in (True, False):
                    row = Hal.replay_tx_put(remaining=0, count=count, tag_valid=valid,
                                            acquired=acquired, released=(7, 2))
                    self.assertEqual(row['last_put'], valid and count == 1)
                    self.assertEqual(row['matched'], valid and count > 0 and acquired == (7, 2))
                    self.assertFalse(row['reclamation_verified'])
        row = Hal.replay_tx_put(remaining=1, count=1, tag_valid=True, acquired=(7, 1), released=(7, 1))
        self.assertEqual(row['after'], 1)
        self.assertFalse(row['put'])

    def test_pair_links_precede_configuration_and_third_slot_is_noop(self):
        run = Hal.replay_device7_binding
        args = dict(owner=(4, 1), reads=((4, 1),)*2, tails=((0, 0), (0, 0)), third_status=0)
        for selector, write in ((53, (0x2637, 32)), (57, (0x2652, 2)), (89, (0x2352, 2))):
            for result in (0, 513):
                row = run(selector=selector, write_status=result, **args)
                self.assertEqual(row['pair_write'], write)
                self.assertEqual(row['configuration_candidate'], result == 0)
                self.assertTrue(row['links_stored'])
                self.assertFalse(row['rollback_verified'] or row['third_reset_verified'])
        row = run(selector=84, write_status=None, **args)
        self.assertEqual(row['returned'], 0)
        self.assertFalse(row['configuration_candidate'])
        with self.assertRaises(ValueError):
            run(selector=84, write_status=0, **args)

    def test_smem_zero_return_does_not_validate_record_135(self):
        run = Hal.replay_smem_record
        old, new = (7, 1), (7, 2)
        row = run(allocated=None, previous=old, queried=None, length=None, install_status=None)
        self.assertFalse(row['copy_candidate'])
        for query in (None, old, new):
            for length in (None, 0, 99, 100, 104):
                row = run(allocated=new, previous=old, queried=query, length=length, install_status=0)
                self.assertEqual(row['pointer'], query)
                self.assertEqual(row['update_candidate'], query == new and length in (100, 104))
                self.assertFalse(row['contents_verified'])

    def test_interrupt_mapping_failure_retains_previous_base_until_unmap(self):
        for status in (0, 12):
            for cleanup in (None, 0, 1):
                row = Hal.replay_interrupt_mapping(previous=0x1000, page=0xabcde,
                                                   map_status=status, unmap_status=cleanup)
                base = 0x1000 if status else 0xabcde000
                self.assertEqual(row['published'], base)
                self.assertEqual(row['stale'], bool(status))
                self.assertEqual(row['after'], 0 if cleanup == 0 else base)
                self.assertEqual(row['handle_retained'], cleanup != 0)
                self.assertFalse(row['base_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_interrupt_mapping(previous=1, page=0, map_status=0)

    def test_reentrant_wait_output_is_not_the_wrapper_status(self):
        run = Hal.replay_wait_diagnostic_return
        self.assertIsNone(run(None)['wrapper'])
        for result in (0, 1, 12, 13):
            self.assertEqual(run(result), dict(wrapper=0, output=result, bit0=bool(result & 1)))
        with self.assertRaises(ValueError):
            run(True)

    def test_glink_unregister_preflight_and_partial_failure(self):
        run = Hal.replay_glink_unregister
        slots = ((5, 1), (6, 1), (7, 1))
        for i in range(3):
            hole = slots[:i] + (None,) + slots[i+1:]
            row = run(hole, (), expected=slots, in_flight=0)
            self.assertEqual((row['status'], row['slots_after']), (-5, hole))
            row = run(slots, (0,) * i + (-5,), expected=slots, in_flight=0)
            self.assertEqual(row['status'], -1)
            self.assertEqual(row['slots_after'], (None,) * i + slots[i:])
            self.assertFalse(row['reuse_candidate'])
        for owners in (slots, ((5, 2),) + slots[1:]):
            for active in (0, 1):
                row = run(owners, (0, 0, 0), expected=slots, in_flight=active)
                self.assertEqual(row['reuse_candidate'], owners == slots and not active)
                self.assertFalse(row['drain_verified'])
        for invalid in ((), (-1, 0), (0, 0, False), (0, 0, 0, 0)):
            with self.assertRaises(ValueError):
                run(slots, invalid, expected=slots, in_flight=0)

    def test_smem_backend_selection_and_item_limit(self):
        for version, table in ((0xbffff, 0x60d0), (0xc0000, 0x6208)):
            for ready in (0, 1):
                for limit in (135, 136):
                    for state in (2, 3):
                        for alloc in (False, True):
                            row = Hal.replay_smem_backend(version=version, ready=ready,
                                item_limit=limit, state=state, allocate=alloc, lookup=not alloc)
                            self.assertEqual(row['table'], table if ready else None)
                            valid = ready == 1 and state == 3 and limit > 135
                            self.assertEqual(row['allocate_candidate'], valid and alloc)
                            self.assertEqual(row['lookup_candidate'], valid and not alloc)
                            self.assertFalse(row['contents_verified'])

    def test_xbl_handoff_bounds_and_nested_pointer(self):
        record = bytearray(392)
        record[:4] = (0x20000).to_bytes(4, 'little')
        record[4:8] = (17).to_bytes(4, 'little')
        record[232:240] = (123).to_bytes(8, 'little')
        record[256:264] = (5121).to_bytes(8, 'little')
        run = Hal.replay_xbl_entry
        self.assertIsNone(run(bytes(record), 9)['value'])
        record[240] = 1
        row = run(bytes(record), 9)
        self.assertEqual((row['source_value'], row['copied_length']), (123, 5120))
        self.assertFalse(row['project_link_verified'])
        self.assertTrue(run(bytes(record), 15)['within_copy'])
        self.assertFalse(run(bytes(record), 16)['within_copy'])
        record[4] = 9
        self.assertIsNone(run(bytes(record), 9)['value'])
        with self.assertRaises(ValueError):
            run(bytes(record[:-1]), 9)

    def test_smem_v11_existing_block_alignment_and_span(self):
        for length in (99, 100, 104, 112):
            for flags in (0, 3, 4):
                row = Hal.replay_smem_existing(length=length, flags=flags, offset=8, capacity=112)
                self.assertEqual(row['reuse_candidate'], length == 104 and flags <= 3)
                self.assertEqual(row['lookup_length'], length if flags <= 3 else 0)
                self.assertEqual(row['span_valid'], length <= 104)
        row = Hal.replay_smem_existing(length=104, flags=0, offset=0xfffffff8, capacity=0xffffffff)
        self.assertFalse(row['span_valid'] or row['reuse_candidate'])

    def test_pair_preimage_cannot_confirm_write(self):
        args = dict(owner=(4, 1), reads=((4, 1),)*2, tails=((0, 0), (0, 0)), third_status=0,
                    selector=53, write_status=0)
        sample = ((4, 1), 0x2637, 'after', 0, 0x21)
        run = Hal.replay_pair_feedback
        self.assertTrue(run(sample=sample, **args)['mask_corroborated'])
        for i, replacement in enumerate(((4, 2), 0x2652, 'before', 1, 1)):
            altered = sample[:i] + (replacement,) + sample[i+1:]
            row = run(sample=altered, **args)
            self.assertFalse(row['mask_corroborated'] or row['hardware_verified'])
        self.assertFalse(run(sample=None, **args)['mask_corroborated'])
        args['write_status'] = 513
        self.assertFalse(run(sample=sample, **args)['mask_corroborated'])

    def test_smb_restore_rejects_recycled_context_and_wrong_pc(self):
        for owner in ((4, 1), (4, 2), (3, 1)):
            for pc in (0x600102ac, 0x600102b8, 0x600102a8):
                row = Hal.replay_resume_result(trapped=(4, 1), resumed=owner,
                                              trap_pc=0x600102a8, continuation=pc, saved_r0=13)
                match = owner == (4, 1) and pc == 0x600102ac
                self.assertEqual(row['output'], 13 if match else None)
                self.assertFalse(row['trap_return_verified'])

    def test_glink_client_release_does_not_imply_slot_reuse(self):
        owner = (5, 2)
        for method in (257, 259):
            def remove(slots, results, active=0):
                return Hal.replay_glink_client_remove(method=method, owner=owner, slots=slots,
                                                      results=results, in_flight=active)

            for failure in range(3):
                row = remove((owner,) * 3, (0,) * failure + (-1,))
                self.assertTrue(row['record_unlinked'] and row['release_requested'])
                self.assertEqual(row['forwarded_status'], -1 if method == 259 else None)
                self.assertEqual(row['stale_arguments'], tuple(range(failure, 3)))
                self.assertEqual(row['retry_preflight'], -4)
                self.assertFalse(row['reuse_candidate'])
            row = remove((None, owner), ())
            self.assertEqual((row['status'], row['stale_arguments']), (-5, (1,)))
            for slots, active in (((owner,), 1), (((5, 1),), 0)):
                row = remove(slots, (0,), active)
                self.assertEqual(row['retry_preflight'], 0)
                self.assertFalse(row['reuse_candidate'])
            self.assertTrue(remove((owner,), (0,))['reuse_candidate'])

    def test_alternate_smem_header_and_lookup_errors(self):
        run = Hal.replay_smem_alternate
        for status in (-2, -3, -4):
            for room in (119, 120, 121):
                row = run(cursor=32, limit=32+room, lookup_status=status)
                self.assertEqual(row['status'], 0 if room >= 120 else -3)
                self.assertEqual(row['cursor'], 152 if room >= 120 else 32)
                self.assertEqual(row['candidate'], room >= 120 and status == -4)
                self.assertFalse(row['contents_verified'])
        for length in (100, 104, 112):
            row = run(cursor=152, limit=152, lookup_status=0, existing=(48, length))
            self.assertEqual(row['status'], 0 if length == 104 else -6)
            self.assertFalse(row['created'])
        self.assertIsNone(run(cursor=152, limit=32, lookup_status=-4)['status'])
        with self.assertRaises(ValueError):
            run(cursor=152, limit=152, lookup_status=0)

    def test_xbl_ninth_index_is_rebased_after_copy(self):
        record = bytearray(392)
        record[:4] = (0x20000).to_bytes(4, 'little')
        record[4] = 10
        record[232] = 42
        record[240] = 1
        for length in (0, 1, 5120, 5121):
            record[256:264] = length.to_bytes(8, 'little')
            row = Hal.replay_xbl_entry(bytes(record), 9)
            self.assertEqual(row['source_value'], 42)
            self.assertEqual(row['value'], 0x148f1a58 if length else None)
            self.assertEqual(row['terminator_offset'], min(length, 5120) - 1)
            self.assertEqual(record[232], 42)
        record[232] = 0
        self.assertIsNone(Hal.replay_xbl_entry(bytes(record), 9)['value'])

    def test_vector_save_requires_both_bits_and_zero_ssr_byte(self):
        for gate in (0, 128):
            for flags in (0, 128):
                for ssr in (0x80000, 1):
                    row = Hal.replay_context_save(gate=gate, ssr=ssr, flags=flags, r0=12, r1=7)
                    saved = gate and flags and not ssr & 255
                    self.assertEqual(row['pair_at_184'], (7 << 32) + 12 if saved else None)
                    self.assertEqual(row['target_at_256'], 0xfe0018c4 if saved else None)
                    self.assertFalse(row['restore_verified'])

    def test_test_common_dispatch_rechecks_gate_and_handle(self):
        for kind in range(6):
            for handle in (0, 1, 2):
                for gate in (0, 1):
                    row = Hal.replay_test_common_dispatch(kind=kind, first_handle=1,
                                second_handle=handle, first_gate=0, second_gate=gate)
                    self.assertEqual(row['slot0'], kind in (1, 3, 4))
                    self.assertEqual(row['slot8'], kind in (1, 3, 4) and handle != 0 and gate == 0)
                    self.assertEqual(row['handle_changed'], handle != 1)
                    self.assertFalse(row['fcc_enabled_verified'])

    def test_register_failure_leaves_an_occupied_prefix_on_retry(self):
        run = Hal.replay_glink_client_register
        old, new = (8, 1), (8, 2)
        for failure in range(3):
            for last, code in (((65535, None), -7), ((3, -1), -1)):
                attempts = ((1, 0), (2, 0))[:failure] + (last,)
                row = run(owner=old, slots=(None,) * 3, attempts=attempts)
                self.assertEqual(row['status'], code)
                self.assertTrue(row['record_unlinked'])
                self.assertEqual(row['slots_after'], (old,) * (failure+1) + (None,) * (2-failure))
                retry = run(owner=new, slots=row['slots_after'], attempts=())
                self.assertEqual((retry['status'], retry['published']), (-4, 0))
        with self.assertRaises(ValueError):
            run(owner=new, slots=(None, old), attempts=((1, 0),))

    def test_partial_removal_blocks_whole_range_but_leaves_prefix_available(self):
        old, new = (9, 1), (9, 2)
        row = Hal.replay_glink_client_remove(method=259, owner=old, slots=(old, old),
                                            results=(0, -1), in_flight=1)
        retry = Hal.replay_glink_client_register(owner=new, slots=row['slots_after'], attempts=())
        self.assertEqual(retry['status'], -4)
        prefix = Hal.replay_glink_client_register(owner=new, slots=row['slots_after'][:1],
                                                 attempts=((3, 0),))
        self.assertEqual(prefix['slots_after'], (new,))
        self.assertFalse(row['reuse_candidate'] or prefix['drain_verified'])

    def test_glink_snapshot_cannot_follow_reused_argument(self):
        old, new = (8, 1), (8, 2)
        for argument in (old, new):
            for live in (old, new, None):
                for flags in range(8):
                    row = Hal.replay_glink_snapshot(function_owner=old, argument_owner=argument,
                            live_owner=live, release_requested=bool(flags & 1),
                            returned=bool(flags & 2), republished=bool(flags & 4))
                    self.assertEqual(row['mixed'], argument != old)
                    self.assertEqual(row['recycled'], live is not None and live != argument)
                    self.assertEqual(row['dispatch_candidate'], old == argument == live and not flags)
                    self.assertFalse(row['release_confirmed'] or row['drain_verified'])

    def test_smem_opposing_frontiers_and_page_reservation(self):
        run = Hal.replay_smem_frontiers
        args = dict(size=12288, low=4096, high=12288, low_limit=4096, high_limit=12288,
                    alignment=64, skew=0)
        up = run(**args, reverse=False)
        self.assertEqual((up['offset'], up['needed'], up['low_limit']), (4112, 120, 8192))
        down = run(**dict(args, low=up['low'], low_limit=up['low_limit']), reverse=True)
        self.assertEqual((down['offset'], down['needed'], down['high_limit']), (12096, 192, 8192))
        for reverse in (True, False):
            for skew in (0, 4095):
                # Bytes fit but rounding the reservation would cross the opposite side.
                row = run(**dict(args, high=4296, high_limit=4296, skew=skew), reverse=reverse)
                self.assertFalse(row['candidate'])
                self.assertIsNone(row['offset'])
        with self.assertRaises(ValueError):
            run(**dict(args, high_limit=4095), reverse=False)
        with self.assertRaises(ValueError):
            run(**dict(args, alignment=0), reverse=True)

    def test_pair_block_requires_matching_owner_reply_and_complete_bytes(self):
        args = dict(owner=(4, 1), reads=((4, 1),)*2, tails=((0, 0), (0, 0)), third_status=0,
                    selector=53, write_status=0, sample_owner=(4, 1), phase='after', status=0,
                    request=(1, 2), response=(1, 2), address=0x2636, length=2, payload=b'\0\x20')
        run = Hal.replay_pair_block
        self.assertTrue(run(**args)['mask_corroborated'])
        for change in (dict(address=0x39f6), dict(length=3), dict(sample_owner=(4, 2)),
                       dict(status=513), dict(response=(1, 1)), dict(phase='before'),
                       dict(payload=b'\0\x40'), dict(address=0x2635)):
            row = run(**dict(args, **change))
            self.assertFalse(row['mask_corroborated'] or row['hardware_verified'])
        for change in (dict(length=257), dict(address=65535), dict(length=1)):
            with self.assertRaises(ValueError):
                run(**dict(args, **change))

    def test_common_fresh_table_is_not_a_lock_confirmation(self):
        for kind in (1, 3, 4):
            for alloc, init in ((False, None), (True, False), (True, True)):
                row = Hal.replay_common_object(kind=kind, allocation_ok=alloc, init_ok=init)
                self.assertEqual(row['argument'], 2 if kind == 3 else 0)
                self.assertEqual(row['table'], 0x602f7318 if init else None)
                self.assertFalse(row['lock_held_verified'] or row['fcc_enabled_verified'])

    def test_p9415_cancel_does_not_drain_siblings_or_requeue(self):
        for bits in range(8):
            row = Hal.replay_p9415_cancel_window(owner=(7, 2), executing=(7, 1),
                    requeued=bool(bits & 2), check_pending=bool(bits & 4),
                    connect_returned=not bits & 1)
            expected = tuple(offset for i, offset in enumerate((0x1e8, 0x270, 0x2f8))
                             if bits & (1 << i))
            self.assertEqual(row['observed_pending'], expected)
            self.assertFalse(row['same_generation'] or row['work_drain_verified']
                             or row['release_allowed'])

    def test_glink_wait_normalization_does_not_acknowledge_a_callback(self):
        run = Hal.replay_glink_wait
        for selector, op, result in ((30, None, 30), (0, 30, 0), (0, -1, -1), (0, 0, 0)):
            row = run(selector_status=selector, operation19=op)
            self.assertEqual((row['result'], row['output_written']), (result, op == 0))
            self.assertFalse(row['callback_drain_verified'])
        for selector, op in ((0, None), (1, 0), (False, 30)):
            with self.assertRaises(ValueError):
                run(selector_status=selector, operation19=op)

    def test_flag_store_precedes_masked_exit(self):
        for state in (0, 1, 128, 129):
            for flags in range(256):
                for argument in (0, 1):
                    row = Hal.replay_thread_flags(state37=state, flags=flags, argument=argument)
                    eligible = state % 2 == flags % 2 == 1
                    expected = (flags - 1) | (argument << 7) if eligible else flags
                    self.assertEqual(row['flags'], expected)
                    self.assertEqual(row['check_next'], eligible and not flags & 0x46)
                    self.assertFalse(row['trap39_verified'])

    def test_reply_tail_never_supplies_missing_pair_byte(self):
        run = Hal.replay_pair_reply
        args = dict(owner=(4, 1), reads=((4, 1),)*2, tails=((0, 0), (0, 0)), third_status=0,
                    selector=53, write_status=0, sample_owner=(4, 1), phase='after', status=0,
                    request=(1, 2), response=(1, 2), address=0x2636, length=2, payload=b'\0\x20')
        old = b'\x20' * 256
        for change, retained, match in (({}, 254, True), (dict(payload=b'\0'), 255, False),
                                        (dict(status=1), 256, False),
                                        (dict(response=(1, 1)), 254, False)):
            row = run(signal=1, previous=old, **dict(args, **change))
            self.assertEqual((row['envelope'], row['retained']), (284, retained))
            self.assertEqual(row['pair']['mask_corroborated'], match)
            self.assertFalse(row['pair']['hardware_verified'])
        for signal in (4, 5, 16, 17, 20, 21):
            row = run(signal=signal, previous=old)
            self.assertEqual(row['action'], 'exit' if signal == 16 else 'loop')
            self.assertIsNone(row['pair'])
            with self.assertRaises(ValueError):
                run(signal=signal, previous=old, **args)

    def test_smem_v1_regions_feed_both_allocation_directions(self):
        def regions(*entries):
            return Hal.replay_smem_regions(base=0x100000, capacity=0x9000, entries=entries)

        common = (65534, 65534, 4096, 8192, 64, 0x54525024, 8192, -4)
        peer = (22, 0, 0x6000, *common[3:7], 0)
        slots = regions(common, peer, (1, 2, *peer[2:]), (0, 23, *peer[2:]))
        self.assertEqual(set(slots), {0, 22})
        for reverse in (True, False):
            row = Hal.replay_smem_frontiers(**slots[22], reverse=reverse)
            self.assertTrue(row['candidate'])
            self.assertFalse(row['contents_verified'])
        self.assertEqual(regions((*peer[:6], 1, 0)), {})
        self.assertEqual(regions(), {})
        for bad in (peer, (*peer[:6], 1, 0), (0, 22, 0x4000, *peer[3:]), (0, 3, 0x5000, *peer[3:]),
                    (0, 3, 0x7000, *peer[3:]), (*common[:-1], 4), (*common[:5], 1, 8192, 0)):
            with self.assertRaises(ValueError):
                regions(peer, bad)

    def test_wireless_init_reports_success_even_when_both_queues_reject(self):
        for bits in range(4):
            row = Hal.replay_p9415_init(owner=(1, 1), reloaded=(1, 2),
                    connect=bool(bits & 1), event=bool(bits & 2))
            self.assertEqual(row['result'], 0)
            self.assertEqual(row['accepted'], tuple(x for i, x in enumerate(
                    (((1, 1), 0x1e8), ((1, 2), 0x160))) if bits & (1 << i)))
            self.assertFalse(row['same_generation'] or row['work_drain_verified'])

    def test_join_distinguishes_missing_thread_from_terminal_output(self):
        args = dict(caller=(1, 1), target=(2, 1), flags40=0, same_owner=True,
                    waiting=False, state37=0, terminal=False)
        for change, raw, result in (({}, None, None), (dict(target=None), 30, 0),
                                    (dict(flags40=2, terminal=True), 30, 0),
                                    (dict(target=(1, 1)), 4, 4), (dict(same_owner=False), 13, 13),
                                    (dict(waiting=True), 4, 4), (dict(state37=128), 4, 4),
                                    (dict(state37=192), None, None), (dict(terminal=True), 0, 0)):
            row = Hal.replay_glink_join(**dict(args, **change))
            self.assertEqual((row['operation19'], row['result']), (raw, result))
            self.assertEqual(row['output_written'], raw == 0)
            self.assertFalse(row['callback_drain_verified'])

    def test_cfgbase_decoding_preserves_word_width(self):
        args = dict(cfgbase=0x80000001, descriptor=0x30008, virtual=0x12345,
                    physical_word=0xf0000002)
        row = Hal.replay_cfg_mapping(**args)
        self.assertEqual(row['read_operands'], (8, 32))
        self.assertEqual(row['lookup_args'], (18, 32))
        self.assertFalse(row['mapping_verified'])
        self.assertIsNone(Hal.replay_cfg_mapping(**dict(args, virtual=0)))
        with self.assertRaises(ValueError):
            Hal.replay_cfg_mapping(**dict(args, physical_word=2**32))

    def test_pending_rejection_uses_only_the_old_low_bit(self):
        for a in (0, 1, 2, 3):
            for b in (0, 1, 2, 3):
                row = Hal.replay_p9415_pending(owner=(1, 1), reloaded=(1, 2),
                                              connect_word=a, event_word=b)
                self.assertEqual(row['pending_words'], (a | 1, b | 1))
                self.assertEqual(len(row['accepted']), 2 - a % 2 - b % 2)
                self.assertFalse(row['work_drain_verified'])

    def test_debug_reply_is_bounded_by_chunk_and_generation(self):
        run = Hal.replay_debug_reply
        args = dict(bus=0, slave=7, address=0x26fe, remaining=8, request=(3, 2), response=(3, 2))
        body = b'ab' + b'x' * 254
        fields = [32783, 1, 55, 0, 7, 0x26fe, 2]
        frame = struct.pack('<7I', *fields) + body
        row = run(frame=frame, **args)
        self.assertEqual((row['chunk'], row['payload']), (2, b'ab'))
        self.assertFalse(row['hardware_verified'])
        stale = run(frame=frame, **dict(args, response=(3, 1)))
        self.assertTrue(stale['length_match'] and stale['header_match'])
        self.assertIsNone(stale['payload'])
        for slave in (0x68, 0x69, 0x6a):
            reply = struct.pack('<7I', 32783, 1, 55, 0x107, slave, 0x26fe, 2) + body
            read = run(frame=reply, **dict(args, bus=0x107, slave=slave))
            self.assertEqual(read['payload'], None if slave == 0x6a else b'ab')
        for i in range(7):
            bad = fields.copy()
            bad[i] ^= 1
            self.assertIsNone(run(frame=struct.pack('<7I', *bad) + body, **args)['payload'])
        for size in (0, 1, 256, 257, 2**32-1):
            bad = frame[:24] + struct.pack('<I', size) + body
            self.assertIsNone(run(frame=bad, **args)['payload'])
        for invalid in (frame[:-1], frame + b'x'):
            with self.assertRaises(ValueError):
                run(frame=invalid, **args)

    def test_cross_opcode_completion_cannot_validate_cached_data(self):
        run = Hal.replay_debug_wait
        old, new = (4, 1), (4, 2)
        read = struct.pack('<7I', 32783, 1, 55, 0, 7, 0x2637, 1) + bytes([32]) + bytes(255)
        ack = struct.pack('<4I', 32783, 1, 56, 0)
        args = dict(request=new, opcode=55, previous=(old, read), bus=0, slave=7,
                    address=0x2637, remaining=1)
        for events in (((old, ack),), ((old, read),), ((new, ack),),
                       ((old, ack), (new, read)), ((new, read), (old, read))):
            row = run(notifications=events, **args)
            self.assertTrue(row['length_match'])
            self.assertEqual(row['completions'], len(events))
            self.assertFalse(row['unique_match'])
            self.assertIsNone(row['payload'])
        row = run(notifications=((new, read),), **args)
        self.assertEqual(row['payload'], bytes([32]))
        self.assertFalse(row['hardware_verified'])
        for events in ((), ((new, read[:-1]),), ((new, ack[:-4] + bytes([1, 0, 0, 0])),),
                       ((new, read[:24] + bytes([255])*4 + read[28:]),)):
            self.assertEqual(run(notifications=events, **args)['completions'], 0)
        self.assertFalse(run(opcode=56, request=new, notifications=((old, read),))['unique_match'])
        self.assertTrue(run(opcode=56, request=new, notifications=((new, ack),))['unique_match'])
        with self.assertRaises(ValueError):
            run(notifications=((old, b''),), **args)

    def test_thread_handle_generation_wrap_is_not_identity(self):
        run = Hal.replay_thread_handle
        for tag in (0, 1 << 28):
            for slot in (5, 1023):
                initial = tag | slot
                row = run(initial, 1)
                self.assertEqual(row['active'], initial + 1024)
                self.assertEqual(row['free'], (initial + 1024) | (1 << 27))
                maximum = initial | (0x1ffff << 10)
                self.assertEqual(run(maximum, 1)['active'], initial)
                wrapped = run(initial, 1 << 17)
                self.assertTrue(wrapped['same_number'])
                self.assertFalse(wrapped['same_object_verified'])
        for invalid in (4, (1 << 27) | 5, True):
            with self.assertRaises(ValueError):
                run(invalid, 1)

    def test_named_object_id_survives_address_reuse_in_the_observed_list(self):
        run = Hal.replay_common_id
        entries = ((100, 1), (200, 2))
        old = run(entries=entries, current=(200, 3))
        self.assertEqual(old['number'], 2)
        self.assertTrue(old['stale'])
        self.assertFalse(old['removal_verified'])
        self.assertFalse(run(entries=entries, current=(200, 2))['stale'])
        self.assertIsNone(run(entries=entries, current=(300, 2))['number'])
        with self.assertRaises(ValueError):
            run(entries=entries + ((200, 3),), current=(200, 3))

    def test_waiter_selection_requires_both_generations(self):
        args = dict(registered=(1, 1), exiting=(1, 1), waiter=(2, 1), selected=(2, 1),
                    priority=2, result=0)
        run = Hal.replay_waiter_exit
        self.assertEqual(run(**args)['observed_result'], 0)
        for change in (dict(exiting=(1, 2)), dict(selected=(2, 2)), dict(selected=None),
                       dict(priority=255)):
            row = run(**dict(args, **change))
            self.assertIsNone(row['observed_result'])
            self.assertFalse(row['callback_drain_verified'])

    def test_smem_live_header_and_slot_reset(self):
        entry = (65534, 65534, 4096, 8192, 64, 0x54525024, 8192, -4)
        regions = dict(base=0, capacity=0x9000, entries=(entry,))
        run = Hal.replay_smem_lookup
        args = dict(regions=regions, host=65535, low=32, high=8192, reverse=False)
        self.assertTrue(run(**args)['candidate'])
        self.assertEqual(run(**args), run(**dict(args, host=0)))
        self.assertEqual(run(**dict(args, low=96))['offset'], 112)
        for change in (dict(host=1), dict(regions=dict(regions, entries=()))):
            self.assertEqual(run(**dict(args, **change))['status'], -4)
        for change in (dict(low=8200), dict(high=16), dict(host=23)):
            with self.assertRaises(ValueError):
                run(**dict(args, **change))

    def test_wireless_timer_disappears_before_lock(self):
        run = Hal.replay_p9415_timer
        args = dict(linked=True, linked_under_lock=False, fallback=('retry', 'queued'),
                    running=True, flushed=False, late_queue=True)
        row = run(**args)
        self.assertTrue(row['raced'] and row['cancel_result'])
        self.assertFalse(row['timer_removed'] or row['quiet_at_return'])
        self.assertFalse(run(**dict(args, linked=False, fallback=('idle',)))['cancel_result'])
        row = run(**dict(args, linked_under_lock=True, fallback=None))
        self.assertTrue(row['timer_removed'])
        self.assertFalse(row['worker_drained'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            run(**dict(args, linked_under_lock=True))

    def test_operation5_resume_uses_next_node_and_original_owner(self):
        run = Hal.replay_operation5
        nodes = tuple(((i, 1), i != 3) for i in range(1, 18))
        args = dict(owner=(10, 1), nodes=nodes)
        first = run(state=4, **args)
        self.assertEqual(first['progress'], ((10, 1), 8, (10, 1)))
        with self.assertRaises(ValueError):
            run(owner=(10, 1), nodes=(((1, 1), False),) + nodes[1:], state=5,
                progress=first['progress'])
        second = run(state=5, progress=first['progress'], **args)
        self.assertEqual(second['progress'], ((10, 1), 16, None))
        self.assertEqual(first['calls'] + second['calls'], tuple(k for k, ok in nodes if ok))
        last = run(state=5, progress=second['progress'], **args)
        self.assertFalse(last['calls'] or last['progress'] or last['resumed_verified'])
        for bad in (((10, 2), 8, (10, 1)), ((10, 1), 8, (10, 2)), ((10, 1), 7, (10, 1))):
            with self.assertRaises(ValueError):
                run(state=5, progress=bad, **args)

    def test_smem_refresh_rounds_each_side_before_admission(self):
        entry = (0, 7, 4096, 16384, 64, 0x54525024, 16384, 0)
        args = dict(regions=dict(base=0, capacity=0x9000, entries=(entry,)),
                    host=7, low=4200, high=12300, reverse=False)
        row = Hal.replay_smem_lookup(**args)
        self.assertEqual((row['low_limit'], row['high_limit']), (8192, 12288))
        self.assertTrue(row['candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_smem_lookup(**dict(args, high=7500))

    def test_timeout_reset_does_not_make_a_cached_read_fresh(self):
        old, new = (4, 1), (4, 2)
        read = struct.pack('<7I', 32783, 1, 55, 0, 7, 0x2637, 1) + b' ' + bytes(255)
        ack = struct.pack('<4I', 32783, 1, 56, 0)
        args = dict(expired=old, request=new, bus=0, slave=7, address=0x2637, remaining=1)
        before, valid = (False, old, read), (True, new, read)
        for late in ((True, old, ack), (True, old, read)):
            for events in ((before, late), (late, valid), (valid, late)):
                row = Hal.replay_debug_retry(callbacks=events, **args)
                self.assertTrue(row['length_match'])
                self.assertIsNone(row['payload'])
        row = Hal.replay_debug_retry(callbacks=(before, valid), **args)
        self.assertEqual(row['payload'], b' ')
        self.assertFalse(row['timeout_isolation_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_debug_retry(callbacks=(valid, before), **args)

    def test_owner_lookup_cannot_identify_a_replaced_debug_client(self):
        client, replacement = (8, 1), (8, 2)
        old, new = (2, 1), (2, 2)
        frame = struct.pack('<7I', 32783, 1, 55, 0, 7, 0x2637, 1) + b'X' + bytes(255)
        other = (True, old, replacement, struct.pack('<4I', 32784, 1, 56, 0))
        args = dict(registration=client, expired=old, request=new, bus=0,
                    slave=7, address=0x2637, remaining=1)
        for captured, current in ((client, client), (client, replacement), (replacement, client)):
            row = Hal.replay_debug_dispatch(current=current, **args,
                                             queued=(other, (True, new, captured, frame)))
            self.assertEqual(row['routed'], 1)
            self.assertEqual(row['payload'], b'X' if captured == current else None)
            self.assertFalse(row['hardware_verified'])
        row = Hal.replay_debug_dispatch(current=client, **args, queued=((True, old, client, frame),))
        self.assertIsNone(row['payload'])

    def test_retry_requires_an_entry_with_the_same_traversal(self):
        def run(entries, op4=0, op5=0):
            return Hal.replay_operation5_entries(entries, operation4=op4, operation5=op5)

        nodes = tuple(((i, 1), True) for i in range(1, 10))
        entry = ((10, 1), nodes)
        self.assertEqual(run((), -1, None)['next_pc'], 0x2acf4)
        with self.assertRaises(ValueError):
            run((entry,), -1, None)
        self.assertEqual(run((entry,), op5=49)['next_pc'], 0x2ad30)
        self.assertEqual(run((entry,))['next_pc'], 0x2ad40)
        self.assertEqual(len(run((entry,))['calls']), 8)
        self.assertEqual(run((entry, entry))['calls'], tuple(k for k, _ in nodes))
        for retry in (((10, 2), nodes), ((10, 1), (nodes[1], nodes[0]) + nodes[2:])):
            with self.assertRaises(ValueError):
                run((entry, retry))
        with self.assertRaises(ValueError):
            run((entry, entry, entry))

    def test_smem_conflict_after_a_valid_item_invalidates_snapshot(self):
        buf = bytearray(512)
        struct.pack_into('<5I', buf, 0, 0x54525024, 0, 512, 272, 344)
        for pos, item in ((32, 135), (152, 136), (448, 137)):
            struct.pack_into('<HHIH', buf, pos, 0xa5a5, item, 104, 4)
        args = dict(alignment=64, owner=(1, 1), current=(1, 1))
        self.assertEqual(Hal.replay_smem_rescan(region=bytes(buf), **args)['offset'], 48)
        for pos, item in ((450, 136), (154, 135)):
            buf[pos] = item
            self.assertIsNone(Hal.replay_smem_rescan(region=bytes(buf), **args)['offset'])
            buf[pos] = 137

    def test_tlb_probe_unlock_allows_slot_replacement(self):
        args = dict(address=0xabcde123, context=0x1234, probed=(5, 1), value=42)
        for index, slot, read in ((255, 255, True), (256, 256, False),
                                  (0x80000002, -1, False)):
            for generation in (1, 2):
                row = Hal.replay_tlb_lookup(index=index, sampled=(5, generation), **args)
                self.assertEqual((row['key'], row['slot'], row['read']), (0x234abcde, slot, read))
                self.assertEqual(row['candidate'], 42 if read and generation == 1 else None)
                self.assertFalse(row['submission_verified'])

    def test_smem_same_offset_does_not_prove_same_record(self):
        buf = bytearray(512)
        struct.pack_into('<5I', buf, 0, 0x54525024, 0, 512, 152, 512)
        struct.pack_into('<HHIH', buf, 32, 0xa5a5, 135, 104, 4)
        first = ((7, 1), 64, bytes(buf))
        run = Hal.replay_smem_snapshots
        self.assertEqual(run(before=first, after=first)['offset'], 48)
        buf[48] = 1
        for second in (((7, 2), 64, first[2]), ((8, 1), 64, first[2]),
                       ((7, 1), 64, bytes(buf)), ((7, 1), 32, first[2])):
            self.assertIsNone(run(before=first, after=second)['offset'])
        buf[32] = 0
        bad = ((7, 1), 64, bytes(buf))
        self.assertFalse(run(before=bad, after=bad)['stable'])

    def test_rx_probe_rollback_does_not_imply_unlink(self):
        identity = (8, 1)
        rollback = ('probe_error', 'release_private')
        callback = ('find', 'unlock_rx', 'load', 'invoke', 'return')
        for pc in (0x1a8, 0x1c4):
            for order, overlap in ((callback + rollback, False), (rollback + callback, True),
                                   (callback[:3] + rollback + callback[3:], True)):
                row = Hal.replay_rx_lifetime(registration=identity, probe_failure=pc,
                                             events=tuple((name, identity) for name in order))
                self.assertTrue(row['private_released'])
                self.assertFalse(row['unlink_observed'] or row['release_overlap'])
                self.assertEqual(row['private_overlap'], overlap)
        with self.assertRaises(ValueError):
            Hal.replay_rx_lifetime(registration=identity, probe_failure=0x170, events=())

    def test_rx_unregister_can_overlap_after_mutex_unlock(self):
        identity = (8, 1)
        rx = ('find', 'unlock_rx', 'load', 'invoke', 'return')
        remove = ('unlink', 'unlock_remove', 'free')

        def run(names):
            return Hal.replay_rx_lifetime(registration=identity,
                                          events=tuple((name, identity) for name in names))

        cleanup = remove + ('remove_return', 'release_private')
        row = run(rx[:4] + cleanup + rx[4:])
        self.assertTrue(row['private_overlap'] and row['private_released'])
        row = run(rx[:4] + remove + rx[4:] + cleanup[3:])
        self.assertTrue(row['release_overlap'])
        self.assertFalse(row['private_overlap'])
        self.assertFalse(run(remove)['private_released'])
        with self.assertRaises(ValueError):
            run(remove + ('release_private',))
        for pos in range(2, 6):
            row = run(rx[:pos] + remove + rx[pos:])
            self.assertEqual(row['release_overlap'], pos < 5)
            self.assertFalse(row['external_hold_verified'])
        self.assertFalse(run(rx[:2] + remove[:2] + rx[2:] + remove[2:])['release_overlap'])
        for bad in (rx[:1] + remove, remove + rx, ('free',), ('find', 'find')):
            with self.assertRaises(ValueError):
                run(bad)
        with self.assertRaises(ValueError):
            Hal.replay_rx_lifetime(registration=identity, events=(('find', (8, 2)),))

    def test_sc8547a_short_transfer_is_unknown(self):
        for enabled, result, data, expected, attempt in (
                (1, 2, bytes([0, 8]), True, True), (2, 2, bytes([0, 8]), True, False),
                (1, 2, bytes([8, 0]), False, False), (1, 1, bytes([8]), None, False),
                (1, 0, b'', None, False), (1, -5, b'', None, False)):
            row = Hal.replay_sc8547a_irq(enabled=enabled, result=result, data=data)
            self.assertIs(row['status_bit'], expected)
            self.assertIs(row['report_attempt'], attempt)
            self.assertFalse(row['independent_input_verified'])
        for result, data in ((1, bytes(2)), (3, bytes(3)), (True, bytes(1)), (-5, bytes(1))):
            with self.assertRaises(ValueError):
                Hal.replay_sc8547a_irq(enabled=1, result=result, data=data)

    def test_node_release_does_not_prove_operation5_target_ownership(self):
        for lock in (0, 47):
            for target in (None, (12, 1), (12, 2)):
                row = Hal.replay_operation5_record(wait_result=0, lock_result=lock, queue=(8, 9),
                                                   captured=(12, 1), resolved=target)
                self.assertEqual(row['node'], 8)
                self.assertTrue(row['release_path'])
                self.assertEqual(row['lookup_miss'], target is None)
                self.assertEqual(row['reused'], target == (12, 2))
                self.assertEqual(row['target'], target if not lock and target == (12, 1) else None)
                self.assertFalse(row['consumption_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_operation5_record(wait_result=0, lock_result=0, queue=(),
                                         captured=None, resolved=(12, 1))

    def test_rx_unlink_needs_client_epoch_and_last_reader(self):
        def replay(events, external=(1, 2)):
            return Hal.replay_rx_drain(registration=(1, 2), external=external, events=events)

        before = (('capture', 1), ('capture', 2), ('unlink', 0), ('return', 2))
        self.assertEqual(replay(before)['outstanding'], 1)
        self.assertTrue(replay(before + (('return', 1), ('release', 0)))['drained'])
        late = replay(before + (('release', 0), ('return', 1)))
        self.assertTrue(late['premature_release'])
        self.assertFalse(late['drained'])
        for other in ((1, 1), (2, 2)):
            self.assertTrue(replay((('unlink', 0), ('release', 0)), other)['linked'])
        with self.assertRaises(ValueError):
            replay(before + (('capture', 3),))

    def test_ufcs_handlers_take_state_from_different_bytes(self):
        for reg, state in ((0x41, 3), (0x43, 2)):
            row = Hal.replay_ufcs_block(register=reg, result=3, data=bytes([64, 128, 0]), state=1)
            self.assertEqual(row['state'], state)
            self.assertFalse(row['independent_ocp_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_ufcs_block(register=0x0e, result=2, data=bytes(2), state=1)

    def test_vooc_item_disable_and_replacement(self):
        original = (0x2178, 1)
        for listed in (original, None, (0x2178, 2)):
            for disabled in (False, True):
                row = Hal.replay_vooc_descriptor(captured=original, current=listed,
                                                 disabled=disabled, cached=1)
                self.assertEqual(row['candidate'], 1 if not disabled and listed == original else None)
                self.assertEqual(row['rejection'], -524 if disabled else None)

    def test_mask_defaults_and_later_writer(self):
        run = Hal.replay_glink_mask
        for word, value in ((0x3ff, None), (0x400, 0), (0x5ff, 0), (0x600, 1),
                            (0x800, 3), (0x4400, None)):
            self.assertEqual(run(physical_word=word)['initial'], value)
        row = run(physical_word=0x800, replacement=0)
        self.assertEqual((row['initial'], row['observed']), (3, 0))
        self.assertFalse(row['runtime_verified'])

    def test_endpoint_name_reuse_does_not_release_original(self):
        original = (4, 1)
        for listed in (None, original, (4, 2)):
            row = Hal.replay_endpoint_unbind(captured=original, listed=listed,
                                             callback_cleared=True, in_flight=True)
            self.assertEqual(row['original_cleared'], listed == original)
            self.assertFalse(row['transport_quiet'] or row['queue_drained'])
        row = Hal.replay_endpoint_unbind(captured=original, listed=None,
                                         callback_cleared=True, in_flight=False)
        self.assertTrue(row['transport_quiet'])
        self.assertFalse(row['private_reference_released'])

    def test_fv_suppressed_shared_and_stale_completions(self):
        from controller.link import Reply
        def run(reply=None, **options):
            args = dict(soccp=False, link_state=1, flag=0, gate=0)
            return Hal.replay_fv_reply(reply=reply, **dict(args, **options))
        for row in (run(link_state=0), run(flag=1, gate=1)):
            self.assertFalse(row['submitted'])
            self.assertEqual(row['status'], 0)
            self.assertFalse(row['hardware_feedback'])
        self.assertEqual(run()['status'], -110)
        self.assertEqual(run(Reply(0x31, 8, 0, status=1))['status'], -61)
        self.assertIsNone(run(Reply(0x31, 8, 0, size=16))['status'])
        for opcode in (0x31, 0x33, 0x300):
            row = run(Reply(opcode, 8, 0))
            self.assertEqual(row['status'], 0)
            self.assertEqual(row['matching_route'], opcode == 0x31)
            self.assertFalse(row['generation_verified'] or row['hardware_feedback'])
        self.assertFalse(run(Reply(0x31, 9, 0))['index_matches'])
        self.assertIsNone(run(Reply(0x300, 104, 0), soccp=True)['index_matches'])
        with self.assertRaises(ValueError):
            run(Reply(0x31, 8, 0), link_state=0)

    def test_smem_failed_query_retains_cache_without_validating_reader(self):
        old, new = (135, 1), (135, 2)
        def run(status, before, after):
            return Hal.replay_project_cache(previous=old, queried=new, status=status,
                                           before=before, after=after)
        self.assertEqual(run(1, old, old)['cache'], old)
        self.assertIsNone(run(1, old, old)['candidate'])
        self.assertIsNone(run(0, old, new)['candidate'])
        self.assertEqual(run(0, new, new)['candidate'], new)
        self.assertFalse(run(0, new, new)['synchronized'])

    def test_core_private_clear_is_not_a_drain(self):
        def run(**changes):
            args = dict(captured=(1, 1), listed=(1, 1), callback_cleared=True,
                        in_flight=False, core_returned=True, work_drained=True)
            return Hal.replay_rpmsg_release(**dict(args, **changes))
        self.assertTrue(run()['release_candidate'])
        for change in (dict(listed=(1, 2)), dict(work_drained=False),
                       dict(in_flight=True), dict(callback_cleared=False)):
            row = run(**change)
            self.assertTrue(row['device_private_cleared'])
            self.assertFalse(row['release_candidate'])
        self.assertFalse(run(core_returned=False)['release_candidate'])

    def test_exit_dump_rejects_short_or_cross_generation_reads(self):
        for chip in ('a', 'd'):
            def read(last):
                return Hal.replay_sc8547_dump(chip, ((1, 1, b'x'),) * 3 + (last,))
            good = read((1, 1, bytes([0])))
            self.assertTrue(good['complete'])
            self.assertEqual(good['values'][15], 0)
            self.assertFalse(good['atomic_snapshot'] or good['independent_ocp_verified'])
            for length in (0, -5):
                self.assertIsNone(read((1, length, b''))['values'][15])
            self.assertFalse(read((2, 1, b'x'))['complete'])
            with self.assertRaises(ValueError):
                read((1, 0, b'x'))

    def test_exit_can_requeue_after_irq_release(self):
        for chip in ('a', 'd'):
            steps = ('free_irq_return', 'drain', 'cp_exit_queued')
            for tail in (('devres_release',), ('drain', 'devres_release', 'cp_exit_queued')):
                self.assertTrue(Hal.replay_sc8547_teardown(chip, steps + tail)['unsafe_release'])
            row = Hal.replay_sc8547_teardown(chip, steps + ('drain', 'devres_release'))
            self.assertFalse(row['unsafe_release'])

    def test_gauge_outputs_are_not_tuple_current_samples(self):
        def run(x=5, y=6, outputs=(None, None), status=6):
            return Hal.replay_gauge_ratio(rows=((5, 6, 999), (8, 9, 1)), field3308=x,
                                          field3300=y, outputs=outputs, read_status=status)
        self.assertEqual(run()['configured_ma'], 10900)
        self.assertEqual(run(y=7)['matched_index'], 1)
        self.assertEqual(run(x=9)['configured_ma'], 9100)
        self.assertEqual(run(outputs=(0, 100))['configured_ma'], 0)
        self.assertEqual(run(y=10, outputs=(10, 20))['configured_ma'], 20)
        for status in (-22, 3):
            self.assertIsNone(run(status=status)['configured_ma'])
        self.assertFalse(run()['input_feedback'])

    def test_diagnostic_borrow_release_stays_with_captured_object(self):
        old = (100, 1)
        def run(key, word=0x510001):
            return Hal.replay_diag_slot_get(slot=old, reloaded=key, word=word)
        self.assertEqual(run(old)['candidate'], old)
        for key in (None, (100, 2), (101, 1)):
            self.assertIsNone(run(key)['candidate'])
            self.assertEqual(run(key)['release_object'], old)
        self.assertIsNone(run(old, 0x51fffd)['release_object'])

    def test_mask_redirect_reloads_thread_byte_without_bit19_override(self):
        def run(ssr=0, second=1 << 17, value=0, epoch=3):
            return Hal.replay_mask_redispatch(ssr=ssr, inherited=1, redirect_ssr=second,
                    reloaded=value, before=(3, 9), after=(epoch, 9), physical_word=0x800)
        self.assertEqual(run()['candidate'], 9)
        self.assertTrue(run(second=0)['fault_path'])
        self.assertIsNone(run(second=(1 << 17) | (1 << 19), value=2)['candidate'])
        self.assertFalse(run(ssr=1 << 19)['redirected'])
        self.assertIsNone(run(epoch=4)['candidate'])

    def test_fv_private_flush_cannot_drain_system_init_work(self):
        run = Hal.replay_fv_isolation
        prefix = ('submit', 'timeout', 'stop', 'callbacks_done')
        for queue, other in (('rx_done', 'init_done'), ('init_done', 'rx_done')):
            self.assertEqual(run(prefix + (queue, 'submit'))['rejected'], 1)
            with self.assertRaises(ValueError):
                run(prefix + (queue, 'rebind'))
            self.assertEqual(run(prefix + (queue, other, 'rebind'))['state'], 'ready')
            self.assertEqual(run(prefix + (queue, 'reply'))['state'], 'quarantine')
        with self.assertRaises(ValueError):
            run(('submit', 'timeout', 'rx_done'))

    def test_xbl_indirect_argument_at_resolved_callee(self):
        from ota_policy import xbl_address_pairs
        def run(upper=0x297, branch=0x009280e7, add=0xfff50513):
            # AUIPC a0,1 / AUIPC t0,0 / JALR ra,9(t0) clears bit zero.
            code = struct.pack('<4I', 0x1517, upper, branch, add)
            return list(xbl_address_pairs(code, call=True, indirect=True))
        self.assertEqual(run(), [(0, (4, 4), True, 4095)])
        self.assertFalse(run(upper=0x517, branch=0x008500e7))
        self.assertFalse(run(branch=0x008300e7))
        self.assertFalse(run(branch=0x00828067))
        self.assertFalse(run(branch=0xff0280e7))
        with self.assertRaises(ValueError):
            list(xbl_address_pairs(b'', indirect=True))

    def test_sc8547d_version_probe_can_change_vote_even_on_mismatch(self):
        run = Hal.replay_sc8547d_version
        for compatible, ufcs in ((False, False), (True, False), (False, True)):
            self.assertFalse(run(compatible=compatible, ufcs_phy=ufcs, result=None)['attempted'])
        for sample in (-5, 0, 0x48, 0x49, 0xff):
            row = run(compatible=True, ufcs_phy=True, result=sample)
            self.assertEqual(row['registration_candidate'], sample == 0x49)
            self.assertEqual(row['iic_withdraw_called'], sample >= 0)
            self.assertEqual(row['error_handler_called'], sample < 0)
            self.assertFalse(row['board_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            run(compatible=False, ufcs_phy=True, result=0x49)

    def test_ibus_report_failures_and_zero_return(self):
        def report(*, count=10, elapsed=86400, allocated=None, publish=None, topic=True,
                   result=10, tracking=0, previous=0, byte=8):
            data = (bytes(9) + bytes([byte]))[:max(0, result)]
            return Hal.replay_sc8547d_ibus_report(previous=previous, result=result, data=data,
                    tracking=tracking, count=count, elapsed=elapsed, allocated=allocated,
                    publish=publish, topic=topic)
        for row in (report(allocated=True, publish=-5), report(count=11),
                    report(allocated=True, publish=0)):
            self.assertEqual(row['upload_status'], 0)
            self.assertFalse(row['delivery_verified'] or row['independent_ocp_verified'])
        self.assertTrue(report(allocated=True, publish=-5)['freed_after_failure'])
        self.assertTrue(report(count=11)['limited'])
        self.assertEqual(report(count=11, elapsed=86401, allocated=False)['count'], 1)
        self.assertEqual(report(allocated=False)['count'], 11)
        self.assertEqual(report(topic=False)['upload_status'], -22)
        self.assertEqual(report(topic=False)['count'], 10)
        self.assertIsNone(report(result=9)['upload_status'])
        self.assertIsNone(report(byte=0x18)['upload_status'])
        for row in (report(result=-5, previous=8, allocated=True, publish=0),
                    report(byte=0, tracking=8, allocated=True, publish=0)):
            self.assertEqual(row['item'], 26)
            self.assertFalse(row['delivery_verified'])
        with self.assertRaises(ValueError):
            report(count=11, elapsed=-1, allocated=True, publish=0)

    def test_mask_donation_ties_and_reused_addresses(self):
        a, b, c = (1, 1), (2, 1), (3, 1)
        chain = ((a, 3), (b, 6), (c, 9))
        def donate(value, owner=c):
            return Hal.replay_mask_reorder(chain=chain, owner=owner, inherited=value)
        self.assertEqual(donate(10), chain)
        self.assertEqual(donate(6), ((a, 3), (b, 6), (c, 6)))
        self.assertEqual(donate(4), ((a, 3), (c, 4), (b, 6)))
        self.assertEqual(donate(3), ((c, 3), (a, 3), (b, 6)))
        for invalid in ((3, 2), (4, 1)):
            with self.assertRaises(ValueError):
                donate(1, invalid)
        with self.assertRaises(ValueError):
            Hal.replay_mask_reorder(chain=chain[::-1], owner=c, inherited=2)

    def test_rx_pending_coalesces_and_rearms_while_running(self):
        run = Hal.replay_fv_pending
        pre = ('submit', 'timeout', 'append', 'append', 'start', 'rx_capture',
               'append', 'rx_return', 'stop', 'callbacks_done', 'init_done')
        row = run(pre)
        self.assertEqual((row['accepted'], row['coalesced'], row['rx_linked']), (2, 1, 1))
        self.assertTrue(row['pending'])
        for invalid in (('rx_done',), ('start', 'empty_return'), ('rx_capture',)):
            with self.assertRaises(ValueError):
                run(pre + invalid)
        self.assertEqual(run(pre + ('start', 'rx_capture', 'rx_return', 'rx_done',
                                   'rebind'))['state'], 'ready')
        # A second submission before tail capture may already have been consumed.
        extra = ('append', 'start', 'append', 'rx_capture', 'rx_return')
        self.assertTrue(run(extra)['pending'])
        self.assertFalse(run(extra + ('start', 'empty_return'))['pending'])

    def test_xbl_indirect_call_after_register_copy(self):
        from ota_policy import xbl_slot_calls
        def scan(move=0x28313, tail=0x13, target=0x300e7):
            code = struct.pack('<IHIII', 0x01c52283, 1, move, tail, target)
            return list(xbl_slot_calls(code, skip=2, transfer_at=1))
        self.assertEqual(scan(), [(0, 10, 28, 6)])
        self.assertFalse(scan(move=0x128313))
        self.assertFalse(scan(tail=0x313))
        self.assertFalse(scan(target=0x280e7))
        code = struct.pack('<HHH', 0x554c, 0x832e, 0x9302)
        self.assertEqual(list(xbl_slot_calls(code, transfer_at=0)), [(0, 10, 44, 6)])
        for invalid in (-1, 1, True):
            with self.assertRaises(ValueError):
                list(xbl_slot_calls(code, transfer_at=invalid))

    def test_sc8547d_ibus_origin_and_report_priority(self):
        def run(length, byte=0, previous=0, tracking=0, probe=False, rank=14):
            data = (bytes(9) + bytes([byte]))[:max(0, length)]
            return Hal.replay_sc8547d_status_tail(result=length, data=data, previous=previous,
                    tracking=tracking, probe_only=probe, priority=rank)
        full = run(10, 8)
        self.assertEqual(full['selected'], 12)
        self.assertTrue(full['ibus_mirror'] and full['complete'])
        self.assertFalse(full['independent_ocp_verified'] or full['shunt_verified'])
        for length in range(10):
            self.assertFalse(run(length, previous=8)['ibus_mirror'])
            self.assertFalse(run(length)['complete'])
        failed = run(-5, previous=8)
        self.assertEqual(failed['selected'], 12)
        self.assertFalse(failed['complete'])
        injected = run(10, tracking=9)
        self.assertEqual(injected['tracking_after'], 1)
        self.assertTrue(injected['ibus_tracking'] and not injected['ibus_mirror'])
        probe = run(10, tracking=9, probe=True)
        self.assertEqual(probe['tracking_after'], 9)
        self.assertIsNone(probe['selected'])
        for byte, expected in ((0x88, 12), (0x48, 9), (0x18, 11), (0x20, None)):
            self.assertEqual(run(10, byte)['selected'], expected)
        self.assertIsNone(run(10, 8, rank=8)['selected'])

    def test_integer_cleanup_does_not_withdraw_ratio_vote(self):
        for protocol, pdo in (('ufcs', 0), ('vooc', None)):
            def run(value, status):
                return Hal.replay_ratio_clear(protocol, prior=2300, cached=value,
                        override=2300, certified=True, vote_status=status, pdo_status=pdo)
            self.assertEqual(run(0, None)['candidate'], 2300)
            row = run(9100, 0)
            self.assertFalse(row['withdrawn'] or row['freshness_verified'])
            self.assertEqual((row['stored_override'], row['candidate']), (2300, 9100))
            self.assertIsNone(run(9100, -5)['candidate'])
        bypass = Hal.replay_ratio_clear('ufcs', prior=2300, cached=None, override=2300,
                                       certified=True, vote_status=None, pdo_status=-5)
        self.assertFalse(bypass['read'])
        self.assertEqual(bypass['candidate'], 2300)

    def test_project_byte_does_not_replace_upper_bytes(self):
        for code in (33, 34, 38):
            key = 'selector_match' if code == 38 else 'range_match'
            self.assertTrue(Hal.replay_project_byte(prior=0, record=256+code)[key])
            self.assertFalse(Hal.replay_project_byte(prior=256, record=code)[key])
        row = Hal.replay_project_byte(prior=38, record=None)
        self.assertTrue(row['selector_match'])
        self.assertFalse(row['low_byte_updated'] or row['platform_verified'])

    def test_resume_overwrite_requires_both_tags_and_negative_byte(self):
        run = Hal.replay_trap_resume_slot
        for entry in (0xfe004d01, 0xfe005075, 0xfe1030c8, 0xfe0013bc):
            row = run(entry=entry, r28=8, elr=4, thread40=255)
            self.assertEqual(row['slot64'], 4)
            self.assertFalse(row['sampled'] or row['resume_verified'])
        for r28, value, expected in ((0, 255, 4), (8, 127, 4), (8, 128, 8)):
            row = run(entry=0x1003, r28=r28, elr=4, thread40=value)
            self.assertEqual(row['slot64'], expected)

    def test_mask_handoff_distinguishes_last_waiter_and_reused_owner(self):
        def run(owner, successor=None):
            return Hal.replay_mask_handoff(owner=owner, caller=(1, 2), head=(2, 1),
                    successor=successor, priorities=(7, 6), saved_pc=8, running=(2, 1), pc=8)
        self.assertIsNone(run((1, 1))['detached'])
        self.assertIsNone(run((1, 2))['next_owner'])
        row = run((1, 2), (3, 1))
        self.assertEqual(row['next_owner'], (2, 1))
        self.assertTrue(row['waiter_resumed'])
        self.assertFalse(row['lock_verified'])

    def test_mask_vector_replacement_invalidates_repeated_dispatch(self):
        def run(epochs):
            return Hal.replay_mask_redirects(ssr=0, inherited=1, before=(2, 9), after=(2, 9),
                    reloads=((1 << 17, 2), (1 << 17, 0)), physical_word=0x800,
                    vector_epochs=epochs)
        self.assertEqual(run((4, 4, 4))['candidate'], 9)
        self.assertIsNone(run((4, 5, 4))['candidate'])
        self.assertTrue(run((4, 4, 5))['unresolved'])
        with self.assertRaises(ValueError):
            run((4, 4))

    def test_rx_append_after_tail_capture_needs_another_pass(self):
        run = Hal.replay_fv_isolation
        for result in ('rx_accepted', 'rx_no_new_work'):
            prefix = ('submit', 'timeout', 'rx_accepted', 'rx_capture', result,
                      'rx_return', 'stop', 'callbacks_done', 'init_done')
            self.assertEqual(run(prefix)['rx_linked'], 1)
            with self.assertRaises(ValueError):
                run(prefix + ('rx_done',))
            self.assertEqual(run(prefix + ('rx_capture', 'rx_return', 'rx_done',
                                           'rebind'))['state'], 'ready')

    def test_dump_running_survives_irq_stop_and_requeue(self):
        for chip in ('a', 'd'):
            def run(*events):
                return Hal.replay_sc8547_teardown(chip, ('handler', 'dump_start',
                                                         'free_irq_return') + events)
            self.assertTrue(run('devres_release')['unsafe_release'])
            with self.assertRaises(ValueError):
                run('drain')
            self.assertTrue(run('cp_exit_queued', 'dump_return')['work_pending'])
            self.assertFalse(run('dump_return', 'drain', 'devres_release')['unsafe_release'])

    def test_xbl_dynamic_gap_rejects_clobber_or_branch(self):
        from ota_policy import xbl_slot_calls
        def scan(word, skip=2):
            code = struct.pack('<IHIH', 0x01c52283, 1, word, 0x9282)
            return list(xbl_slot_calls(code, skip=skip))
        self.assertEqual(scan(0x13), [(0, 10, 28, 5)])
        self.assertFalse(scan(0x293))
        self.assertFalse(scan(0x63))
        self.assertFalse(scan(0x13, 1))
        for gap in (-1, True, 4):
            with self.assertRaises(ValueError):
                scan(0x13, gap)

    def test_ratio_override_bypasses_refresh_only_when_authorized(self):
        for enabled in (False, True):
            for certified in (False, True):
                row = Hal.replay_ratio_source('vooc', prior=None, enabled=enabled,
                        certified=certified, override=3210, cached=9100, vote_status=0)
                self.assertEqual(row['candidate'], 3210 if enabled and certified else 9100)
                self.assertFalse(row['freshness_verified'])

    def test_ratio_skip_preserves_vote_but_failed_callback_is_unknown(self):
        for protocol, pdo in (('vooc', None), ('ufcs', 0)):
            def run(status, value, result=None):
                return Hal.replay_ratio_vote(protocol, prior=9100, read_status=status,
                                             sample=value, vote_status=result, pdo_status=pdo)
            for status, value in ((-5, 10900), (0, 0), (0, -1)):
                row = run(status, value)
                self.assertFalse(row['called'])
                self.assertEqual(row['candidate'], 9100)
            self.assertIsNone(run(0, 10900, -5)['candidate'])
            row = run(0, 3210, 0)
            self.assertEqual(row['candidate'], 3210)
            self.assertFalse(row['hardware_feedback'] or row['independent_ocp_verified'])
            with self.assertRaises(ValueError):
                run(0, True, 0)
        self.assertFalse(Hal.replay_ratio_vote('ufcs', prior=None, read_status=None,
                                                sample=None, pdo_status=-5)['read'])

    def test_mask_repeated_redirects_need_live_ssr_each_time(self):
        flag = (1 << 17) | (1 << 19)
        def run(*samples, epoch=1):
            return Hal.replay_mask_redirects(ssr=0, inherited=2, reloads=samples,
                    before=(1, 9), after=(epoch, 9), physical_word=0x800)
        self.assertTrue(run((flag, 1), (flag, 2))['unresolved'])
        self.assertTrue(run((flag, 1), (0, 0))['fault_path'])
        self.assertEqual(run((flag, 1), (flag, 0))['candidate'], 9)
        self.assertIsNone(run((flag, 1), (flag, 0), epoch=2)['candidate'])
        with self.assertRaises(ValueError):
            run((flag, 1), (flag, 255))

    def test_fv_requeue_revokes_drain(self):
        quiet = ('submit', 'timeout', 'stop', 'callbacks_done')
        for queue in ('rx', 'init'):
            done, again = queue + '_done', queue + '_requeued'
            run = Hal.replay_fv_isolation
            self.assertEqual(run(quiet + (done, again))['state'], 'quiet')
            late = quiet + ('work_done', again)
            self.assertEqual(run(late + ('submit',))['rejected'], 1)
            with self.assertRaises(ValueError):
                run(late + ('rebind',))
            fresh = late + (done, 'rebind')
            self.assertEqual(run(fresh)['state'], 'ready')
            self.assertEqual(run(fresh + (again,))['state'], 'quarantine')

    def test_switching_cancel_does_not_cancel_dump(self):
        row = Hal.replay_sc8547_teardown('d', ('handler', 'free_irq_return',
                                              'cancel_switching', 'devres_release'))
        self.assertTrue(row['work_pending'] and row['unsafe_release'])

    def test_xbl_slot_call_requires_matching_register_and_link(self):
        from ota_policy import xbl_slot_calls
        def scan(load, call):
            return list(xbl_slot_calls(struct.pack('<II', load, call)))
        self.assertEqual(scan(0x01c52283, 0x280e7), [(0, 10, 28, 5)])
        self.assertEqual(scan(0xffc52283, 0x280e7), [(0, 10, -4, 5)])
        self.assertFalse(scan(0x01c52283, 0x300e7))
        self.assertFalse(scan(0x01c52283, 0x28067))
        self.assertFalse(list(xbl_slot_calls(struct.pack('<I', 0x01c52283))))
        self.assertEqual(list(xbl_slot_calls(struct.pack('<HH', 0x554c, 0x9582))),
                         [(0, 10, 44, 11)])

    def test_gauge_filter_counts_triples_even_after_failed_read(self):
        run = Hal.replay_gauge_filter
        self.assertFalse(run(prior=1, cells=-22)['disable_34'])
        self.assertTrue(run(prior=0, cells=-22)['disable_34'])
        self.assertFalse(run(prior=0, cells=63, read_status=63)['complete_rows'])
        self.assertTrue(run(prior=3, cells=2, read_status=2)['disable_34'])
        for status in (-5, 3, 6):
            row = run(prior=0, cells=6, read_status=status)
            self.assertEqual(row['count'], 2)
            self.assertEqual(row['complete_rows'], status == 6)
            self.assertFalse(row['shunt_verified'])
        with self.assertRaises(ValueError):
            run(prior=0, cells=-1, read_status=0)

    def test_mask_vector_and_same_value_intervening_writer(self):
        def run(ssr, after):
            return Hal.replay_mask_snapshot(ssr=ssr, inherited=2, physical_word=0x800,
                                            before=(5, 9), after=after)
        self.assertIsNone(run(0, (5, 9))['candidate'])
        self.assertEqual(run(1 << 19, (5, 9))['candidate'], 9)
        for after in ((6, 9), (5, 8)):
            self.assertIsNone(run(1 << 19, after)['candidate'])

    def test_diag_same_pointer_different_generation(self):
        key = (32, 1)
        def run(current, result=1):
            return Hal.replay_diag_release(captured=key, occupied=key, reloaded=current,
                                           put_result=result)
        self.assertTrue(run(key)['destructor_candidate'])
        self.assertTrue(run((32, 2))['pointer_match'])
        for current in (None, (32, 2), (33, 1)):
            self.assertFalse(run(current)['release_candidate'])
        self.assertFalse(run(key, 0)['destructor_candidate'])

    def test_fv_timeout_requires_ordered_drain_before_rebinding(self):
        run = Hal.replay_fv_isolation
        timeout = ('submit', 'timeout')
        drain = ('stop', 'callbacks_done', 'work_done', 'rebind')
        for i in range(4):
            self.assertEqual(run(timeout + drain[:i] + ('submit',))['rejected'], 1)
        row = run(timeout + ('reply',) + drain + ('submit', 'reply'))
        self.assertEqual((row['state'], row['dropped'], row['rejected']), ('pending', 2, 0))
        self.assertFalse(row['hardware_feedback'] or row['retry_confirmed'])
        self.assertEqual(run(timeout + drain[:3] + ('reply',))['state'], 'quarantine')
        with self.assertRaises(ValueError):
            run(timeout + ('stop', 'work_done'))

    def test_xbl_direct_callee_consumes_argument(self):
        from ota_policy import xbl_address_pairs
        def run(jal, add=0xfff50513):
            # AUIPC a0,1 / JAL ra,+8 / padding / ADDI a0,a0,-1
            return list(xbl_address_pairs(struct.pack('<4I', 0x1517, jal, 0, add), call=True))
        self.assertEqual(run(0x8000ef), [(0, (4, 4), True, 4095)])
        self.assertFalse(run(0x80006f))
        self.assertFalse(run(0x8000ef, 0xfff58513))
        self.assertFalse(run(0x10000ef))
        code = struct.pack('<III', 0xfff50513, 0x1517, 0xff9ff0ef)
        self.assertEqual(list(xbl_address_pairs(code, call=True)), [(4, (4, 4), True, 4095)])

    def test_mask_reference_keeps_bit_until_last_release(self):
        mask, count = 3, 0
        for release, expected in ((False, 11), (False, 11), (True, 11), (True, 3)):
            row = Hal.replay_mask_reference(mask=mask, count=count, bit=3, release=release)
            mask, count = row['mask'], row['count']
            self.assertEqual(mask, expected)
            self.assertFalse(row['dispatch_verified'])
        for count, release in ((0, True), (0xffffffff, False)):
            with self.assertRaises(ValueError):
                Hal.replay_mask_reference(mask=0, bit=1, count=count, release=release)

    def test_trap111_selects_mask_writer_only_on_first_vector(self):
        for vector in range(3):
            for selector in (0, 2, 6, 12):
                row = Hal.replay_mask_dispatch(vector_index=vector, selector=selector,
                                               physical_word=0x800, word52=0)
                self.assertEqual(row['initial'], 3)
                self.assertEqual(row['candidate'], 0 if (vector, selector) == (0, 2) else None)
                self.assertFalse(row['runtime_verified'])

    def test_runtime_fast_link_does_not_follow_block_backed_inode(self):
        from merged_policy import ext4_file
        image = bytearray(8192)
        for offset, value in ((1048, 2), (1064, 4), (1080, 0xef53), (1112, 256), (4104, 1)):
            struct.pack_into('<I', image, offset, value)
        pos = 4096 + 256
        struct.pack_into('<H2xI', image, pos, 0xa1ff, 5)
        image[pos+40:pos+45] = b'/apex'
        self.assertEqual(ext4_file({0: image}, [], 5, fast_link=True), b'/apex')
        struct.pack_into('<I', image, pos+28, 8)
        with self.assertRaises(ValueError):
            ext4_file({0: image}, [], 5, fast_link=True)

    def test_double_copy_keeps_pc_and_second_destination(self):
        from ota_policy import xbl_address_pairs
        def scan(middle=0x193, final=0xfff30313):
            # AUIPC x3, C.MV x5,x3, overwrite x3, ADDI x6,x5,0, ADDI x6,x6,-1
            code = struct.pack('<IHIII', 0x1197, 0x828e, middle, 0x28313, final)
            return list(xbl_address_pairs(code, skip=1, transfer=True, second=1))
        self.assertEqual(scan(), [(0, (4, 4), True, 4095)])
        self.assertFalse(scan(0x293))
        self.assertFalse(scan(final=0xfff28293))
        for value in (False, -1, 2):
            with self.assertRaises(ValueError):
                list(xbl_address_pairs(b'', skip=1, transfer=True, second=value))

    def test_short_selected_chunk_reaches_zero_page_loop(self):
        for limit, mask, expected in ((4096, 2, True), (4096, 1, False),
                                      (4095, 1, True), (4097, 1, False)):
            row = Hal.replay_glink_chunks(source=1, destination=0x10000, length=4097,
                                          limit=limit, mask=mask)
            self.assertEqual(row['zero_page_entry'], expected)
            self.assertFalse(row['copy_verified'])

    def test_fv_late_completion_after_serialized_retry(self):
        from controller.link import Reply
        old, new = (488, 1), (488, 2)
        def run(source, **kwargs):
            return Hal.replay_fv_retry(prior=old, current=new, callback=source,
                                       reply=Reply(0x31, 8, 0, **kwargs))
        self.assertTrue(run(old)['stale_success'])
        self.assertFalse(run(new)['stale_success'])
        self.assertFalse(run(old, status=1)['stale_success'])
        for source in (old, new):
            row = run(source)
            self.assertTrue(row['matching_route'] and row['index_matches'])
            self.assertFalse(row['retry_confirmed'] or row['hardware_feedback'])
        with self.assertRaises(ValueError):
            run((488, 3))

    def test_managed_release_needs_separate_irq_and_work_drain(self):
        for chip in ('a', 'd'):
            def run(*events):
                return Hal.replay_sc8547_teardown(chip, events)
            self.assertTrue(run('devres_release')['unsafe_release'])
            self.assertTrue(run('drain', 'handler', 'free_irq_return', 'devres_release')['unsafe_release'])
            row = run('handler', 'free_irq_return', 'drain', 'devres_release')
            self.assertFalse(row['unsafe_release'] or row['independent_ocp_verified']
                             or row['shunt_verified'])
            with self.assertRaises(ValueError):
                run('free_irq_return', 'handler')

    def test_delayed_copy_uses_original_pc_and_tracks_new_register(self):
        from ota_policy import xbl_address_pairs
        def scan(first, second):
            code = struct.pack('<IIHII', 0x1197, first, 0x828e, second, 0xfff28293)
            return list(xbl_address_pairs(code, skip=2, transfer=True, delay=1))
        self.assertEqual(scan(0x293, 0x193), [(0, (4, 4), True, 4095)])
        self.assertFalse(scan(0x193, 0x193))
        self.assertFalse(scan(0x293, 0x293))
        self.assertFalse(scan(0x63, 0x193))
        with self.assertRaises(ValueError):
            list(xbl_address_pairs(b'', skip=1, transfer=True, delay=2))

    def test_startup_needed_bounds_and_termination(self):
        from merged_policy import needed_libraries
        data = bytearray(320)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q', data, 40, 64)
        struct.pack_into('<HH', data, 58, 64, 3)
        struct.pack_into('<I16xQQI12xQ', data, 132, 6, 256, 32, 2, 16)
        struct.pack_into('<I16xQQI12xQ', data, 196, 3, 288, 9, 0, 0)
        struct.pack_into('<QQ', data, 256, 1, 1)
        data[289:297] = b'liba.so\0'
        self.assertEqual(needed_libraries(data), {'liba.so'})
        data[296] = 1
        with self.assertRaises(ValueError):
            needed_libraries(data)
        data[296] = 0
        data[272] = 2
        with self.assertRaises(ValueError):
            needed_libraries(data)

    def test_fv_cache_epoch_rewrite_and_overflow(self):
        def run(current, request=9, bypass=False, ok=True):
            return Hal.replay_fv_cache('board7.dtbo', property_ok=ok, snapshot=(1, 2),
                                       current=current, request=request, bypass=bypass)
        self.assertEqual(run((1, 2))['candidate'], 18)
        self.assertEqual(run((1, 2), bypass=True)['candidate'], 9)
        for row in (run((1, 1)), run((2, 2)), run((1, 2), ok=False), run((1, 2), 2**30)):
            self.assertIsNone(row['candidate'])
            self.assertFalse(row['applied_verified'] or row['independent_ocp_verified'])
        self.assertEqual(run((1, 3))['raw_word'], 27)

    def test_captured_endpoint_is_not_rejected_by_unlink(self):
        run = Hal.replay_platform_rx
        self.assertEqual(run(size=11)['status'], -22)
        self.assertEqual(run(size=12, allocated=False)['status'], -12)
        row = run(size=12, allocated=True, unlinked=True, queued=False)
        self.assertEqual(row['status'], 0)
        self.assertTrue(row['after_unlink'])
        self.assertFalse(row['delivery_verified'])
        late = run(size=12, allocated=True, destroyed=True)
        self.assertTrue(late['unsafe'])
        self.assertIsNone(late['status'])
        with self.assertRaises(ValueError):
            run(size=12, allocated=True, destroyed=True, queued=True)

    def test_vooc_zero_filters_do_not_suppress_equal_callback_output(self):
        row = Hal.replay_vooc_item4(previous=1, sample=1, notify=True, message=(1, 2), scheduled=False)
        self.assertTrue(row['updated'])
        self.assertFalse(row['scheduled'] or row['same_message_retry_verified'])
        row = Hal.replay_vooc_item4(previous=0, sample=1, notify=False, message=(1, 3))
        self.assertEqual((row['cache'], row['reference'], row['updated']), (1, 0, False))

    def test_glink_mask_skip_and_partial_tail(self):
        run = Hal.replay_glink_chunks
        args = dict(source=0xfe37bd40, destination=0xfe128368-0x80000,
                    length=0x100000, limit=0x80000)
        for mask, expected in ((0, 0), (1, 0), (2, 4), (3, 4)):
            row = run(**args, mask=mask)
            self.assertEqual(row['slot_page_bytes'], expected)
            self.assertIsNone(row['unresolved_tail'])
            self.assertFalse(row['copy_verified'] or row['zero_fill_verified'])
        args['length'] = 0x80004
        self.assertEqual(run(**args, mask=2)['unresolved_tail'], 4)
        self.assertEqual(run(**args, mask=2)['slot_page_bytes'], 0)
        self.assertIsNone(run(**args, mask=1)['unresolved_tail'])
        with self.assertRaises(ValueError):
            run(**dict(args, limit=0), mask=3)

    def test_smem_capture_survives_replacement_only_as_raw_evidence(self):
        table = (0x60d0, 1)
        for slot, method in enumerate((0x2570, 0x2674, 0x278c, 0x2810)):
            for current in (None, (0x6208, 2), (0x60d0, 2), table):
                row = Hal.replay_smem_capture(loaded=table, current=current, slot=slot*8)
                self.assertEqual(row['captured'], method)
                self.assertEqual(row['candidate'], method if current == table else None)
                self.assertFalse(row['synchronized'])

    def test_diag_saturation_initialization_and_permanent_tag(self):
        for word, acquired, after in ((0x510000, 0x510001, 0x510000),
                                      (0x51fffd, None, 0x51fffd),
                                      (0x51fffe, 0x510000, 0), (0x51ffff, 0x51ffff, 0x51ffff)):
            row = Hal.replay_diag_borrow(word)
            self.assertEqual((row['acquired'], row['after']), (acquired, after))
            self.assertEqual(row['release_slot'], 8 if after == 0 else None)

    def test_waiter_reused_address_needs_context_epoch(self):
        caller, waiter = (1, 1), (2, 2)
        for owner in (caller, (2, 1), waiter):
            row = Hal.replay_waiter_capture(caller, waiter, (3, 2), running=waiter,
                                            saved_pc=0x1000, pc=0x1000, saved_owner=owner)
            self.assertEqual(row['waiter_resumed'], owner == waiter)
            self.assertFalse(row['wake_verified'])

    def test_xbl_copied_base_including_compressed_move(self):
        from ota_policy import xbl_address_pairs
        base = struct.pack('<I', 0x1197)  # AUIPC x3, 1
        low = struct.pack('<I', 0xfff28293)  # ADDI x5, x5, -1
        for move in (struct.pack('<H', 0x828e), struct.pack('<I', 0x18293),
                     struct.pack('<I', 0x182b3), struct.pack('<I', 0x3062b3)):
            code = base + move + low
            self.assertIn((0, (4, 4), True, 4095), list(xbl_address_pairs(code, transfer=True)))
        for move in (0x118293, 0x18193, 0x182e7):
            code = base + struct.pack('<I', move) + low
            self.assertFalse(list(xbl_address_pairs(code, transfer=True)))

    def test_earlier_allocator_definition_is_rejected(self):
        from merged_policy import check_new_override
        data = bytearray(320)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<Q', data, 40, 64)
        struct.pack_into('<HH', data, 58, 64, 3)
        struct.pack_into('<I16xQQI12xQ', data, 132, 11, 256, 24, 2, 24)
        struct.pack_into('<I16xQQI12xQ', data, 196, 3, 280, 7, 0, 0)
        data[281:287] = b'_Znwm\0'
        struct.pack_into('<I', data, 256, 1)
        check_new_override(data)
        struct.pack_into('<H', data, 262, 1)
        with self.assertRaises(ValueError):
            check_new_override(data)

    def test_glink_chunk_bounds_do_not_confirm_zero_fill(self):
        slot = 0xfe128368
        for dest, size, expected in ((slot-8, 8, 0), (slot-8, 10, 2), (slot, 4, 4),
                                     (slot+3, 4, 1), (0xfffffffe, 4, None)):
            row = Hal.replay_glink_copy_window(source=1, destination=dest, length=65, limit=size)
            self.assertEqual(row['slot_bytes'], expected)
            self.assertFalse(row['zero_fill_verified'])
        row = Hal.replay_glink_copy_window(source=0, destination=slot, length=80, limit=256)
        self.assertEqual(row['requested'], 0)

    def test_smem_table_selection_and_retention(self):
        run = Hal.replay_smem_table
        self.assertEqual(run(state=0, version=0xbffff)['table'], 0x60d0)
        self.assertEqual(run(state=2, version=0xc0000, previous=0x60d0)['table'], 0x6208)
        self.assertEqual(run(state=3, previous=0x60d0)['table'], 0x60d0)
        self.assertIsNone(run(state=3)['table'])
        with self.assertRaises(ValueError):
            run(state=3, version=0xb0000)

    def test_xbl_gap_preserves_pc_and_rejects_base_clobber(self):
        from ota_policy import xbl_address_pairs
        for skip in (1, 2, 3):
            prefix = struct.pack('<I', 0x197)
            tail = struct.pack('<H', 0x11fd)
            buf = prefix + struct.pack('<H', 1)*skip + tail
            self.assertEqual(list(xbl_address_pairs(buf, skip=skip)),
                             [(0, (4, 2), True, 0xffffffff)])
        for middle in (0x193, 0x6f, 0x63, 0x67):
            self.assertFalse(list(xbl_address_pairs(prefix + struct.pack('<I', middle) + tail, skip=1)))
        self.assertTrue(list(xbl_address_pairs(prefix + struct.pack('<I', 0x293) + tail, skip=1)))
        with self.assertRaises(ValueError):
            list(xbl_address_pairs(buf, skip=4))

    def test_mms_reference_and_notification_can_diverge(self):
        run = Hal.replay_mms_numeric
        for sample, opts, bit, reference in (
                (6, {}, True, 5), (6, dict(rising=7), False, 5),
                (7, dict(rising=7), True, 7), (3, dict(falling=3), False, 5),
                (2, dict(falling=3), True, 2), (8, dict(rising=9, delta=3), True, 8),
                (8, dict(rising=7, delta=9), True, 8), (4, dict(delta=2), False, 5),
                (5-2**31, dict(delta=1), False, 5)):
            row = run(previous=5, sample=sample, notify=True, **opts)
            self.assertEqual((row['cache'], row['reference'], row['updated']), (sample, reference, bit))
        row = run(previous=5, sample=10, notify=False, rising=6)
        self.assertEqual((row['cache'], row['reference'], row['updated']), (10, 5, False))
        self.assertTrue(Hal.replay_mms_async(message=(5, 1), updated=row['updated'])['freed_by_publisher'])

    def test_board_count_probe_failure_precedes_successful_query(self):
        for index in range(3, 24, 4):
            board = f'board{index}.dtbo'
            good = Hal.replay_board_pcc(board, property_ok=True, status=0, output=2)
            self.assertEqual(good['candidate'], 1)
            for ok, status, value, override, attempted in (
                    (False, 0, 1, False, 2), (True, -5, 2, False, 2),
                    (True, 0, 1, False, 2), (True, 0, 2, True, 1)):
                row = Hal.replay_board_pcc(board, property_ok=ok, status=status,
                                           output=value, overridden=override)
                self.assertEqual(row['attempted'], attempted)
                self.assertIsNone(row['candidate'])
                self.assertFalse(row['independent_ocp_verified'] or row['shunt_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_board_pcc('board0.dtbo', property_ok=True, status=0, output=2)

    def test_worker_stop_alone_cannot_drain_irq(self):
        def run(*events):
            return Hal.replay_ufcs_teardown(events=events, previous_epoch=1, epoch=2,
                                            stores=(968, 944), fifo=((2, 8),), cache=(2, 0))
        irq, done = ('irq', 1), ('return', 1)
        mask, stop, put = ('mask', 0), ('stop_worker', 0), ('put', 0)
        self.assertEqual(run(irq, mask, done, stop, put)['candidate'], 8)
        for events in ((stop, put, mask), (irq, mask, stop, done), (mask,), (stop, irq, done)):
            self.assertTrue(run(*events)['history_gap'])
        with self.assertRaises(ValueError):
            run(mask, irq)

    def test_async_status_and_worker_reschedule_do_not_confirm_retry(self):
        run = Hal.replay_mms_async
        msg = (12, 1)
        dropped = run(message=msg, updated=False, serviced=(12, 2), rescheduled=True)
        self.assertTrue(dropped['freed_by_publisher'])
        self.assertFalse(dropped['worker_popped'])
        for popped in (msg, (13, 1)):
            row = run(message=msg, updated=True, scheduled=False, serviced=popped, rescheduled=True)
            self.assertEqual(row['wrapper_status'], dropped['wrapper_status'])
            self.assertEqual(row['worker_popped'], popped == msg)
            self.assertFalse(row['same_message_retry_verified'])
        with self.assertRaises(ValueError):
            run(message=msg, updated=False, serviced=msg, rescheduled=False)

    def test_xbl_address_pairs_and_register_boundaries(self):
        from ota_policy import xbl_address_pairs
        lui, dec = 0x6185, 0x11fd  # C.LUI x3,1 and C.ADDI x3,-1
        for fmt, high, low, relative, result in (
                ('HH', lui, dec, False, 4095), ('HI', lui, 0xfff18293, False, 4095),
                ('IH', 0x197, dec, True, 0xffffffff), ('II', 0x11b7, 0xfff18293, False, 4095),
                ('HH', 0x71fd, dec, False, 0xffffefff)):
            buf = struct.pack('<'+fmt, high, low)
            widths = tuple(struct.calcsize(c) for c in fmt)
            self.assertEqual(list(xbl_address_pairs(buf)), [(0, widths, relative, result)])
            self.assertFalse(list(xbl_address_pairs(buf[:-1])))
        for hi, lo in ((0x6105, 0x117d), (lui, 0x127d), (0x6181, dec), (lui, 0x181)):
            self.assertFalse(list(xbl_address_pairs(struct.pack('<HH', hi, lo))))

    def test_vooc_fallback_can_mimic_single_battery(self):
        run = Hal.replay_pcc_ratio
        for status, value, attempted, candidate in (
                (None, None, 2, None), (-5, 2, 2, None), (0, None, 1, None),
                (0, 0, 1, None), (0, 1, 2, 2), (0, 2, 1, 1)):
            row = run(mode=2, gauge_status=status, batteries=value)
            self.assertEqual((row['attempted'], row['candidate']), (attempted, candidate))
            self.assertFalse(row['applied_verified'] or row['shunt_verified'])
        self.assertEqual(run(mode=1)['attempted'], 1)
        with self.assertRaises(ValueError):
            run(mode=1, gauge_status=0, batteries=1)

    def test_gap_survives_partial_reset_and_stale_producers(self):
        args = dict(previous_epoch=2, epoch=3, drained=True, stores=(968, 944),
                    fifo=((3, 1),), cache=(3, 2))
        row = Hal.replay_ufcs_restart(**args)
        self.assertEqual(row['candidate'], 3)
        self.assertFalse(row['history_gap'] or row['independent_ocp_verified'])
        for change in (dict(stores=()), dict(stores=(968,)), dict(drained=False),
                       dict(previous_epoch=3), dict(cache=(2, 2)), dict(fifo=()),
                       dict(fifo=((2, 1),)), dict(fifo=((3, 1),)*6)):
            row = Hal.replay_ufcs_restart(**{**args, **change})
            self.assertTrue(row['history_gap'])
            self.assertIsNone(row['candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_ufcs_restart(**{**args, 'stores': (944, 968)})

    def test_diag_trap_failure_and_slot_replacement(self):
        obj = (123, 1)
        for current in (obj, (123, 2), None):
            run = Hal.replay_diag_writeback
            self.assertEqual(run(captured=obj, current=current, trap_status=-1)['steps'], ())
            row = run(captured=obj, current=current, trap_status=0)
            self.assertEqual(row['steps'], (('store', obj, 0xf01234b0), ('call', obj, 0xf01234b0)))
            self.assertEqual(row['same_registration'], current == obj)
            self.assertFalse(row['next_dispatch_verified'])

    def test_pcc_table_cannot_supply_a_current_sample(self):
        for delta, step in ((-1, 0), (0, 200), (119, 200), (120, 300), (199, 300),
                            (200, 400), (299, 400), (300, 600), (399, 600), (400, 800)):
            row = Hal.replay_pcc_voltage_step(difference=delta, ratio=3, previous=100, target=250)
            self.assertEqual(row['increment'], step // 3)
            self.assertEqual(row['control'], min(250, 100 + step // 3))
            self.assertIsNone(row['input_sample'])
            self.assertFalse(row['shunt_verified'])
        row = Hal.replay_pcc_voltage_step(difference=400, ratio=1, previous=2**31-2, target=2**31-1)
        self.assertIsNone(row['control'])
        with self.assertRaises(ValueError):
            Hal.replay_pcc_voltage_step(difference=100, ratio=0, previous=1, target=2)

    def test_ufcs_overflow_notification_cannot_repair_missing_bytes(self):
        for inserted in range(4):
            row = Hal.replay_ufcs_overflow(inserted=inserted, scheduled=False)
            self.assertEqual(row['result'], -14)
            self.assertIsNone(row['event'])
            for result in (-12, 0):
                row = Hal.replay_ufcs_overflow(inserted=inserted, scheduled=True,
                                               notified=True, report_queued=True, publish=result)
                self.assertEqual((row['event'], row['report_item']), (7, 11))
                self.assertEqual(row['report_accepted'], result == 0)
                self.assertEqual(row['missing_bytes'], 4-inserted)
                self.assertTrue(row['history_gap'])
                self.assertFalse(row['recovery_verified'])
                read = Hal.replay_ufcs_flags(epoch=3, fifo=((3, 8),), cache=(3, 0),
                                             history_gap=row['history_gap'])
                self.assertEqual(read['flags'], 8)
                self.assertIsNone(read['candidate'])
        self.assertFalse(Hal.replay_ufcs_overflow(inserted=4)['history_gap'])
        with self.assertRaises(ValueError):
            Hal.replay_ufcs_overflow(inserted=0, scheduled=False, notified=True, report_queued=True)

    def test_rx_stop_can_precede_late_producer(self):
        prefix = (('enter', 1), ('enter', 2), ('stop', 0), ('drop', 2), ('flush', 0))
        submit, destroy = ('submit', 1), ('destroy', 0)
        for tail in ((submit, destroy), (destroy, submit)):
            row = Hal.replay_rx_shutdown(prefix + tail)
            self.assertTrue(row['unsafe_destroy'])
            self.assertTrue(row['submitted_after_flush'])
        row = Hal.replay_rx_shutdown(prefix + (submit, ('flush', 0), destroy))
        self.assertTrue(row['ordered'])
        self.assertFalse(row['driver_sync_verified'])
        self.assertFalse(Hal.replay_rx_shutdown((('flush', 0), destroy))['ordered'])
        with self.assertRaises(ValueError):
            Hal.replay_rx_shutdown(prefix + (('enter', 3),))

    def test_init_recycled_pointer_map(self):
        for capacity, begin, end, mode, left, right, moved in (
                (4, 1, 3, 'append', 1, 4, 0), (5, 3, 5, 'memmove', 1, 4, 2),
                (5, 2, 5, 'memmove', 1, 5, 3), (4, 0, 4, 'allocate', 2, 7, 4),
                (2**60, 0, 2**60, 'length_abort', None, None, 0)):
            row = Hal.replay_init_map(capacity=capacity, begin=begin, end=end)
            self.assertEqual(row, dict(mode=mode, begin=left, end=right, moved=moved))
        with self.assertRaises(ValueError):
            Hal.replay_init_map(capacity=1, begin=1, end=2)

    def test_operation5_failed_wake_only_affects_one_queue(self):
        first, second = (True, 1, 0, -1), (False, 1, 0, 2)
        row = Hal.replay_operation5_wakes(initial=(0, 0), attempts=(
            first, second, (True, 1, 0, None), (True, 0, 0, None)))
        self.assertEqual(row['wake_attempts'], ((0xf04ab688, 1), (0xf04ab6c0, 0)))
        self.assertEqual(row['pending'], (2, 2))
        self.assertFalse(row['resumed_verified'])
        failed = (True, 1, 47, 2)
        self.assertEqual(Hal.replay_operation5_wakes(initial=(0, 0),
                         attempts=(failed, second))['pending'], (None, 1))
        with self.assertRaises(ValueError):
            Hal.replay_operation5_wakes(initial=(0, 0), attempts=(failed, first))

    def test_vooc_keep_failure_suppresses_same_bit_retry(self):
        for allocated, result in ((False, None), (True, -5)):
            row = Hal.replay_vooc_keep(cached=0, request=1, allocated=allocated, publish=result)
            self.assertFalse(row['published'])
            retry = Hal.replay_vooc_keep(cached=row['cache'], request=1)
            self.assertFalse(retry['changed'])
            self.assertFalse(retry['published'])
        for queued in (False, True):
            row = Hal.replay_vooc_keep(cached=1, request=0, allocated=True, publish=0,
                                       observed=1, queued=queued)
            self.assertTrue(row['changed_before_callback'])
            self.assertIs(row['requeue_result'], queued)
            self.assertFalse(row['worker_finished'])
        with self.assertRaises(ValueError):
            Hal.replay_vooc_keep(cached=1, request=1, allocated=True, publish=0)
        with self.assertRaises(ValueError):
            Hal.replay_vooc_keep(cached=0, request=1, allocated=False, observed=1, queued=True)

    def test_ufcs_peek_retains_history_and_ignores_sixth_word(self):
        for length in range(7):
            fifo = tuple((3, 1 << i) for i in range(length))
            row = Hal.replay_ufcs_flags(epoch=3, fifo=fifo, cache=(3, 128))
            self.assertEqual(row['flags'], 128 | ((1 << min(length, 5)) - 1))
            self.assertEqual(row['consumed'], 0)
            self.assertEqual(row['candidate'], row['flags'] if length <= 5 else None)
            self.assertFalse(row['independent_ocp_verified'])
        for fifo, cache in ((((2, 8),), (3, 8)), ((), (2, 0))):
            self.assertIsNone(Hal.replay_ufcs_flags(epoch=3, fifo=fifo, cache=cache)['candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_ufcs_flags(epoch=3, fifo=((3, -1),), cache=(3, 8))

    def test_init_deque_front_reuse_and_growth(self):
        for blocks, start, count, capacity, reuse, size, grow in (
                (0, 0, 0, 0, False, 4088, True), (1, 0, 71, 1, False, 0, False),
                (1, 0, 72, 1, False, 4088, True), (1, 1, 71, 2, False, 4088, False),
                (2, 73, 72, 2, True, 0, False)):
            row = Hal.replay_init_growth(blocks=blocks, start=start, count=count, capacity=capacity)
            self.assertEqual((row['recycle_front'], row['block_bytes'], row['grow_map']),
                             (reuse, size, grow))
            self.assertEqual(row['next_start'], 0 if reuse else start)
        with self.assertRaises(ValueError):
            Hal.replay_init_growth(blocks=1, start=1, count=72, capacity=1)

    def test_operation5_contexts_and_failed_signal(self):
        for mapped, field, base in ((False, 1, 0xf04ab6b0), (True, 0, 0xf04ab6b0),
                                    (True, 1, 0xf04ab678)):
            for count, trap, expected in ((0, 2, 0), (0, -1, 1), (1, None, None)):
                row = Hal.replay_operation5_producer(mapped=mapped, field76=field, lock_result=47,
                                                     backlog=count, trap=trap)
                self.assertEqual((row['head'], row['lock']), (base+16, base+32))
                self.assertEqual(row['signal_result'], expected)
                self.assertFalse(row['ownership_verified'])
                self.assertFalse(row['lock_acquired'])
                self.assertEqual(row['reported'], 0)
        with self.assertRaises(ValueError):
            Hal.replay_operation5_producer(mapped=False, field76=0, lock_result=0, backlog=1, trap=2)

    def test_online_changes_and_failed_queries(self):
        for old in (0, 1):
            for present in (0, 1):
                for fallback in (0, 1):
                    row = Hal.replay_wired_online(cached=old, present_rc=0, present_byte=present,
                                                  vooc_rc=0, item4=fallback, reread=fallback)
                    self.assertEqual(row['candidate'], bool(present or fallback))
                    self.assertEqual(row['publication_branch'], old != (present or fallback))
                    self.assertFalse(row['delivery_verified'])
        for rc, value, status, word, later in ((-5, 1, 0, 0, 0), (0, 0, -5, 1, 1),
                                                (0, 0, 0, 0, 1), (None, 0, None, 0, 0)):
            row = Hal.replay_wired_online(cached=1, present_rc=rc, present_byte=value,
                                          vooc_rc=status, item4=word, reread=later)
            self.assertIsNone(row['candidate'])
            self.assertEqual(row['cache'], later)
            self.assertEqual(row['fallback_changed'], word != later)
        with self.assertRaises(ValueError):
            Hal.replay_wired_online(cached=0, present_rc=None, present_byte=1,
                                    vooc_rc=0, item4=0, reread=0)

    def test_ufcs_handler_can_run_without_a_complete_block(self):
        for result, data, state, after in ((-5, b'', 1, 1), (0, b'', 1, 1),
                                           (1, bytes([128]), 1, 1), (2, bytes([0, 64]), 1, 2),
                                           (3, bytes([0, 128, 0]), 1, 3),
                                           (3, bytes([0, 192, 8]), 2, 2)):
            row = Hal.replay_sc8547a_ufcs(result=result, data=data, state=state)
            self.assertEqual(row['state'], after)
            self.assertEqual(row['cache_write'], None if result < 0 else data.ljust(3, bytes(1)))
            self.assertTrue(row['handler_attempt'])
            self.assertEqual(row['complete'], result == 3)
            self.assertFalse(row['independent_ocp_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_sc8547a_ufcs(result=2, data=bytes(3), state=1)

    def test_smem_publication_precedes_result(self):
        for result in (0, 1, 256, 257):
            row = Hal.replay_smem_rebuild(state=0, result=result)
            self.assertEqual(row['last_store'], 3)
            self.assertEqual(row['diagnostic'], result in (0, 256))
            self.assertFalse(row['reset_verified'])
        self.assertTrue(Hal.replay_smem_rebuild(state=3, result=None)['skipped'])
        with self.assertRaises(ValueError):
            Hal.replay_smem_rebuild(state=3, result=1)

    def test_wired_item_one_is_the_second_publish(self):
        topic, replacement = (24, 1), (24, 2)
        for flag, item in ((0, 3), (1, 19), (255, 19)):
            row = Hal.replay_wired_publishers(flag=flag, synchronous=topic,
                                              asynchronous=replacement, listener=topic)
            self.assertEqual(row['calls'], ((topic, item, 'sync'), (replacement, 1, 'async')))
            self.assertTrue(row['replaced'])
            self.assertFalse(row['item1_attempt'])
        row = Hal.replay_wired_publishers(flag=0, synchronous=None, asynchronous=topic, listener=topic)
        self.assertTrue(row['item1_attempt'])
        self.assertFalse(row['delivery_verified'])
        self.assertIsNone(row['replaced'])

    def test_current_snapshot_rejects_reused_values_and_mixed_epochs(self):
        args = dict(generation=7, snapshot=(7, 320), reread=(7, 320), secondary=(7, 310))
        good = Hal.replay_ibus_cache(**args)
        self.assertEqual((good['saved'], good['candidate']), (320, 630))
        self.assertFalse(good['protection_verified'] or good['write_allowed'])
        for bad in (dict(snapshot=(6, 320)), dict(reread=(8, 320)), dict(reread=(7, 321)),
                    dict(secondary=(6, 310)), dict(secondary=(7, -5)), dict(secondary=(7, 2**31-1))):
            self.assertIsNone(Hal.replay_ibus_cache(**{**args, **bad})['candidate'])
        row = Hal.replay_ibus_cache(**{**args, 'secondary': (7, -321)})
        self.assertEqual(row['aggregate'], 0xffffffff)
        with self.assertRaises(ValueError):
            Hal.replay_ibus_cache(**{**args, 'generation': True})

    def test_event_name_and_property_change_are_distinct(self):
        key = b'ro.vendor.qti.load_dlkm.service'
        for event, name, value in ((b'', key, b'native'), (b'init', b'', None)):
            row = Hal.replay_loader_trigger(event=event, key=name, value=value, lookup=b'native')
            self.assertEqual(row['actions'], ())
        args = dict(event=b'early-init', key=b'', value=None)
        self.assertIsNone(Hal.replay_loader_trigger(**args, lookup=None)['actions'])
        self.assertEqual(Hal.replay_loader_trigger(**args, lookup=b'native')['actions'], ('load_dlkm',))
        with self.assertRaises(ValueError):
            Hal.replay_loader_trigger(event=b'early-init', key=key, value=b'native', lookup=None)

    def test_trap2_group_is_eight_bits_and_small_handles_skip_context(self):
        obj = (7, 1)
        groups = ((5, {4: obj, 5: obj}), (1, {1: obj}))
        for handle, context, hit in ((4, 1, True), (5, 1, False), (5, 0, True),
                                     (65537, 1, True), (65538, 1, False),
                                     (0x1010001, 1, True), (0x20001, 2, False)):
            row = Hal.replay_diag_trap2(handle=handle, context=context, groups=groups)
            self.assertEqual(row['candidate'], obj if hit else None)
            self.assertFalse(row['server_verified'])
        self.assertTrue(Hal.replay_diag_trap2(handle=0, context=0, groups=())['fallback'])
        with self.assertRaises(ValueError):
            Hal.replay_diag_trap2(handle=1, context=0, groups=((0, {1: obj}),))

    def test_ibus_update_requires_the_whole_register_block(self):
        for entry, length, mask in ((0x2171c8, 4, 0xffff), (0x2226f8, 10, 0xfff)):
            for size in range(length + 1):
                data = (b'\xf0\x08' + bytes(length-2))[:size]
                row = Hal.replay_ibus_update(entry=entry, payload=data, transferred=size)
                expected = (0xf008 & mask) * 15 // 8 if size == length else None
                self.assertEqual(row['candidate_value'], expected)
                self.assertFalse(row['protection_verified'] or row['physical_shunt_verified'])
            for status in (-5, 2, length+1):
                row = Hal.replay_ibus_update(entry=entry, payload=bytes(length), transferred=status)
                self.assertIsNone(row['candidate_value'])

    def test_smem_readers_skip_invalid_cache(self):
        self.assertIsNone(Hal.replay_smem_readers(state=3))
        args = dict(state=0, pointer=8, previous=(0, 0, 0))
        for low, expected in ((0, 498), (1, 1), (65535, 65535)):
            words = (0x1249494953, 16, 0x10000 | low)
            row = Hal.replay_smem_readers(**args, words=words)
            self.assertEqual((row['field'], row['address'], row['count']), (18, 16, expected))
            self.assertFalse(row['synchronized'])
        for words in ((0, 16, 8), (0x49494953, 0, 8)):
            self.assertIsNone(Hal.replay_smem_readers(**args, words=words))

    def test_loader_result_is_not_service_start(self):
        for value, expected in ((None, None), (b'', ('gki.modprobe', 'vendor.modprobe')),
                                (b'native', ('load_dlkm',)), (b'Native', ()), (b'""', ())):
            row = Hal.replay_loader_property(value)
            self.assertEqual(row['actions'], expected)
            self.assertFalse(row['started_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_loader_property(b'native\0')

    def test_unwritten_wired_item_uses_stack_zero(self):
        for status, written in ((-22, None), (0, 0)):
            row = Hal.replay_wired_item(status=status, written=written, deferred=True, accepted=False)
            self.assertEqual(row['work']['attempts'], 1)
            self.assertFalse(row['work']['deferred'] or row['fresh_input_verified'])
            self.assertEqual(row['read_failed'], status < 0)
        row = Hal.replay_wired_item(status=0, written=1, deferred=True, accepted=None)
        self.assertTrue(row['work']['deferred'])
        with self.assertRaises(ValueError):
            Hal.replay_wired_item(status=-22, written=None, deferred=True, accepted=None)

    def test_operation5_wait_and_mutex_are_distinct(self):
        for result in (0, 47):
            row = Hal.replay_operation5_consumer(wait_result=result, lock_result=0, queue=(7, 9))
            self.assertEqual(row['candidate'], 7)
            self.assertFalse(row['consumption_verified'])
            row = Hal.replay_operation5_consumer(wait_result=result, lock_result=47, queue=(7,))
            self.assertTrue(row['unprotected_access'])
            self.assertIsNone(row['candidate'])
        row = Hal.replay_operation5_consumer(wait_result=0, lock_result=0, queue=())
        self.assertIsNone(row['candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_operation5_consumer(wait_result=0, lock_result=False, queue=(7,))

    def test_diagnostic_initial_and_replaced_tables(self):
        for handle in (0, 4, 65537):
            self.assertEqual(Hal.replay_diag_handle(handle=handle)['route'], 'trap2')
        args = dict(limit=65537, slot_limit=1, occupied=True)
        self.assertEqual(Hal.replay_diag_handle(handle=1, **args)['route'], 'local')
        self.assertEqual(Hal.replay_diag_handle(handle=2, **args)['route'], 'missing')
        self.assertEqual(Hal.replay_diag_handle(handle=65537, **args)['route'], 'missing')
        row = Hal.replay_diag_handle(handle=65537, group_limit=1, **args)
        self.assertEqual(row['route'], 'local')
        self.assertFalse(row['server_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_diag_handle(handle=-1)

    def test_wired_callbacks_share_a_deferred_byte(self):
        prefix = ('defer', (1, 'read'), (2, 'read'), (1, 'clear'), (2, 'clear'))
        row = Hal.replay_wls_deferred(prefix + ((1, 'accepted'), (2, 'rejected')))
        self.assertEqual((row['attempts'], row['accepted']), (2, 1))
        self.assertTrue(row['repeated_clear'] and row['pending'])
        with self.assertRaises(ValueError):
            Hal.replay_wls_deferred(prefix + ((1, 'accepted'), (2, 'accepted')))
        row = Hal.replay_wls_deferred(prefix + ((1, 'accepted'), 'enter', (2, 'accepted'), 'return'))
        self.assertTrue(row['pending'])
        self.assertFalse(row['running'] or row['drain_verified'])

    def test_deferred_reassertion_either_side_of_clear(self):
        prefix = ('defer', (3, 'read'))
        lost = Hal.replay_wls_deferred(prefix + ('defer', (3, 'clear'), (3, 'rejected')))
        self.assertTrue(lost['overwritten'])
        self.assertFalse(lost['deferred'] or lost['pending'] or lost['drain_verified'])
        kept = Hal.replay_wls_deferred(prefix + ((3, 'clear'), 'defer', (3, 'rejected')))
        self.assertTrue(kept['deferred'])
        with self.assertRaises(ValueError):
            Hal.replay_wls_deferred(((3, 'read'), (3, 'clear')))

    def test_tlb_initial_sentinels_and_reserved_slots(self):
        args = dict(head=65535, start=251, reserved=1, minimum=2,
                    links=(0,)*251 + (65534, 65535, 65534, 65533, 65535))
        row = Hal.replay_tlb_prefix(**args)
        self.assertEqual(row['links'][251:], (253, 251, 252, 65533, 65535))
        self.assertEqual((row['scanned'], row['available'], row['candidate']), (3, 2, 253))
        for change in (dict(head=65534), dict(reserved=4), dict(minimum=3), dict(start=256)):
            self.assertIsNone(Hal.replay_tlb_prefix(**{**args, **change})['candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_tlb_prefix(**{**args, 'links': (True,)*256})

    def test_smem_bad_signature_after_cache_store(self):
        old = (0x149494953, 2, 3)
        bad = (0, 5, 6)
        for ptr, words, cached, candidate in ((0, None, old, None), (8, bad, bad, None), (8, old, old, old)):
            row = Hal.replay_smem_publication(pointer=ptr, words=words, previous=old)
            self.assertEqual((row['cache'], row['candidate']), (cached, candidate))
            self.assertFalse(row['synchronized'])
        with self.assertRaises(ValueError):
            Hal.replay_smem_publication(pointer=0, words=bad, previous=old)

    def test_wireless_source_clear_order(self):
        args = dict(owner=(3, 1), current=(3, 1), counter=0xffffffff, state=1)
        for source, complete, order in (('wired', None, ('clear', 'queue')),
                                        ('store', True, ('queue', 'clear'))):
            row = Hal.replay_wls_producer(**args, source=source, accepted=False,
                                          fragments_complete=complete)
            self.assertEqual((row['actions'], row['state'], row['counter']), (order, 0, 0xffffffff))
            self.assertFalse(row['drained'])
        row = Hal.replay_wls_producer(**args, source='store', fragments_complete=False, accepted=None)
        self.assertEqual((row['actions'], row['state']), ((), 1))
        with self.assertRaises(ValueError):
            Hal.replay_wls_producer(**args, source='wired', accepted=None)
        args.update(current=(3, 2), state=2)
        self.assertFalse(Hal.replay_wls_producer(**args, source='store', accepted=True)['current_submission'])
        with self.assertRaises(ValueError):
            Hal.replay_wls_producer(**args, source='wired', accepted=True)

    def test_diag276_early_pointer_copy(self):
        for step in range(4):
            row = Hal.replay_diag276(copy_status=0, subsequent_allocations=(True,)*step + (False,))
            self.assertTrue(row['copy_ok'] and row['allocation_failure'])
            self.assertFalse(row['object_lifetime_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_diag276(copy_status=0, subsequent_allocations=(False, True))
        with self.assertRaises(ValueError):
            Hal.replay_diag276(copy_status=-1, subsequent_allocations=(True,)*4)
        row = Hal.replay_diag276(copy_status=1, subsequent_allocations=(True,)*4)
        self.assertTrue(row['continued'])
        self.assertFalse(row['copy_ok'])
        row = Hal.replay_diag276(copy_status=-1, subsequent_allocations=())
        self.assertFalse(row['copy_ok'] or row['callback_verified'])

    def test_operation5_failed_wake_is_not_repeated(self):
        for raw, mapped in ((2, 0), (0, 1), (-1, 1)):
            row = Hal.replay_operation5_notifications(backlog=0, results=(raw, None, None))
            self.assertEqual((row['queued'], row['signal_results']), (3, (mapped,)))
            self.assertFalse(row['delivery_confirmed'])
        with self.assertRaises(ValueError):
            Hal.replay_operation5_notifications(backlog=1, results=(2,))

    def test_upgrade_retry_threshold_and_reset_are_separate(self):
        run = Hal.replay_wls_upgrade_count
        a = (10, 1)
        for start, count, retry in ((3, 4, True), (4, 5, False), (0x7fffffff, 0x80000000, True),
                                    (0xffffffff, 0, True)):
            events = ((a, 'load'), (a, 'store'), (a, 'local'))
            row = run(initial=start, events=events)
            self.assertEqual(row['decisions'], ((a, count, retry),))
            self.assertEqual(row['counter'], count)
            self.assertFalse(row['requeue_verified'])
            if not retry:
                self.assertEqual(row['unfinished'], (a,))
                reset = run(initial=start, events=events + ((a, 'clear_limit'),))
                self.assertEqual(reset['counter'], 0)
        for step in ('store', 'local', 'reload', 'clear_limit'):
            with self.assertRaises(ValueError):
                run(initial=0, events=((a, step),))

    def test_upgrade_counter_shared_store_and_log_reload(self):
        run = Hal.replay_wls_upgrade_count
        a, b = (10, 1), (11, 1)
        race = ((a, 'load'), (b, 'load'), (b, 'store'), (a, 'store'))
        row = run(initial=3, events=race)
        self.assertTrue(row['stale_store'])
        self.assertEqual(row['counter'], 4)
        prefix = ((a, 'load'), (a, 'store'), (b, 'clear_837ac'))
        for test, expected in (('local', (a, 5, False)), ('reload', (a, 0, True))):
            row = run(initial=4, events=prefix + ((a, test),))
            self.assertEqual(row['decisions'], (expected,))
            self.assertFalse(row['release_allowed'])

    def test_waiter_priority_changes_only_with_matching_delivery(self):
        run = Hal.replay_waiter_priority
        for head, previous, priority, store in ((0, 4, 0, True), (9, 4, 4, False),
                                                 (None, 0, 4, True), (None, 4, 4, False)):
            row = run(handles=(23,), base=4, head=head, previous=previous, waiter=True)
            self.assertEqual((row['priority'], row['direct_context_store']), (priority, store))
            self.assertEqual(row['remaining'], () if head is None else (23,))
            self.assertFalse(row['resume_verified'])
        self.assertFalse(run(handles=(), base=4, head=None, previous=2,
                             waiter=True)['direct_context_store'])
        with self.assertRaises(ValueError):
            run(handles=(), base=256, head=None, previous=2, waiter=True)

    def test_smem_guard_detects_replacement_even_if_bytes_are_restored(self):
        buf = bytearray(256)
        struct.pack_into('<5I', buf, 0, 0x54525024, 0, 256, 152, 256)
        struct.pack_into('<HHIH', buf, 32, 0xa5a5, 135, 104, 4)
        sample = ((20, 1), 64, bytes(buf))
        args = dict(before=sample, after=sample, acquired=(3, 1))
        for depth, writers, generation in ((0, 0, 1), (1, 0, 1), (0, 2, 1), (0, 0, 2)):
            row = Hal.replay_smem_guard(depth=depth, writers=writers,
                                        released=(3, generation), **args)
            self.assertEqual(row['clear_on_exit'], depth == 0)
            self.assertEqual(row['offset'], 48 if generation == 1 and not writers else None)
            self.assertFalse(row['exclusion_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_smem_guard(depth=0xffffffff, writers=0, released=(3, 1), **args)

    def test_upgrade_sync_cancel_does_not_stop_an_init_producer(self):
        run = Hal.replay_wls_system_work
        history = (('enter', 0xed0), ('queue', 0x320), ('cancel_sync', 0x320))
        self.assertNotIn(0x320, run(history)['outstanding'])
        late = history + (('queue', 0x320), ('return', 0xed0), 'producers_stopped',
                          ('drain', 0x14a8), 'private_destroyed')
        self.assertEqual(run(late)['outstanding'], (0x320,))
        self.assertFalse(run(late)['host_quiescent'])
        with self.assertRaises(ValueError):
            run(history[:2] + (('enter', 0x320), ('cancel_sync', 0x320)))

    def test_wireless_upgrade_retry_survives_private_queue_shutdown(self):
        run = Hal.replay_wls_system_work
        start = (('enter', 0xed0), ('queue', 0x320), ('queue', 0x10f0), ('queue', 0x430),
                 ('return', 0xed0), 'private_destroyed', ('enter', 0x320), ('retry', 0x320))
        row = run(start)
        self.assertEqual(row['outstanding'], (0x320, 0x430, 0x10f0, 0x14a8))
        self.assertTrue(row['upgrade_exposed'])
        self.assertFalse(row['firmware_write_verified'])
        stop = start + ('producers_stopped',)
        with self.assertRaises(ValueError):
            run(stop + (('drain', 0x320),))
        with self.assertRaises(ValueError):
            run(stop + (('retry', 0x320),))
        end = stop + (('return', 0x320),) + tuple(('drain', w) for w in row['outstanding'])
        self.assertFalse(run(end[:-1])['host_quiescent'])
        self.assertTrue(run(end)['host_quiescent'])
        self.assertFalse(run(end)['release_allowed'])

    def test_ready_pick_rejects_reused_slot_and_respects_fifo(self):
        a, b = (1, 1), (2, 1)
        for x, y, selected in ((4, 4, a), (4, 3, b), (255, 255, None)):
            for generation in (1, 2):
                row = Hal.replay_ready_pick(ready=((a, x), (b, y)), waiter=a,
                                            registered=(3, 1), exiting=(3, generation), result=7)
                self.assertEqual(row['selected'], selected)
                self.assertEqual(row['observed_result'], 7 if selected == a and generation == 1 else None)
                self.assertFalse(row['resumed_verified'])

    def test_tlb_failure_can_be_hidden_by_saved_index(self):
        for index, status in ((4, 0), (-66, 123), (-4, -4)):
            row = Hal.replay_mapping_result(saved_index=index, tlb_status=-12, original_page=123)
            self.assertEqual(row['outer'], status)
            self.assertEqual(row['lost_error'], status >= 0)
            self.assertFalse(row['readback_verified'])

    def test_smem_two_ended_scan_rejects_old_duplicate_and_malformed_headers(self):
        buf = bytearray(512)
        struct.pack_into('<5I', buf, 0, 0x54525024, 0, 512, 152, 344)
        struct.pack_into('<HHIH', buf, 32, 0xa5a5, 135, 104, 4)
        struct.pack_into('<HHIH', buf, 448, 0xa5a5, 136, 104, 4)

        def scan(generation=1):
            return Hal.replay_smem_rescan(region=bytes(buf), alignment=64,
                                          owner=(1, 1), current=(1, generation))['offset']

        self.assertEqual(scan(), 48)
        self.assertIsNone(scan(2))
        buf[450] = 135
        self.assertIsNone(scan())
        buf[34] = 136
        self.assertEqual(scan(), 344)
        buf[456] = 105
        self.assertIsNone(scan())
        buf[456] = 4
        buf[12] = 151
        self.assertIsNone(scan())

    def test_array_reset_is_not_reader_drainage(self):
        for platform in (8, 34, 1, 21, 11, 31):
            for guard in (False, True):
                for epoch in (2, 3):
                    row = Hal.replay_array_teardown(sample=(1, 2), cleared=(1, 2), released=(1, epoch),
                                                    live_readers=1, platform=platform, sample_guard=True,
                                                    release_guard=guard, trap_hit=False if guard else None)
                    self.assertEqual(row['target'], 0x851e0 if platform in (11, 31) else 0x85130)
                    self.assertEqual(row['same_object'], epoch == 2)
                    self.assertEqual(row['guard_changed'], not guard)
                    self.assertFalse(row['exclusion_verified'] or row['release_allowed'])

    def test_project_getters_reload_slot_each_time(self):
        now, old = (4, 3), (4, 2)
        run = Hal.replay_project_getters
        args = dict(status=0, cached=old, observed=now, published=now, second_status=0)
        self.assertTrue(run(loads=(now,)*3, **args)['current_candidate'])
        for i in range(3):
            loads = [now]*3
            loads[i] = old
            self.assertFalse(run(loads=tuple(loads), **args)['current_candidate'])
        args.update(status=1, observed=old)
        row = run(loads=(old,)*3, **args)
        self.assertTrue(row['getters_reached'])
        self.assertFalse(row['current_candidate'])
        args.update(second_status=1)
        self.assertFalse(run(loads=(), **args)['getters_reached'])
        with self.assertRaises(ValueError):
            run(loads=(now,)*3, **args)

    def test_cursor_publication_accounts_for_padding_wrap_and_rollback(self):
        run = Hal.replay_cursor_publication
        for split in range(1, 528):
            attempts = ((split, 528, 1024, True, False),
                        (split, 528, 1024, True, True), (528, 528, 1024, True, True))
            first = (1016 + 16 + 8*((split+7)//8)) % 1024
            last = 552 if split % 8 == 0 else 560
            row = run(attempts, capacity=1024, start=1016, observations=((first, 0), (last, 0)))
            self.assertEqual(row['writes'], (first, last))
            self.assertTrue(row['local_sequence_ok'])
            self.assertFalse(row['peer_consumption_verified'] or row['delivery_verified'])
        for event in ((0, 0), (544, None), (544, -1)):
            row = run(((528, 528, 1024, True, True),), capacity=1024, start=0, observations=(event,))
            self.assertFalse(row['local_sequence_ok'])
            self.assertEqual((row['cursor'], row['remaining']), (544, 0))
        with self.assertRaises(ValueError):
            run(((80, 528, 1024, True, False),), capacity=1024, start=0, observations=((96, 0),))
        with self.assertRaises(ValueError):
            run((), capacity=1024, start=1024, observations=())

    def test_project_query_may_continue_with_old_pointer(self):
        for status in (0, 1 << 63):
            for observed in (None, (9, 1), (9, 2)):
                row = Hal.replay_project_lookup(status=status, cached=(9, 1),
                                                observed=observed, published=(9, 2))
                self.assertEqual(row['continues'], status == 0 or observed is not None)
                self.assertEqual(row['current_candidate'], status == 0 and observed == (9, 2))
                self.assertFalse(row['boot_arguments_verified'])

    def test_sender_retry_does_not_count_unpublished_bytes(self):
        send = Hal.replay_debug_sender
        for split in range(1, 528):
            for bounds in ((split, 600, 600), (600, split, 600), (600, 600, split+32)):
                row = send(((600, 600, 32, None, None), (*bounds, False, None),
                            (*bounds, True, False), (*bounds, True, True),
                            (600, 600, 600, True, True)))
                self.assertEqual(row['fragments'], ((split, 528-split), (528-split, 0)))
                self.assertEqual((row['remaining'], row['cursor_restores']), (0, 1))
                self.assertFalse(row['delivery_verified'])
        self.assertEqual(send(((80, 600, 600, True, True),))['remaining'], 448)
        for bad in ((1, 1, 32, True, True), (1, 1, 33, False, True),
                    (1, True, 33, True, True), (1, 1, 33, True, None)):
            with self.assertRaises(ValueError):
                send((bad,))
        with self.assertRaises(ValueError):
            send(((600, 600, 600, True, True),)*2)

    def test_limit_table_replacement_between_checks(self):
        def read(records):
            return Hal.replay_limit_binding(observations=records, writer=(0, 7, 2),
                                            requested_code=20, status=0, byte=20)
        for model in (32, 41, 46, 50, 71, 76, 89, 92):
            row = read(((model, 7, 2),)*4)
            self.assertEqual(row['setting_matches'], model in (50, 71, 76, 89))
            self.assertFalse(row['release_allowed'] or row['overcurrent_verified'])
        for i in range(4):
            for other in ((76, 7, 2), (89, 6, 2), (89, 7, 3)):
                records = [(89, 7, 2)]*4
                records[i] = other
                row = read(tuple(records))
                self.assertFalse(row['binding_consistent'] or row['setting_matches'])
                self.assertIsNone(row['scaled_output'])

    def test_cdt_request4_checks_validity_before_narrowing(self):
        for version in (0x1ffff, 0x20000):
            for count in (4, 5):
                for flag in (0, 1, 255):
                    record = bytearray(0x188)
                    struct.pack_into('<II', record, 0, version, count)
                    struct.pack_into('<QB', record, 0x70, 0xa00000005, flag)
                    row = Hal.replay_cdt_request4(bytes(record))
                    valid = version == 0x20000 and count == 5 and flag
                    self.assertEqual(row['selector'], 5 if valid else None)
                    self.assertFalse(row['medium_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_cdt_request4(bytes(0x187))

    def test_nonvector_intent_uses_payload_and_first_tie(self):
        select = Hal.select_debug_intent
        self.assertIsNone(select(()))
        self.assertIsNone(select((80, 527)))
        self.assertEqual(select((4096, 528, 544, 528)), 1)
        self.assertEqual(select((80, 529, 4096)), 1)
        with self.assertRaises(ValueError):
            select((528, -1))

    def test_fragment_total_controls_debug_cache(self):
        short = struct.pack('<3I', 0x800a, 1, 0x10002) + bytes(64) + struct.pack('<I', 64)
        args = dict(request=(2, 1), reply=(2, 1), previous=short, poll_status=0,
                    aggregate_status=0, branch_unreliable=False)
        run = Hal.replay_debug_fragments
        for size in (80, 528):
            packet = short + bytes(size - 80)
            for split in range(1, size):
                row = run(fragments=((split, size-split), (size-split, 0)), packet=packet, **args)
                self.assertEqual(row['callback_length'], size)
                self.assertEqual(row['cache_updated'], size == 80)
                if size == 528:
                    self.assertIsNone(row['raw'])
        for parts in ((), ((80, 448),), ((40, 40),), ((40, 40), (41, 0)),
                      ((40, 40), (39, 1)), ((True, 79), (79, 0)), ((80, 0), (0, 0))):
            with self.assertRaises(ValueError):
                run(fragments=parts, packet=short, **args)
        args['reply'] = (2, 2)
        self.assertIsNone(run(fragments=((80, 0),), packet=short, **args)['raw'])

    def test_limit_register_identity_and_failed_output(self):
        writer = (0, 7, 3)
        for reader in (writer, (1, 7, 3), (0, 6, 3), (0, 7, 2)):
            for status in (0, 514):
                for byte in range(256):
                    row = Hal.replay_limit_register(writer=writer, reader=reader,
                                                    requested_code=100, status=status, byte=byte)
                    self.assertEqual(row['scaled_output'], None if status else byte*50)
                    self.assertEqual(row['setting_matches'], reader == writer and not status and byte == 100)
                    self.assertIsNone(row['measured_current'])
                    self.assertFalse(row['overcurrent_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_limit_register(writer=writer, reader=writer, requested_code=101, status=0, byte=101)

    def test_project_install_can_hide_failed_publication(self):
        run = Hal.replay_project_record
        for old in (None, (9, 2)):
            row = run(previous=old, current=None, publication_status=7, install_status=0)
            self.assertEqual((row['entry_status'], row['pointer']), (0, old))
            self.assertEqual(row['stale'], old is not None)
            self.assertFalse(row['query_candidate'])
        for status in (0, 7):
            row = run(previous=(9, 2), current=(9, 3), publication_status=0, install_status=status)
            self.assertEqual(row['query_candidate'], status == 0)
            self.assertFalse(row['boot_arguments_verified'])

    def test_relative_feedback_aliases_require_review(self):
        from ota_policy import check_feedback_offsets
        base = 0xf0104000
        for target in (0xfe533b58, 0x60302021):
            for bias in (0, 4):
                with self.assertRaises(ValueError):
                    check_feedback_offsets(base, struct.pack('<II', 0, (target-base-bias) & 0xffffffff))
        check_feedback_offsets(base, b'abcde')

    def test_input_limit_log_can_mask_remote_failure(self):
        for remote in (-1, 0, 514):
            data = struct.pack('<5Ii', 0x800a, 1, 49, 32, 0xdeadbeef, remote)
            row = Hal.replay_input_limit_ack(packet=data, transport_status=0)
            self.assertTrue(row['success_log'])
            self.assertEqual(row['remote_status'], remote)
            self.assertIsNone(row['measured_current'])
            self.assertFalse(row['independent_ocp_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_input_limit_ack(packet=data[:12]+bytes(12), transport_status=0)

    def test_debug_capacity_does_not_change_parser_length(self):
        now = (2, 1)
        frame = struct.pack('<3I', 0x800a, 1, 0x10002) + bytes(64) + struct.pack('<I', 64)
        args = dict(request=now, reply=now, previous=frame, poll_status=0,
                    aggregate_status=0, branch_unreliable=False)
        for failures in (0, 1, 6):
            for copied, sent in ((-1, None), (0, 0), (0, 256), (0, 255)):
                for packet in (frame, frame[:76] + bytes(448) + frame[76:]):
                    row = Hal.replay_debug_transport(intents=(-3,)*failures + (0,)*(6-failures),
                                                     copy_status=copied, submit_status=sent,
                                                     packet=packet, **args)
                    self.assertEqual(row['successful_posts'], 6-failures)
                    self.assertEqual(row['submitted_length'], 528 if copied == 0 else None)
                    self.assertEqual(row['submit_return'], {None: None, 0: 0, 256: 0, 255: -1}[sent])
                    self.assertEqual(row['cache_updated'], packet == frame)
                    self.assertIsNone(row['raw'])
                    self.assertFalse(row['delivery_verified'] or row['conversion_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_debug_transport(intents=(0,)*6, copy_status=-1, submit_status=0, packet=frame, **args)

    def test_converted_current_wrap_error_and_reuse(self):
        def run(*branches, base=10):
            return Hal.replay_converted_current(base=base, available=True, result=1,
                                                base_status=0, branches=branches)
        for value in (-2147483, -1, 0, 1, 2147483):
            row = run((0, value, True))
            self.assertEqual(row['log_word'], 10+value)
            self.assertFalse(row['branch_unreliable'])
            self.assertFalse(row['independent_ocp_verified'])
        for scaled, expected in ((True, 7017), (False, 24)):
            row = run((4, 7, True), (2, None, scaled))
            self.assertEqual((row['log_word'], row['aggregate_status']), (expected, 6))
            self.assertTrue(row['branch_unreliable'])
        suspect = Hal.replay_converted_current(base=10, available=True, result=4,
                                               base_status=0, branches=())
        self.assertTrue(suspect['branch_unreliable'])
        self.assertTrue(run((0, None, True))['branch_unreliable'])
        self.assertTrue(run((0, 2147484, True))['overflow'])
        self.assertTrue(run((0, 1, True), base=2147483647)['overflow'])
        with self.assertRaises(ValueError):
            run((0, 7, False))

    def test_cdt_instance_change_even_with_same_backend(self):
        for key, read in ((4, 0x8e960), (5, 0x8e960), (6, 0x8ef90), (8, 0x8f3c0)):
            row = Hal.replay_cdt_route(installed=key, enumerated=key, opened=key)
            self.assertEqual(row['read'], read)
            self.assertFalse(row['medium_verified'])
        for keys in ((4, 5, 4), (4, 4, 5), (11, 11, 11)):
            self.assertIsNone(Hal.replay_cdt_route(installed=keys[0], enumerated=keys[1],
                                                  opened=keys[2])['read'])

    def test_spmi_reverse_writes_need_completed_walk(self):
        for enabled in (False, True):
            for done in (False, True):
                for observed in (None, (3, 4), (2, 5)):
                    row = Hal.replay_spmi_commit(enabled=enabled, reached_end=done,
                                                 before=(3, 4), observed=observed)
                    self.assertEqual(row['matches'], done and not enabled and observed == (2, 5))
                    self.assertFalse(row['firmware_readback_verified'])

    def test_debug_completion_can_retain_old_cache(self):
        frame = struct.pack('<3I', 0x800a, 1, 0x10002) + bytes(64) + struct.pack('<I', 64)
        long_frame = frame[:76] + bytes(448) + frame[76:]
        now = (2, 3)
        args = dict(request=now, reply=now, packet=frame, previous=frame,
                    poll_status=0, aggregate_status=0, branch_unreliable=False)
        run = Hal.replay_debug_exchange
        self.assertIsNotNone(run(**args)['raw'])
        for previous in (None, frame):
            row = run(**dict(args, packet=long_frame, previous=previous))
            self.assertTrue(row['completion_flag'])
            self.assertFalse(row['cache_updated'])
            self.assertEqual(row['cached_length'], 64 if previous else None)
            self.assertIsNone(row['raw'])
        for change in (dict(reply=(2, 2)), dict(aggregate_status=1),
                       dict(branch_unreliable=True), dict(poll_status=7)):
            row = run(**dict(args, **change))
            self.assertTrue(row['cache_updated'])
            self.assertIsNone(row['raw'])
        for bad in (dict(previous=long_frame), dict(packet=frame[:-1]), dict(aggregate_status=True)):
            with self.assertRaises(ValueError):
                run(**dict(args, **bad))

    def test_debug_send_size_does_not_attest_to_current(self):
        args = dict(base=10, available=True, result=1, base_status=0, outer_status=0)
        for status in (0, 4):
            row = Hal.replay_debug_producer(branches=((status, 7), (2, None)), **args)
            self.assertEqual((row['log_word'], row['aggregate_status']), (24, status | 2))
            self.assertEqual((row['reported_length'], row['send_size']), (64, 528))
            self.assertTrue(row['branch_unreliable'])
        row = Hal.replay_debug_producer(branches=(), **dict(args, outer_status=1, base_status=8))
        self.assertEqual((row['reported_length'], row['aggregate_status']), (0, 8))
        self.assertIsNone(row['log_word'])

    def test_cdt_close_success_is_not_backend_cleanup(self):
        for key, read in enumerate((0x8f96c, 0x8e960, 0x8f3c0, 0x8f96c, 0x8ef90, 0x8f96c)):
            row = Hal.replay_cdt_provider(key)
            self.assertEqual((row['read'], row['close_status']), (read, 0))
            self.assertEqual(row['fallback'], key in (0, 3, 5))
            self.assertFalse(row['release_verified'])

    def test_spmi_software_disable_does_not_reverse_mmio(self):
        active = Hal.replay_spmi_mode(previous=False, enable=True, init_status=0)
        self.assertEqual((active['enabled'], active['mmio_updates']), (True, 2))
        for status in (0, 1):
            row = Hal.replay_spmi_mode(previous=active['enabled'], enable=False, init_status=status)
            self.assertEqual(row['enabled'], bool(status))
            self.assertEqual(row['mmio_updates'], 0)
            self.assertFalse(row['hardware_restored_verified'])

    def test_charger_debug_requires_full_correlated_reply(self):
        packet = struct.pack('<3I7II4xIi20xI', 0x800a, 1, 0x10002, *range(7), 20, 30, -1, 64)
        remote = packet[:76]+bytes(448)+packet[76:]
        now = (4, 2)
        for reply, status, data in ((now, 0, packet), (now, 1, packet), ((4, 1), 0, packet),
                                    (now, 0, remote), (now, 0, packet[:-1]), (now, 0, packet+b'x'),
                                    (now, 0, packet[:-4]+struct.pack('<I', 44)),
                                    (now, 0, bytes(12)+packet[12:])):
            row = Hal.replay_charger_debug(request=now, reply=reply, status=status, packet=data)
            valid = reply == now and status == 0 and data == packet
            self.assertEqual(row['raw'], dict(usb_icl=20, wireless_icl=30, ibus=-1) if valid else None)
            self.assertFalse(row['independent_ocp_verified'] or row['shunt_verified'])

    def test_spmi_recovery_does_not_imply_rollback(self):
        for enabled, status in ((False, 28), (True, 27), (True, 28)):
            row = Hal.replay_spmi_refill(enabled=enabled, status=status, mapping_written=False,
                                         remove_ok=None, install_ok=None)
            self.assertEqual(row['attempted'], enabled and status == 28)
            self.assertFalse(row['retry'])
        for removed, installed in ((False, None), (True, False), (True, True)):
            row = Hal.replay_spmi_refill(enabled=True, status=28, mapping_written=True,
                                         remove_ok=removed, install_ok=installed)
            self.assertEqual((row['retry'], row['partial_update']), (bool(installed), not installed))
        with self.assertRaises(ValueError):
            Hal.replay_spmi_refill(enabled=True, status=28, mapping_written=True,
                                   remove_ok=False, install_ok=True)

    def test_timer_retired_during_callback(self):
        now = (8, 2)
        for after in (None, (7, 1), (7, 2)):
            row = Hal.replay_timer_dispatch(owner=now, queued=now, registered=now,
                                            kind=4, callback=9, data=7, elapsed=11,
                                            captured=(7, 1), live=(7, 1), at_return=after)
            self.assertEqual(row['retired_in_flight'], after != (7, 1))
            self.assertFalse(row['drain_verified'])

    def test_uefi_gzip_bounds_and_integrity(self):
        import gzip
        import hashlib
        from ota_policy import uefi_volume
        raw = b'volume'
        blob = gzip.compress(raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(uefi_volume(blob, len(raw), digest), raw)
        for data, size in ((blob[:-1], 6), (blob+blob, 6), (blob, 5), (gzip.compress(b'broken'), 6)):
            with self.assertRaises(ValueError):
                uefi_volume(data, size, digest)

    def test_cdt_wrapper_and_pool_have_separate_lifetimes(self):
        pool = (True,)*5
        for close, release, occupied in ((-6, None, True), (0, -1, False), (0, 0, False)):
            row = Hal.replay_cdt_close(occupied=pool, index=2, service_status=close, release_status=release)
            self.assertFalse(row['signature_valid'])
            self.assertEqual(row['occupied'], (True, True, occupied, True, True))
            self.assertEqual(row['status'], close or release)
            self.assertFalse(row['drained_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_cdt_close(occupied=pool, index=2, service_status=-6, release_status=0)

    def test_locked_owner_does_not_make_reused_index_current(self):
        for owner in (9, 10):
            rows = Hal.replay_locked_waiters(owner=owner, caller=9, current_channel=(4, 2),
                                             flags_match=True, mask_match=True,
                                             waiters=(((4, 1), 1), ((4, 2), 1)))
            self.assertEqual([r['status'] for r in rows], [0 if owner == 9 else 13]*2)
            self.assertEqual([r['current_candidate'] for r in rows], [False, owner == 9])

    def test_waiter_error_sticks_only_for_one_walk(self):
        key = (4, 3)
        args = dict(current_channel=key, flags_match=True, check_owner=True, mask_match=True)
        good, denied = (key, True, 1), (key, False, 1)
        rows = Hal.replay_glink_waiters(**args, waiters=(good, denied, good))
        self.assertEqual([(r['status'], r['handle']) for r in rows], [(0, 4), (13, -1), (13, 4)])
        self.assertFalse(rows[2]['current_candidate'])
        fresh, stale = Hal.replay_glink_waiters(**args, waiters=(good, ((4, 2), True, 1)))
        self.assertTrue(fresh['current_candidate'])
        self.assertFalse(stale['current_candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_glink_waiters(**args, waiters=((key, 1, 1),))

    def test_abl_checks_are_separate(self):
        for a, b in ((1, 1), (1, 0), (0, 1), (2, 0)):
            row = Hal.replay_abl_arguments(length_query=a, append_query=b)
            self.assertEqual((row['length_branch'], row['append_branch']), (a == 1, b == 1))
            self.assertEqual(row['consistent'], (a == 1) == (b == 1))
            self.assertFalse(row['policy_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_abl_arguments(length_query=True, append_query=0)

    def test_abl_section_bounds(self):
        from ota_policy import check_abl_arguments
        with self.assertRaisesRegex(ValueError, 'guided section'):
            check_abl_arguments(b'')
        image = bytearray(278528)
        image[0x1028:0x102c] = b'_FVH'
        image[0x1060:0x1064] = bytes.fromhex('f8040402')
        struct.pack_into('<H', image, 0x1074, 24)
        image[0x1078] = 255
        with self.assertRaisesRegex(ValueError, 'ABL compression'):
            check_abl_arguments(image)

    def test_unlinked_rx_is_not_reclaimed_by_empty_walk(self):
        for released in (None, (3, 4), (3, 5)):
            row = Hal.replay_unlinked_virq(count=0, device=(3, 4), released=released)
            self.assertEqual((row['count'], row['release_return']), (1, 0))
            self.assertFalse(row['explicit_free'])
            self.assertEqual(row['device_release_matches'], released == (3, 4))
            self.assertFalse(row['drained_verified'])

    def test_block_service_requires_exact_id_and_free_handle(self):
        identifier = bytes(range(16))
        records = ((1, 4, 1, identifier), (2, 4, 0, identifier),
                   (2, 4, 1, identifier[:-1]+b'x'), (2, 4, 1, identifier))
        args = dict(selector=6, identifier=identifier, records=records)
        row = Hal.replay_cdt_open(**args, occupied=(True, False, True, False, False))
        self.assertEqual((row['record_index'], row['handle_index']), (3, 1))
        self.assertFalse(row['medium_verified'])
        self.assertIsNone(Hal.replay_cdt_open(**args, occupied=(True,)*5)['handle_index'])
        with self.assertRaises(ValueError):
            Hal.replay_cdt_open(**dict(args, selector=11), occupied=(False,)*5)

    def test_spmi_reset_offsets_even_when_late_check_fails(self):
        run = Hal.replay_spmi_reset_offsets
        first = run(bus=0, channel=3, override=4096, mode=1, blocked=False)
        self.assertEqual(first['base'], 4096)
        self.assertEqual(first['read_owner'], first['reset_owner'])
        second = run(bus=1, channel=3, override=4096, mode=1, blocked=True)
        self.assertEqual(second['base'], 0xc400000)
        self.assertEqual((second['reset_owner'], second['read_owner']), (0x32e0c, 0x3200c))
        self.assertEqual((second['reset_map'], second['gate_map']), (0x2e0c, 0x200c))
        self.assertTrue(second['failed_after_stores'])
        self.assertFalse(second['input_feedback_verified'])
        skipped = run(bus=1, channel=3, override=0, mode=0, blocked=False)
        self.assertIsNone(skipped['reset_owner'])
        with self.assertRaises(ValueError):
            run(bus=1, channel=128, override=0, mode=1, blocked=True)

    def test_owner_reset_and_duplicate_mapping(self):
        sample = dict(bus=1, channel=3, owner_word=0x53, prior=0xe7, bitmap=0, source=0,
                      destination=0, current_owner=3, entry=1)
        for reset, mapping, expected in ((True, 256, 0xc3), (False, 256, 0xe3),
                                         (True, 0x1000100, 0xe3)):
            row = Hal.replay_spmi_owner(**sample, reset=reset, discovery=256, owner_map=mapping, gate_map=256)
            self.assertEqual(row['owner'], expected)
            self.assertEqual(row['clear_bit'], expected == 0xe3)
            self.assertEqual((row['owner_offset'], row['mapping_offset']), (0x3200c, 0x2e0c))
            self.assertFalse(row['input_feedback_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_spmi_owner(**sample, reset=True, discovery=0x10000, owner_map=0, gate_map=0)
        row = Hal.replay_spmi_owner(**sample, reset=True, discovery=256, owner_map=0x1000100, gate_map=0)
        self.assertEqual(row['gate_offset'], 0x200c)
        self.assertTrue(row['map_changed'])
        self.assertFalse(row['clear_bit'])

    def test_last_name_match_and_old_handle(self):
        args = dict(matches=((1, 1), (3, 1)), current=(3, 2), busy=True)
        row = Hal.replay_glink_named(**args, owner_present=False)
        self.assertEqual((row['status'], row['handle']), (0, 3))
        self.assertFalse(row['current_candidate'])
        failed = Hal.replay_glink_named(**args, owner_present=True)
        self.assertEqual((failed['status'], failed['handle']), (35, -1))
        with self.assertRaises(ValueError):
            Hal.replay_glink_named(**dict(args, matches=((3, 1), (1, 1))), owner_present=False)

    def test_virq_return_and_counter_do_not_prove_link(self):
        for valid in (False, True):
            row = Hal.replay_virq_link(count=5, valid=valid)
            self.assertEqual((row['count'], row['returned'], row['linked']), (6, 0, valid))
            self.assertFalse(row['drained_verified'])
        self.assertEqual(Hal.replay_virq_link(count=0xffffffff, valid=False)['count'], 0)

    def test_pointer_payload_requires_live_allocation(self):
        args = dict(owner=(8, 1), queued=(8, 1), registered=(8, 1), callback=42,
                    kind=5, elapsed=123, data=17, captured=(17, 1))
        for live in ((17, 1), (17, 2), None):
            row = Hal.replay_timer_pointer(**args, live=live)
            self.assertEqual(row['args'], (123, 17) if live == (17, 1) else ())
            self.assertFalse(row['delivered_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_timer_pointer(**dict(args, data=18), live=(17, 1))

    def test_pre_ddr_and_smem_do_not_imply_execution_order(self):
        cdt = struct.pack('<4s10xHH7s', b'CDT', 18, 7, b'profile')
        early, late = (96, None, True), (104, cdt, True)
        run = Hal.replay_platform_tasks
        self.assertEqual(run((early, (104, cdt, False)))['first_parse'], (96, None))
        self.assertEqual(run((late, (96, None, False)))['skipped'], (96,))
        self.assertEqual(run(((96, None, False), late))['first_parse'], (104, 18))
        for calls in ((early, late), ((95, cdt, True),), ((96, None, 1),)):
            with self.assertRaises(ValueError):
                run(calls)

    def test_timer_copy_failure_consumes_head(self):
        old, now = (9, 2), (9, 3)
        for status in (-1, 0, 1):
            row = Hal.replay_timer_dequeue(owner=now, queue=(old, now), copy_status=status)
            self.assertEqual(row['return_status'], int(status < 0))
            self.assertEqual(row['remaining'], (now,))
            self.assertFalse(row['current_candidate'])
            row = Hal.replay_timer_dequeue(owner=now, queue=row['remaining'], copy_status=status)
            self.assertEqual(row['current_candidate'], status >= 0)
            self.assertFalse(row['delivered_verified'])
        for queue in ((), (now,)*101, ((1, 2),)):
            with self.assertRaises(ValueError):
                Hal.replay_timer_dequeue(owner=now, queue=queue, copy_status=0)

    def test_fcc_failed_refresh_does_not_clear_explicit_pointer(self):
        old, new = (7, 2), (7, 3)
        row = Hal.replay_fcc_copy(previous=old, slot=None, lookup_status=-1000, current=new)
        self.assertEqual(row['output'], old)
        self.assertTrue(row['explicit_argument'])
        self.assertFalse(row['current_candidate'])
        with self.assertRaises(ValueError):
            Hal.replay_fcc_copy(previous=old, slot=None, lookup_status=0, current=new)

    def test_tracker_running_after_timeout(self):
        old, now = (3, 1), (3, 2)
        def run(send, retry, pending=False):
            return Hal.replay_tracker_overlap(previous=old, current=now, old_send=send, retry=retry,
                    pending=pending, cancel_result=False if pending else None, stopped=False,
                    drained=None, initial_queue=True, attempts=())
        wake = run(0, None)
        self.assertTrue(wake['stale_completion'])
        self.assertEqual(wake['completion_owner'], old)
        self.assertTrue(run(-2, True)['retry_queued'])
        self.assertFalse(run(-2, False)['reuse_verified'])
        with self.assertRaises(ValueError):
            run(0, None, True)

    def test_media_table_installation_and_pass_through(self):
        for key, args in ((4, (1, 0)), (5, (1, 1)), (6, (4, 1)), (8, (2, 1))):
            row = Hal.replay_cdt_media(key)
            self.assertEqual(row['open_args'], args)
            self.assertTrue(row['installs_table'])
            self.assertFalse(row['medium_verified'])
        for key in (0, 7, 11, 12, 16, 17):
            row = Hal.replay_cdt_media(key)
            self.assertFalse(row['installs_table'])
            self.assertEqual(row['unchanged_success'], key in (11, 16))
        with self.assertRaises(ValueError):
            Hal.replay_cdt_media(True)

    def test_timer_client_retries_next_record_after_copy_failure(self):
        old, now = (12, 1), (12, 2)
        lost = Hal.replay_timer_client(owner=now, queue=(old, now), copy_status=-1, kind=None)
        self.assertTrue(lost['retry'])
        self.assertIsNone(lost['target'])
        wait = Hal.replay_timer_client(owner=now, queue=(), copy_status=None, kind=None, wait_status=37)
        self.assertEqual((wait['return_status'], wait['retry'], wait['freed']), (2, True, None))
        with self.assertRaises(ValueError):
            Hal.replay_timer_client(owner=now, queue=(old,), copy_status=None, kind=None, wait_status=37)
        for kind, target in enumerate((None, 0x1c8c, 0x726c, 0x1c9c, 0x7278, 0x1cc8, 0x1cac, None)):
            row = Hal.replay_timer_client(owner=now, queue=lost['remaining'], copy_status=0, kind=kind)
            self.assertEqual(row['target'], target)
            self.assertEqual(row['dispatch_candidate'], target is not None)
            self.assertFalse(row['delivered_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_timer_client(owner=now, queue=(now,), copy_status=-1, kind=4)

    def test_glink_special_slot_does_not_link_old_head(self):
        for cleared in (False, True):
            for count in (61440, 61441, 61442):
                row = Hal.replay_glink_recycle(slot=8, head=3, count=count, first_owner_cleared=cleared)
                self.assertEqual(row['head'], 8 if cleared else 3)
                self.assertEqual(row['next_slot'], 3 if cleared and count != 61441 else None)
                self.assertEqual(row['count'], count + int(cleared and count == 61441))
                self.assertFalse(row['generation_verified'])

    def test_old_worker_can_overwrite_new_retry_budget(self):
        for phase, expected in (('before_load', 2), ('between', 0xffffffff), ('after_store', 3)):
            row = Hal.replay_tracker_retry_store(worker=(5, 1), active=(5, 2), loaded=0, reset=phase)
            self.assertEqual(row['final'], expected)
            self.assertEqual(row['old_store_after_reset'], phase != 'after_store')
        with self.assertRaises(ValueError):
            Hal.replay_tracker_retry_store(worker=(5, 1), active=(6, 2), loaded=0, reset='between')

    def test_spmi_indirect_overlap_preserves_unwritten_byte(self):
        base = 0x148f8134
        run = Hal.replay_spmi_flags
        row = run(((base+1, b'\x01'), (base-1, b'\x00\x02')))
        self.assertTrue(row['ready'])
        self.assertTrue(row['alternate'])
        self.assertFalse(row['input_feedback_verified'])
        self.assertFalse(run(((base, b'\x01\x00'),))['ready'])
        self.assertFalse(run(((base, b'\x01\x01'), (base-2, bytes(4))))['alternate'])
        with self.assertRaises(ValueError):
            run(((2**64-1, bytes(2)),))

    def test_glink_close_only_replaces_status(self):
        for head in (32, 36, 40, 44):
            row = Hal.replay_glink_close_wake(head=head, prior_word=17, selected=True)
            self.assertEqual(row['restored'], (9 if head < 40 else 44, 17))
            self.assertFalse(row['handle_valid'])
        self.assertIsNone(Hal.replay_glink_close_wake(head=40, prior_word=0, selected=False)['restored'])
        with self.assertRaises(ValueError):
            Hal.replay_glink_close_wake(head=39, prior_word=0, selected=True)

    def test_platform_callback_passes_cdt_zero_or_null(self):
        def run(start, size, parsed=False, present=True):
            data = struct.pack('<4s10xHH', b'CDT', start, size) + bytes(1005)
            return Hal.replay_platform_input(present=present, cdt=data, parsed=parsed)
        self.assertEqual(run(18, 7)['argument_offset'], 18)
        self.assertEqual(run(1022, 1)['argument_offset'], 1022)
        for row in (run(14, 7), run(18, 0), run(1022, 2), run(18, 7, present=False)):
            self.assertIsNone(row['argument_offset'])
            self.assertTrue(row['tree_lookup'])
        self.assertFalse(run(18, 0, parsed=True)['tree_lookup'])
        with self.assertRaises(ValueError):
            Hal.replay_platform_input(present=True, cdt=b'CDT\0', parsed=False)

    def test_oem_empty_fill_is_cached_but_error_retries(self):
        row = Hal.replay_oem_cache(word=9, cached=False, requests=((2, 9), (1, 7), None))
        self.assertEqual(row['values'], (9, 7, 7))
        self.assertTrue(row['cached'])
        self.assertFalse(row['platform_source_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_oem_cache(word=9, cached=True, requests=((0, 5),))

    def test_stub_leaves_marker_zero_and_reports_success(self):
        replay = Hal.replay_marker_access
        stub = replay(ready=True, alternate=True, read=None, update=())
        self.assertEqual((stub['marker'], stub['update_status']), (0, 0))
        self.assertTrue(stub['skipped_io'])
        for ready, alternate in ((False, True), (False, False), (True, False)):
            row = replay(ready=ready, alternate=alternate, read=None, update=None)
            self.assertIsNone(row['marker'])
        with self.assertRaises(ValueError):
            replay(ready=True, alternate=True, read=1, update=None)

    def test_marker_next_call_can_skip_failed_trim(self):
        replay = Hal.replay_marker_access
        for statuses, expected in (((1,), 128), ((0, 2), 128), ((0, 0), 0)):
            row = replay(ready=True, alternate=False, read=254, update=statuses)
            self.assertEqual(row['update_status'], expected)
            self.assertFalse(row['hardware_readback_verified'])
        failed = Hal.replay_xbl_trim(enabled=True, marker=False, selector=3, raw=None,
                                     trim=0, writes=(0,))
        self.assertNotEqual(failed['combined_status'], 0)
        later = replay(ready=True, alternate=False, read=255, update=None)
        self.assertEqual(later['marker'], 1)
        with self.assertRaises(ValueError):
            replay(ready=True, alternate=False, read=0, update=(1, 0))

    def test_tracker_late_wake_after_reset(self):
        old, new = (8, 1), (8, 2)
        def reset(after, wait=1):
            return Hal.replay_tracker_reset(request=new, before_reset=(old,), after_reset=after,
                    initial_queue=True, attempts=((0, None),), wait=wait)
        row = reset((old, new))
        self.assertEqual((row['cleared'], row['residual']), (1, 1))
        self.assertTrue(row['stale_wake'])
        self.assertFalse(row['completion_matches'])
        self.assertTrue(reset((new,))['completion_matches'])
        self.assertFalse(reset((), 0)['completion_matches'])
        for invalid in ((), ((9, 2),)):
            with self.assertRaises(ValueError):
                reset(invalid)

    def test_spmi_done_does_not_identify_an_input_sample(self):
        for bits, result in ((1, 0), (3, 5), (5, 6), (7, 5), (15, 7)):
            row = Hal.replay_spmi_poll((0, bits))
            self.assertEqual(row['status_code'], result)
            self.assertFalse(row['fresh_candidate'])
            self.assertFalse(row['release_allowed'])

    def test_trim_marker_attempt_survives_inner_failure(self):
        def run(selector, raw, trim, writes, enabled=True, marker=False):
            return Hal.replay_xbl_trim(enabled=enabled, marker=marker, selector=selector,
                    raw=raw, trim=trim, writes=writes)
        for enabled, marker in ((False, False), (True, True)):
            self.assertFalse(run(None, None, 0, (), enabled, marker)['marker_attempted'])
        for row in (run(3, None, 0, (0,)), run(1, bytes(2), 1, (0,))):
            self.assertEqual(row['inner_status'], 2)
            self.assertTrue(row['marker_attempted'])
            self.assertFalse(row['calibration_verified'])
        self.assertEqual(run(0, bytes(2), 0, (0, 0, 0))['pair'], bytes(2))
        row = run(6, b'\xfd\xff', 50, (1, 2, 4))
        self.assertEqual((row['index'], row['pair']), (2, b'\xfc\xff'))
        self.assertEqual((row['inner_status'], row['combined_status']), (3, 7))
        with self.assertRaises(ValueError):
            run(3, None, 0, ())

    def test_ibat_gate_is_independent_of_installed_word(self):
        def replay(gate, scale, installed, statuses=()):
            return Hal.replay_external_ibat(gate=gate, cached_gate=1, previous=(0, 0, 0x109, 0),
                    reads=(bytes(4), bytes(4), scale, installed.to_bytes(4, 'big')), statuses=statuses)
        self.assertTrue(replay(b'\0', bytes(4), 0)['matches_pinned'])
        self.assertFalse(replay(b'\0', bytes(4), 1)['enabled'])
        row = replay(b'\1', bytes.fromhex('00000124'), 0, (1, 2, 4))
        self.assertEqual(row['scale_bytes'], (36, 36))
        self.assertEqual(row['combined_status'], 7)
        stale = replay(None, None, 0, (0, 0, 0))
        self.assertEqual(stale['scale_bytes'], (9, 9))
        self.assertFalse(stale['matches_pinned'] or stale['independent_input_feedback'])
        with self.assertRaises(ValueError):
            replay(b'\1', bytes(4), 1, (1,))

    def test_timer_copy_rejects_diversion_and_address_reuse(self):
        def copy(address=8, generation=2, flags=1 << 18):
            raw = struct.pack('<24xII4xI', address, 1, flags)
            return Hal.replay_smb_copy(record=raw, captured=(8, generation), owner=(8, 2),
                    register_status=0, arm_status=0, wait_status=0, signal=1)
        self.assertTrue(copy()['expiry_candidate'])
        self.assertFalse(copy(generation=1)['expiry_candidate'])
        self.assertFalse(copy(address=12)['expiry_candidate'])
        self.assertFalse(copy(flags=7 << 16)['direct_signal'])
        for kind in range(8):
            row = copy(flags=(kind << 18) | (3 << 16))
            self.assertEqual(row['alternate_callback_candidate'], 1 <= kind <= 5)
            self.assertFalse(row['expiry_candidate'])
        self.assertFalse(copy(flags=0)['expiry_candidate'])

    def test_cleanup_success_can_hide_missing_removals(self):
        replay = Hal.replay_type26_cleanup
        row = replay(prefix=6, steps=((4, None, None), (0, 4, 36), (0, 1, 0)))
        self.assertEqual((row['helper_status'], row['unconfirmed']), (0, 5))
        self.assertEqual(replay(prefix=1, steps=((0, 4, None),))['helper_status'], 4)
        self.assertFalse(replay(prefix=0, steps=())['rollback_verified'])
        for steps in (((0, 0, 0),), ((0, 2, 0),), ((4, None, 0),), ()):
            with self.assertRaises(ValueError):
                replay(prefix=1, steps=steps)

    def test_reissued_channel_does_not_refresh_the_old_waiter(self):
        def wake(generation=2, priority=17, check=True, mask=True):
            return Hal.replay_glink_waiter(waiter_channel=(11, generation), current_channel=(11, 2),
                    flags_match=False, check_owner=check, owner_match=True, mask_match=mask, priority=priority)
        self.assertTrue(wake()['current_candidate'])
        self.assertEqual(wake(1)['handle'], 11)
        self.assertFalse(wake(1)['current_candidate'])
        self.assertFalse(wake(priority=255)['enqueue_candidate'])
        for row in (wake(check=False), wake(mask=False)):
            self.assertEqual((row['status'], row['handle']), (13, -1))
            self.assertFalse(row['resumed_verified'])

    def test_rx_timeout_and_publish_have_one_claim(self):
        replay = Hal.replay_rx_claim
        self.assertEqual(replay(first='timeout', timeout_running=True, cancel_returned=False)['callback_flag'], 1)
        for running in (True, False):
            row = replay(first='publish', timeout_running=running, cancel_returned=False)
            self.assertIsNone(row['callback_flag'])
            self.assertEqual(row['timeout_skips'], running)
            row = replay(first='publish', timeout_running=running, cancel_returned=True)
            self.assertEqual(row['callback_flag'], 0)
            self.assertFalse(row['device_reference_verified'])

    def test_smb_signal_needs_current_owner_and_type_one(self):
        def expiry(dispatch=(7, 2), notification=1, mask=1, wait=0):
            return Hal.replay_smb_expiry(dispatch=dispatch, owner=(7, 2), notification=notification,
                    mask=mask, register_status=0, arm_status=0, wait_status=wait,
                    signal=None if wait == 37 else 1)
        self.assertTrue(expiry()['expiry_candidate'])
        for row in (expiry((7, 1)), expiry(notification=0), expiry(mask=2), expiry(wait=37)):
            self.assertFalse(row['expiry_candidate'] or row['wake_verified'])

    def test_sense_stale_zero_does_not_match_a_successful_parse(self):
        zeros = (bytes(4),)*4
        def read(values, previous=(0, 0, 0, 0)):
            return Hal.replay_xbl_sense(previous=previous, reads=values)
        self.assertTrue(read(zeros)['matches_pinned'])
        for i in range(4):
            failure = zeros[:i]+(None,)+zeros[i+1:]
            self.assertFalse(read(failure)['matches_pinned'])
            self.assertEqual(read(failure, (9,)*4)['stored'][i], 9)
        self.assertEqual(read((bytes.fromhex('01020304'),)+zeros[1:])['stored'][0], 0x1020304)
        with self.assertRaises(ValueError):
            read((b'1',)*4)

    def test_second_tree_success_cannot_repair_failed_slot_zero(self):
        def register(status, previous=(12, 1), consumed_tree=(12, 2)):
            return Hal.replay_fcc_registration(previous=previous, requested=(12, 2),
                    first_status=status, second_status=0, consumed_tree=consumed_tree,
                    published=(90, 1), consumed=(90, 1),
                    parsed=(90, 1), lookup_status=0, option=0, read_status=0, sample=4)
        for status in (-1000, -9, -3):
            self.assertEqual(register(status)['reported'], 0)
            self.assertEqual(register(status)['slot'], (12, 1))
            self.assertIsNone(register(status)['candidate'])
            self.assertIsNone(register(status, None)['slot'])
        self.assertEqual(register(0)['candidate'], 50)
        self.assertIsNone(register(0, consumed_tree=(12, 1))['candidate'])

    def test_device7_partial_mask_requires_successful_read(self):
        def merge(mask, prior):
            return Hal.replay_device7_mask(mask=mask, prior=prior, value=0x51)['transfer_byte']
        self.assertIsNone(merge(2, None))
        self.assertEqual(merge(2, 0xff), 0xfd)
        self.assertEqual(merge(0, 0xaa), 0xaa)
        self.assertEqual(merge(255, None), 0x51)
        with self.assertRaises(ValueError):
            merge(255, 0)

    def test_type26_returns_original_error_after_cleanup(self):
        def commit(results, cleanup=None):
            return Hal.replay_type26_commit(virtual=0, physical=0x100, alignment=0x10,
                    size=21, results=results, cleanup=cleanup)
        self.assertEqual(commit((0, 0, 0))['committed_prefix'], 21)
        for i, prefix in enumerate((0, 16, 20)):
            row = commit((0,)*i+(7,), 4)
            self.assertEqual(row['cleanup_requested'], prefix)
            self.assertEqual(row['status'], 7)
            self.assertFalse(row['mapping_verified'])
        for results in ((0,), (1, 0), (0, 0, 0, 0)):
            with self.assertRaises(ValueError):
                commit(results)

    def test_platform_expansion_and_partial_publication(self):
        def check(source, observed, prior=0, status=0):
            return Hal.replay_platform_publication(source=source, observed=observed,
                    prior_id=prior, allocation_status=status)['fields_match']
        raw = bytes((3, 4, 1, 2, 7, 1, 8, 15))
        image = struct.pack('<32x3I8x3I', 4, 0x10002, 7, 1, 8, 15)
        self.assertTrue(check(raw, image))
        self.assertTrue(check(bytes((5, 9, 1, 2, 7, 0, 1, 8, 15)), image, 4))
        self.assertFalse(check(raw, image, 6))
        self.assertFalse(check(raw, image, status=1))
        for end in range(len(image)):
            self.assertFalse(check(raw, image[:end]))
        self.assertFalse(check(raw, image[:-4]+bytes(4)))
        with self.assertRaises(ValueError):
            check(raw[:-1], image)

    def test_profiling_poll_is_not_input_protection(self):
        for pending in (-1, 0, 1, 12):
            for enabled in (-1, 0, 1, 12):
                row = Hal.replay_profiling_irq(vector_table=0xfe125a20, pending=pending, enabled=enabled)
                self.assertEqual(row['exit_candidate'], (pending, enabled) == (0, 1))
                self.assertFalse(row['independent_ocp'] or row['delivery_verified'])
        self.assertFalse(Hal.replay_profiling_irq(vector_table=0xfe125e20, pending=0, enabled=1)['valid'])

    def test_late_reply_cannot_unlink_reused_slot(self):
        queue = ((12, 3), (16, 1))
        def receive(channel=2, request=3, status=0):
            return Hal.replay_endpoint_reply(reply_channel=(7, channel), current_channel=(7, 2),
                    open_status=status, pending=queue, active=queue[0], reply=(12, request))
        self.assertEqual(receive()['remaining'], queue[1:])
        for row in (receive(1), receive(request=2), receive(1, 2)):
            self.assertTrue(row['address_alias'])
            self.assertFalse(row['accepted'])
            self.assertEqual(row['remaining'], queue)
        self.assertEqual(receive(status=13)['remaining'], queue)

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

    def test_waiter_local_list_blocks_unbind_after_global_unlink(self):
        done = ('detach', 'grace')
        args = dict(common=done, vooc=done, allocation=(256, 2), registered=(256, 2))
        trace = (('wait', 'vooc'), ('match', 'vooc'), 'stop')
        for step in ('call', 'return', 'free'):
            row = Hal.replay_dual_unbind(trace, **args)
            self.assertEqual(row['global_waiters'], ())
            self.assertFalse(row['unbind_ready'])
            trace += ((step, 'vooc'),)
        self.assertTrue(Hal.replay_dual_unbind(trace, **args)['unbind_ready'])
        self.assertFalse(Hal.replay_dual_unbind(trace, **dict(args, registered=(256, 1)))['unbind_ready'])

    def test_waiter_cannot_free_before_callback_or_register_after_stop(self):
        for trace in ((('wait', 'common'), ('free', 'common')), ('stop', ('wait', 'vooc'))):
            with self.assertRaises(ValueError):
                Hal.replay_dual_unbind(trace, common=(), vooc=(), allocation=(1, 1), registered=(1, 1))

    def test_operation2_continuation_and_elr_have_different_sources(self):
        record = bytes(16) + (0x60000000).to_bytes(4, 'little') + bytes(44)
        args = dict(source=0, target=1, same_object=False, record=record, flags=-1, copy_ok=True)
        row = Hal.replay_operation2(**args)
        self.assertEqual((row['continuation'], row['saved_elr']), (0xfe0018c4, 0x60000000))
        self.assertFalse(row['execution_verified'])
        for change in (dict(flags=4), dict(flags=0), dict(copy_ok=False), dict(source=2)):
            self.assertIsNone(Hal.replay_operation2(**dict(args, **change))['continuation'])
        self.assertIsNone(Hal.replay_operation2(**dict(args, flags=32))['saved_elr'])

    def test_old_notice_handler_return_is_not_current_cleanup(self):
        args = dict(pid=7, handle=5, total=1, alternate_count=0, stored_handle=5, linked=True,
                    permitted=True, state=1, primary=False, counts=(2, 1), auxiliary=False,
                    priority_pending=False, waiter=True, marked=False, backlog=(6,))
        for lookup, mapped, result, expected in ((1, None, None, 4), (0, -1, None, -1),
                                                  (0, 3, 0, 0), (0, 4, 13, 13)):
            row = Hal.replay_notice_consumer(lookup_status=lookup, mapped=mapped, handler_status=result, **args)
            self.assertEqual((row['consumed_pid'], row['remaining']), (6, (7,)))
            self.assertEqual(row['consumer_result'], expected)
            self.assertFalse(row['current_delivered'] or row['cleanup_verified'] or row['ack_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_notice_consumer(lookup_status=0, mapped=3, handler_status=0, **dict(args, waiter=False))

    def test_successor_replacement_and_same_address_reuse(self):
        args = dict(events=(('fault', 8), ('register', 3)), queues={}, priority=2, outgoing=1,
                    primary=(100, 1, 8, 1, 12), successor=(101, 1, 5, 1, 13), back_link=101,
                    before=(101, 9, True))
        self.assertEqual(Hal.replay_successor_publication(after=args['before'], **args)['selected'], 5)
        for after in ((102, 9, True), (101, 10, True), (101, 9, False)):
            with self.assertRaises(ValueError):
                Hal.replay_successor_publication(after=after, **args)

    def test_completion_reset_discards_only_existing_credits(self):
        trace = (('reset', 1), ('timeout', 1), ('complete', 1), ('reset', 2),
                 ('complete', 1), ('consume', 2))
        row = Hal.replay_cep_reset(trace)
        self.assertEqual((row['dropped'], row['stale_wakes'], row['accepted']), (1, ((1, 2),), ()))
        self.assertTrue(row['waiting'])
        row = Hal.replay_cep_reset(trace + (('complete', 2), ('consume', 2)))
        self.assertEqual(row['accepted'], (2,))
        self.assertFalse(row['wire_generation_verified'])

    def test_invalid_completion_reset(self):
        for event in (('reset', 2), ('complete', 3), ('consume', 1)):
            with self.assertRaises(ValueError):
                Hal.replay_cep_reset((('reset', 1), event))

    def test_ring_table_reload_and_payload_relocation(self):
        original = (0xf04b1b70, 0xf04b21c0, 1024, 7)
        args = dict(index=1, cursor=1020, length=8)
        row = Hal.replay_ring_snapshot(snapshots=(original,)*3, **args)
        self.assertEqual(row['lock_addresses'], (0xf04b1bb0,)*2)
        self.assertEqual(row['candidate_spans'], ((0xf04b25bc, 4), (0xf04b21c0, 4)))
        for changed in ((0xf04b1c00, *original[1:]), (*original[:3], 8),
                        (original[0], 0xf03d61c8, 1024, 7)):
            for snapshots in ((original, changed, original), (original, original, changed)):
                row = Hal.replay_ring_snapshot(snapshots=snapshots, **args)
                self.assertFalse(row['stable'] or row['candidate_spans'])

    def test_usb_inner_reads_only_callback_zero_exits(self):
        events = ((20, 'ready'), ('recv', 8192, None), ('recv', 8191, 1), ('recv', 1, 0))
        row = Hal.replay_usb_reads(0xd9798, 0, events)
        self.assertEqual((row['state'], row['discarded'], row['budgets']), ('done', 1, (9980,)))
        self.assertTrue(row['callback_exit'])
        self.assertEqual(Hal.replay_usb_reads(0xd9798, 0, events[:-1])['state'], 'read')

    def test_nonpositive_read_returns_to_poll_without_new_budget(self):
        for length in (-1, 0):
            events = ((9000, 'ready'), ('recv', length, None), (10001, 'expired'))
            row = Hal.replay_usb_reads(0xda1d8, 1, events)
            self.assertEqual((row['state'], row['budgets'], row['callback_exit']), ('done', (1000,), False))
        for event in (('recv', 8192, 0), ('recv', 1, None), ('recv', 0, 1)):
            with self.assertRaises(ValueError):
                Hal.replay_usb_reads(0xd9798, 0, ((0, 'ready'), event))

    def test_additional_latch_and_sense_aliases(self):
        for name in (b'usbin-ocp-latched-irq', b'vbus-efuse-fault-irq', b'usb-in-ocp-rt-status',
                     b'ibus-shunt-gain-ppm', b'usbin-rsense-nohm', b'usb-in-sense-ratio-ppm'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_stable_relocation_cannot_alias_directory_through_metadata(self):
        for table, base in ((0xf03d61c0, 0xf04b1dc0), (0xf04b1b70, 0xf03d61c0)):
            snapshot = (table, base, 1024, 8)
            row = Hal.replay_ring_snapshot(index=0, snapshots=(snapshot,)*3, cursor=400, length=4)
            self.assertTrue(row['stable'] and row['directory_conflict'])
            self.assertFalse(row['candidate_spans'])

    def test_cancelled_topic_work_does_not_drain_direct_wait(self):
        done = ('detach', 'grace')
        args = dict(common=done, vooc=done, allocation=(1234, 1), registered=(1234, 1))
        trace = ('queue', ('wait', 'common'), ('match', 'common'), 'stop', 'cancel', 'sync')
        row = Hal.replay_topic_cancel(trace, **args)
        self.assertTrue(row['work_synced'])
        self.assertFalse(row['unbind_ready'])
        trace += (('call', 'common'), ('return', 'common'), ('free', 'common'))
        self.assertTrue(Hal.replay_topic_cancel(trace, **args)['unbind_ready'])
        self.assertFalse(Hal.replay_topic_cancel(trace + ('queue',), **args)['unbind_ready'])

    def test_wait_for_inflight_topic_work(self):
        done = ('detach', 'grace')
        args = dict(common=done, vooc=done, allocation=(8, 1), registered=(8, 1))
        trace = ('queue', 'start', 'stop', 'cancel')
        with self.assertRaises(ValueError):
            Hal.replay_topic_cancel(trace + ('sync',), **args)
        self.assertTrue(Hal.replay_topic_cancel(trace + ('exit', 'sync'), **args)['unbind_ready'])

    def test_saved_record_source_depends_on_config_bit_seven(self):
        args = dict(source=0, target=1, same_object=False, copy_ok=True, stack72=0x60000000)
        for config, entry in ((0, 0xf012351c), (128, 0x60000000)):
            record = bytes(16) + entry.to_bytes(4, 'little') + bytes(44)
            row = Hal.replay_saved_entry(config=config, record=record, produced=True, **args)
            self.assertEqual(row['candidate_elr'], entry)
            self.assertFalse(row['execution_verified'])
            self.assertFalse(Hal.replay_saved_entry(config=config ^ 128, record=record,
                                                    produced=True, **args)['source_matches'])
        self.assertIsNone(Hal.replay_saved_entry(config=128, record=record, produced=False,
                                                 **args)['candidate_elr'])

    def test_old_pid_failure_does_not_infer_retry(self):
        row = Hal.replay_notice_consumer(pid=9, backlog=(9,), marked=False, waiter=True,
                                         priority_pending=False, handle=5, total=1, alternate_count=0,
                                         stored_handle=5, linked=True, permitted=True, state=1,
                                         primary=False, counts=(2, 1), auxiliary=False,
                                         lookup_status=0, mapped=8, handler_status=13)
        self.assertTrue(row['unresolved_failure'])
        self.assertEqual(row['remaining'], (9,))
        self.assertFalse(row['retry_verified'] or row['ack_verified'] or row['current_delivered'])

    def test_context_recycle_requires_last_reference_and_permission(self):
        for flags, refs, accepted in ((4, 1, True), (0, 1, False), (4, 2, False), (4, 0, False)):
            row = Hal.replay_context_return(flags=flags, refs=refs, identity=0x7fffffff, readers=1)
            self.assertEqual((row['recycled'], row['old_readers_exposed']), (accepted, accepted))
            self.assertEqual(row['identity'], 127 if accepted else 0x7fffffff)
            self.assertFalse(row['release_allowed'])

    def test_reply_producer_stop_after_function_load(self):
        for source in ('event', 'check_event', 'check_ldo_on'):
            trace = (('queue', source), ('load', source), 'stop', 'detach')
            self.assertFalse(Hal.replay_reply_stop(trace)['drained'])
            row = Hal.replay_reply_stop(trace + (('return', source),))
            self.assertEqual((row['stale'], row['delivered'], row['drained']), (1, 0, True))
            self.assertFalse(row['device_stop_verified'])
            with self.assertRaises(ValueError):
                Hal.replay_reply_stop(trace + (('cancel', source),))

    def test_reply_callback_replacement_and_new_work_after_stop(self):
        trace = (('queue', 'event'), ('load', 'event'), 'replace', ('return', 'event'))
        self.assertEqual(Hal.replay_reply_stop(trace)['stale'], 1)
        with self.assertRaises(ValueError):
            Hal.replay_reply_stop(('stop', ('queue', 'event')))

    def test_descriptor_restart_requires_full_clear_and_old_reader_drain(self):
        snapshot = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        args = dict(epoch=2, cleared_until=0xf0e9d400, initialized=3, old_readers=0,
                    index=0, snapshots=(snapshot,)*3, cursor=0, length=8)
        self.assertTrue(Hal.replay_ring_restart(**args)['restart_ready'])
        for change in (dict(epoch=3), dict(old_readers=1), dict(initialized=2),
                       dict(initialized=0, cleared_until=0xf04b1dc0),
                       dict(snapshots=((0xf04b1b70, 0xf04b1b80, 1024, 2),)*3)):
            row = Hal.replay_ring_restart(**dict(args, **change))
            self.assertFalse(row['restart_ready'] or row['candidate_spans'])
        with self.assertRaises(ValueError):
            Hal.replay_ring_restart(**dict(args, cleared_until=0xf04b1dc0))

    def test_live_callback_cannot_end_listener(self):
        for threaded in (False, True):
            row = Hal.replay_usb_listener((('add', 8),), threaded=threaded)
            self.assertFalse(row['callback_exit'] or row['handoff_ready'])
            with self.assertRaises(ValueError):
                Hal.replay_usb_listener(('stop', ('add', 9)), threaded=threaded)
        self.assertTrue(Hal.replay_usb_listener((('add', 8), 'stop'), threaded=False)['handoff_ready'])

    def test_usb_depth_zero_can_hide_dependency_or_active_callback(self):
        trace = (('add', 1), ('add', 2, 1), ('pop', 1), 'stop')
        row = Hal.replay_usb_listener(trace, threaded=True)
        self.assertEqual((row['ready'], row['active'], row['drained']), ((), (1,), False))
        trace += (('finish', 1),)
        self.assertFalse(Hal.replay_usb_listener(trace, threaded=True)['handoff_ready'])
        row = Hal.replay_usb_listener(trace + (('pop', 2), ('finish', 2)), threaded=True)
        self.assertTrue(row['handoff_ready'])
        self.assertFalse(row['join_verified'] or row['release_allowed'])

    def test_extra_input_protection_variants(self):
        for name in (b'usbin-efuse-irq-status', b'vbus-ocp-raw-irq', b'ibus-trip-latched',
                     b'usb-in-rsns-uohm', b'ibus-sense-scale-ppm', b'usbin-shunt-gain-ppm'):
            with self.assertRaises(ValueError):
                check_input_markers(name, 'test')

    def test_first_lookup_can_cross_unbind_without_global_waiters(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(1, 2), registered=(1, 2))
        for name in ('common', 'vooc'):
            trace = (('lookup', name), 'stop', 'cancel', 'sync')
            for suffix in ((), (('inline', name),)):
                row = Hal.replay_topic_cancel(trace + suffix, **args)
                self.assertEqual((row['direct_waiters'], row['global_waiters']), ((name,), ()))
                self.assertFalse(row['unbind_ready'])
            returned = trace + (('inline', name), ('return', name))
            self.assertTrue(Hal.replay_topic_cancel(returned, **args)['unbind_ready'])
            with self.assertRaises(ValueError):
                Hal.replay_topic_cancel(('stop', ('lookup', name)), **args)

    def test_dynamic_entry_provider_matches_both_copies(self):
        entry = 0x60123400
        args = dict(source=0, target=1, same_object=False, copy_ok=True, stack72=entry,
                    record=bytes(16) + entry.to_bytes(4, 'little') + bytes(44),
                    config=128, success=True, value=entry)
        for provider in ('elf', 'loader'):
            self.assertTrue(Hal.replay_entry_provider(provider=provider, **args)['provider_matched'])
        for change in (dict(provider='unknown'), dict(success=False), dict(value=entry+4),
                       dict(stack72=entry+4), dict(copy_ok=False), dict(record=bytes(64))):
            row = Hal.replay_entry_provider(**dict(dict(args, provider='elf'), **change))
            self.assertIsNone(row['candidate_elr'])
            self.assertFalse(row['execution_verified'])

    def test_retry_cannot_clear_anonymous_or_other_method_failures(self):
        trace = ((40, 9, None, 1), (40, 9, 8, 1), (39, 9, 8, 0), (40, 9, 7, 0),
                 (40, 10, 8, 0), (40, 9, None, 0))
        self.assertEqual(Hal.replay_notice_retries(trace)['unresolved'], 2)
        row = Hal.replay_notice_retries(trace + ((40, 9, 8, 0),))
        self.assertEqual((row['unresolved'], row['paired']), (1, 1))
        self.assertFalse(row['retry_verified'] or row['ack_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_notice_retries(((40, 9, True, 0),))

    def test_external_return_is_bound_to_original_identity(self):
        args = dict(flags=4, refs=1, identity=0x7fffffff)
        trace = (('get', args['identity'], 1), 'revoke')
        row = Hal.replay_context_readers(trace, **args)
        self.assertTrue(row['old_readers_exposed'])
        self.assertFalse(row['reuse_ready'])
        for bad in (('put', 127, 1), ('put', args['identity'], 2), ('get', args['identity'], 2)):
            with self.assertRaises(ValueError):
                Hal.replay_context_readers(trace + (bad,), **args)
        row = Hal.replay_context_readers(trace + (('put', args['identity'], 1),), **args)
        self.assertTrue(row['reuse_ready'])
        self.assertFalse(row['reference_drain_verified'] or row['release_allowed'])

    def test_recheck_can_be_running_and_pending_at_stop(self):
        trace = (('queue', 'check_event'), ('load', 'check_event'), ('queue', 'check_event'),
                 ('stop', 'check_event'), ('cancel', 'check_event'), 'detach')
        row = Hal.replay_reply_stop(trace)
        self.assertEqual((row['pending'], row['running']), ((), ('check_event',)))
        trace += (('return', 'check_event'), ('stop', 'event'))
        self.assertFalse(Hal.replay_reply_stop(trace)['drained'])
        self.assertTrue(Hal.replay_reply_stop(trace + (('stop', 'check_ldo_on'),))['drained'])

    def test_reply_replacement_between_queue_and_load(self):
        for name in ('event', 'check_ldo_on', 'check_event'):
            row = Hal.replay_reply_stop((('queue', name), 'replace', ('load', name), ('return', name)))
            self.assertEqual((row['stale'], row['delivered']), (1, 0))

    def test_warm_restart_cannot_infer_clear_from_matching_snapshot(self):
        snapshot = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        args = dict(epoch=2, cleared_until=0xf0e9d400, initialized=3, old_readers=0,
                    index=0, snapshots=(snapshot,)*3, cursor=0, length=8)
        trace = ('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild')
        for i in range(len(trace)):
            self.assertEqual(Hal.replay_warm_restart(trace[:i], **args)['candidate_spans'], ())
        with self.assertRaises(ValueError):
            Hal.replay_warm_restart(('stop', 'clear_entry'), **args)
        row = Hal.replay_warm_restart(trace, **args)
        self.assertTrue(row['restart_ready'])
        self.assertFalse(row['warm_entry_verified'])

    def test_direct_usb_handler_can_outlive_ingress(self):
        trace = (('enter', 1), 'stop')
        self.assertFalse(Hal.replay_usb_listener(trace, threaded=False)['drained'])
        row = Hal.replay_usb_listener(trace + (('return', 1),), threaded=False)
        self.assertTrue(row['handoff_ready'])
        self.assertFalse(row['join_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_usb_listener(trace + (('return', 2),), threaded=False)

    def test_usb_callback_publishes_dependency_after_stop(self):
        trace = (('add', 1), ('pop', 1), ('add', 2, 1), ('enter', 3), 'stop', ('return', 3, 2))
        row = Hal.replay_usb_listener(trace, threaded=True)
        self.assertEqual((row['inflight'], row['ready'], len(row['blocked'])), ((), (), 2))
        tail = (('finish', 1), ('pop', 2), ('finish', 2), ('pop', 3), ('finish', 3))
        for i in range(len(tail)):
            self.assertFalse(Hal.replay_usb_listener(trace + tail[:i], threaded=True)['handoff_ready'])
        self.assertTrue(Hal.replay_usb_listener(trace + tail, threaded=True)['handoff_ready'])

    def test_input_comparator_and_mirror_names_stay_in_one_dt_string(self):
        from controller.recovery import board_sense_names
        markers = (b'vbus-ext-oc-cmp', b'oc_sense_usb_in', b'wired-current-mirror',
                   b'r-ilim-usbin', b'board,ibus-ext-uohm', b'ext-sense-ppm-iin')
        self.assertEqual(board_sense_names(b'\0'.join(markers)), set(markers))
        self.assertFalse(board_sense_names(b'vbus\0oc-cmp\0current-mirror\0wired'))

    def test_lookup_miss_can_publish_after_topic_cancel(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(3, 4), registered=(3, 4))
        start = (('lookup', 'vooc'), 'stop', 'cancel', 'sync')
        trace = start + (('miss', 'vooc'),)
        row = Hal.replay_topic_cancel(trace, **args)
        self.assertEqual((row['global_waiters'], row['direct_waiters']), (('vooc',), ()))
        self.assertFalse(row['unbind_ready'])
        tail = tuple((action, 'vooc') for action in ('match', 'call', 'return', 'free'))
        self.assertTrue(Hal.replay_topic_cancel(trace + tail, **args)['unbind_ready'])
        self.assertTrue(Hal.replay_topic_cancel(start + (('alloc_failed', 'vooc'),), **args)['unbind_ready'])

    def test_inline_return_does_not_put_lookup_reference(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(8, 1), registered=(8, 1))
        topic = (44, 5)
        trace = (('lookup', 'common'), ('inline', 'common', topic), 'stop', 'cancel', 'sync')
        drop = ('drop_count', 'common', topic)
        put = ('put_device', 'common', topic)
        with self.assertRaises(ValueError):
            Hal.replay_lookup_release(trace + (drop,), **args)
        trace += (('return', 'common'),)
        for suffix in ((), (drop,)):
            row = Hal.replay_lookup_release(trace + suffix, **args)
            self.assertEqual(row['held_topics'], ('common',))
            self.assertFalse(row['unbind_ready'])
        for bad in (put, ('drop_count', 'common', (44, 6))):
            with self.assertRaises(ValueError):
                Hal.replay_lookup_release(trace + (bad,), **args)
        row = Hal.replay_lookup_release(trace + (drop, put), **args)
        self.assertTrue(row['unbind_ready'])
        self.assertFalse(row['device_put_verified'] or row['release_allowed'])

    def test_launch_bit_and_elf_route_are_independent(self):
        entry = 0x60123500
        args = dict(source=0, target=1, same_object=False, copy_ok=True, stack72=entry,
                    record=bytes(16) + entry.to_bytes(4, 'little') + bytes(44),
                    samples=(128, 132, 128, 128), success=True, value=entry, fd=1)
        for kind, tags, expected in ((2, None, 'elf'), (2, (4, 0, 1), 'elf'),
                                     (2, (4, 1, 0), 'loader'), (3, None, 'loader'),
                                     (2, (4,), 'unknown')):
            row = Hal.replay_launch_route(elf_type=kind, dynamic_tags=tags, **args)
            self.assertEqual(row['provider'], expected)
            self.assertEqual(row['provider_matched'], expected != 'unknown')
        for change in (dict(fd=0), dict(fd=-1), dict(samples=(128, 0, 128, 128))):
            row = Hal.replay_launch_route(elf_type=2, dynamic_tags=None, **dict(args, **change))
            self.assertIsNone(row['candidate_elr'])
        with self.assertRaises(ValueError):
            Hal.replay_launch_route(elf_type=2, dynamic_tags=(False,), **args)

    def test_process_method_argument_positions(self):
        exit_row = Hal.replay_process_method(39, 3, 9, 11)
        kill_row = Hal.replay_process_method(40, 3, 9, 11)
        self.assertEqual(exit_row['arguments'], (3, 9, -1, 39))
        self.assertEqual(kill_row['arguments'], (3, 11, 9, 40))
        self.assertIsNone(kill_row['retry_id'])
        self.assertFalse(kill_row['request_identity_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_process_method(46, 3, 9, 11)

    def test_late_reader_return_cannot_undo_error_publication(self):
        args = dict(status=-13, flags=4, refs=1, identity=41, observed=169)
        trace = (('get', 41, 1), 'revoke')
        put = ('put', 41, 1)
        late = Hal.replay_error_recycle(trace + ('publish', put), **args)
        self.assertEqual(late['outstanding'], ())
        self.assertTrue(late['exposed_at_publish'])
        self.assertFalse(late['reuse_ready'])
        early = trace + (put, 'publish')
        self.assertTrue(Hal.replay_error_recycle(early, **args)['reuse_ready'])
        self.assertFalse(Hal.replay_error_recycle(early, **dict(args, observed=41))['reuse_ready'])
        with self.assertRaises(ValueError):
            Hal.replay_error_recycle(early, **dict(args, refs=2))

    def test_connection_can_rearm_ldo_while_stopping(self):
        start = ('connect', 'offline', 'stop_connect', 'detach')
        self.assertFalse(Hal.replay_connection_stop(start + ('stop',))['drained'])
        trace = start + ('rearm_ldo', 'connect_return', 'stop')
        self.assertEqual(Hal.replay_connection_stop(trace)['pending'], ('check_ldo_on',))
        row = Hal.replay_connection_stop(trace + (('cancel', 'check_ldo_on'),))
        self.assertTrue(row['drained'])
        self.assertFalse(row['device_stop_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_connection_stop(('offline', 'connect'))

    def test_callback_withdrawal_still_needs_function_return(self):
        trace = (('queue', 'event'), ('load', 'event'), 'offline', 'stop_connect', 'stop', 'detach')
        self.assertFalse(Hal.replay_connection_stop(trace)['drained'])
        row = Hal.replay_connection_stop(trace + (('return', 'event'),))
        self.assertEqual((row['stale'], row['drained']), (1, True))

    def test_warm_rebuild_call_does_not_prove_clear_entry(self):
        snapshot = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        args = dict(epoch=2, cleared_until=0xf0e9d400, initialized=3, old_readers=0,
                    index=0, snapshots=(snapshot,)*3, cursor=0, length=8)
        trace = ('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild')
        for pc, epoch, ok in ((0xf0180274, 2, True), (0xf01802f4, 2, False),
                              (0xf0180274, 1, False), (0, 2, False)):
            row = Hal.replay_warm_target(trace, target=pc, observed_epoch=epoch, **args)
            self.assertEqual(row['restart_ready'], ok)
            self.assertEqual(bool(row['candidate_spans']), ok)
            self.assertFalse(row['warm_entry_verified'])

    def test_empty_wake_is_not_worker_exit(self):
        args = dict(workers=(1, 2))
        trace = (('wait', 1), ('wait', 2), 'stop', ('wake', 1), ('wait', 1))
        row = Hal.replay_usb_workers(trace, **args)
        self.assertEqual((row['drained'], row['empty_wakes'], row['waiting']), (True, 1, (1, 2)))
        self.assertFalse(row['handoff_ready'])
        with self.assertRaises(ValueError):
            Hal.replay_usb_workers(trace + (('exit', 1),), **args)
        trace += (('wake', 1), ('exit', 1), ('join', 1))
        self.assertFalse(Hal.replay_usb_workers(trace, **args)['handoff_ready'])
        row = Hal.replay_usb_workers(trace + (('wake', 2), ('exit', 2), ('join', 2)), **args)
        self.assertTrue(row['handoff_ready'])
        self.assertFalse(row['join_verified'] or row['release_allowed'])

    def test_woken_worker_must_finish_its_own_dependency(self):
        args = dict(workers=(1, 2))
        trace = (('wait', 2), ('add', 10), ('add', 11, 10), ('pop', 1, 10), 'stop')
        for event in (('exit', 1), ('finish', 2, 10), ('pop', 2, 11)):
            with self.assertRaises(ValueError):
                Hal.replay_usb_workers(trace + (event,), **args)
        trace += (('finish', 1, 10), ('wake', 2), ('pop', 2, 11))
        self.assertFalse(Hal.replay_usb_workers(trace, **args)['drained'])
        self.assertTrue(Hal.replay_usb_workers(trace + (('finish', 2, 11),), **args)['drained'])

    def test_input_protection_and_mirror_markers(self):
        from controller.recovery import board_sense_names
        names = (b'vbus-safety-cut', b'oc_pin_usbin', b'wired-oc-warn', b'usb-in-oc-raw',
                 b'ibus-sense-amp', b'iin-imon-ratio', b'mirror_gain_ibus')
        self.assertEqual(board_sense_names(b'\0'.join(names)), set(names))

    def test_unsubscribe_does_not_balance_the_inline_lookup(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(1, 1), registered=(1, 1))
        topic = (30, 2)
        trace = (('lookup', 'vooc'), ('inline', 'vooc', topic), ('subscribe', 'vooc', topic),
                 ('return', 'vooc'), 'stop', 'cancel', 'sync')
        unsub = (('unsubscribe', 'vooc', topic),)
        put = (('drop_count', 'vooc', topic), ('put_device', 'vooc', topic))
        for first, last in ((unsub, put), (put, unsub)):
            row = Hal.replay_lookup_release(trace + first, **args)
            self.assertFalse(row['unbind_ready'])
            self.assertEqual(row['held_topics'] + row['held_subscriptions'], ('vooc',))
            self.assertTrue(Hal.replay_lookup_release(trace + first + last, **args)['unbind_ready'])
        with self.assertRaises(ValueError):
            Hal.replay_lookup_release(trace + unsub + unsub, **args)

    def test_private_topic_transfer_requires_matching_return(self):
        owner = (0x700, 6)
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(5, 1), registered=(5, 1))
        trace = (('lookup', 'common'), ('inline', 'common', owner), ('return', 'common'),
                 ('forward', 'common', owner), 'stop', 'cancel', 'sync')
        pending = Hal.replay_lookup_release(trace, **args)
        self.assertEqual(pending['forwarded_topics'], ('common',))
        self.assertFalse(pending['unbind_ready'])
        for bad in (('drop_count', 'common', owner), ('indirect_put', 'vooc', owner),
                    ('indirect_put', 'common', (0x700, 7))):
            with self.assertRaises(ValueError):
                Hal.replay_lookup_release(trace + (bad,), **args)
        row = Hal.replay_lookup_release(trace + (('indirect_put', 'common', owner),), **args)
        self.assertTrue(row['unbind_ready'])
        self.assertFalse(row['device_put_verified'])

    def test_config_object_and_first_page_metadata(self):
        import struct
        elf = bytearray(128)
        elf[:7] = b'\x7fELF\x01\x01\x01'
        struct.pack_into('<H', elf, 16, 2)
        struct.pack_into('<II', elf, 24, 0x1000, 52)
        struct.pack_into('<HHH', elf, 40, 52, 32, 1)
        args = dict(config_objects=((42, 2),)*4, samples=(128,)*4, fd=7, success=True,
                    value=0x1000, stack72=0x1000, source=0, target=1, same_object=False,
                    copy_ok=True, record=bytes(16) + (0x1000).to_bytes(4, 'little') + bytes(44))
        def route(**updates):
            return Hal.replay_launch_image(bytes(elf), **dict(args, **updates))
        self.assertEqual(route()['candidate_elr'], 0x1000)
        context = dict(args, image=bytes(elf))
        del context['fd']
        self.assertEqual(Hal.replay_descriptor_route(7, 8, ((7, 4096),), **context)['candidate_elr'], 0x1000)
        self.assertIsNone(route(config_objects=((42, 2),)*3 + ((42, 3),))['candidate_elr'])
        struct.pack_into('<I', elf, 24, 0x2000)
        self.assertIsNone(route()['candidate_elr'])
        struct.pack_into('<II', elf, 52, 2, 88)
        struct.pack_into('<I', elf, 68, 16)
        struct.pack_into('<I', elf, 88, 1)
        self.assertEqual(route()['provider'], 'loader')
        struct.pack_into('<I', elf, 68, 48)
        with self.assertRaises(ValueError):
            route()
        struct.pack_into('<I', elf, 28, 4080)
        elf.extend(bytes(4096))
        with self.assertRaises(ValueError):
            route()

    def test_client_mapping_requires_two_stable_lookups(self):
        records = ((101, 4, 12, 22), (102, 2, 11, 21))
        def route(method=40, group=12, after=records, before=records):
            return Hal.replay_client_mapping(method, 22, 99, 7, group=group,
                                             special=1, before=before, after=after)
        self.assertEqual(route()['stable_owner'], (101, 4))
        self.assertTrue(route(39, None)['same_client'])
        self.assertFalse(route(group=11)['same_client'])
        self.assertEqual(route(group=1)['mapped'], 3)
        for row in (route(group=-1), route(group=1), route(after=((101, 5, 12, 22),)),
                    route(before=records*2, after=records*2), route(after=records[1:])):
            self.assertIsNone(row['stable_owner'])
            self.assertFalse(row['request_identity_verified'])

    def test_allocator_waits_for_recycler_cleanup_under_same_lock(self):
        args = dict(status=-13, flags=4, refs=1, identity=41, observed=169,
                    allocator_lock=0xfe011164, recycler_lock=0xfe011164)
        end = ('publish', 'cleanup', 'unlock', 'allocate')
        self.assertTrue(Hal.replay_free_list(('revoke',) + end, **args)['reuse_ready'])
        for tail in (('publish', 'unlock', 'cleanup', 'allocate'),
                     ('publish', 'allocate', 'cleanup', 'unlock')):
            self.assertFalse(Hal.replay_free_list(('revoke',) + tail, **args)['reuse_ready'])
        self.assertFalse(Hal.replay_free_list(('revoke',) + end,
                         **dict(args, allocator_lock=0xfe011168))['reuse_ready'])
        trace = (('get', 41, 1), 'revoke') + end + (('put', 41, 1),)
        row = Hal.replay_free_list(trace, **args)
        self.assertTrue(row['cleanup_protected'])
        self.assertFalse(row['reuse_ready'])

    def test_retry_exit_needs_stable_gpio_and_complete_withdrawal(self):
        events = ('connect', 'stop_connect', 'offline', 'connect_return', 'stop', 'detach')
        def sample(values, pair=(0, 0)):
            return Hal.replay_connection_samples(False, values, registration=pair, events=events)
        self.assertFalse(sample(((1, 1), (1, 0)))['drained'])
        self.assertTrue(sample(((0, 1), (0, 1)))['drained'])
        for pair in ((1, 0), (0, 2), (1, 2)):
            self.assertFalse(sample(((1, 0),), pair)['drained'])
        self.assertFalse(sample(((1, -5), (0, 1)))['drained'])
        with self.assertRaises(ValueError):
            sample(((1, 0), (1, 1)))

    def test_root_entry_and_call_must_share_translation(self):
        snapshot = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        args = dict(epoch=2, observed_epoch=2, cleared_until=0xf0e9d400, initialized=3,
                    old_readers=0, index=0, snapshots=(snapshot,)*3, cursor=0, length=8)
        trace = ('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild')
        for base, target, ok in ((0xf0100000, 0xf0180274, True), (0x9e400000, 0x9e480274, True),
                                 (0x9e400000, 0xf0180274, False), (0xf0100000, 0xf01802f4, False)):
            row = Hal.replay_root_restart(trace, root_entry=base+8, call_pc=base+0x60,
                                          target=target, **args)
            self.assertEqual(row['consistent_mapping'], ok)
            self.assertEqual(row['restart_ready'], ok and base == 0xf0100000)
            if base != 0xf0100000:
                self.assertEqual(row['candidate_spans'], ())
            self.assertFalse(row['warm_entry_verified'] or row['relocation_verified'])

    def test_listener_destruction_does_not_retire_borrowed_worker_state(self):
        capture = (11, 0x11f0, 0x1068)
        args = dict(workers=(11,), frame=0x12e0, stack=0x1000, captures=(capture,))
        trace = (('wait', 11), 'stop', 'destroy_listener')
        self.assertFalse(Hal.replay_usb_owner(trace, **args)['owner_retirable'])
        trace += (('wake', 11), ('exit', 11), ('join', 11))
        self.assertTrue(Hal.replay_usb_owner(trace, **args)['owner_retirable'])
        for captures in ((), (capture, capture), ((11, 0x11f8, 0x1068),), ((11, 0x11f0, 0x1060),)):
            row = Hal.replay_usb_owner(trace, **dict(args, captures=captures))
            self.assertFalse(row['owner_retirable'] or row['handoff_ready'])

    def test_input_alarm_and_gain_names(self):
        from controller.recovery import board_sense_names
        names = (b'usbin-oc-alarm', b'oc_out_vbus', b'ibus-cs-gain', b'sense-factor-iin',
                 b'oc_event_usb_in', b'wired-current-trip')
        self.assertEqual(board_sense_names(b'\0'.join(names)), set(names))

    def test_cross_module_reload_cannot_return_previous_lease(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(5, 1), registered=(5, 1))
        route = ((10, 1), (11, 2))
        ref = ('common', (21, 1))
        trace = (('lookup', 'common'), ('inline', *ref), ('return', 'common'),
                 ('forward', *ref, route), 'stop', 'cancel', 'sync')
        for bad in ((), (route[::-1],), (((10, 1), (11, 3)),)):
            with self.assertRaises(ValueError):
                Hal.replay_lookup_release(trace + (('indirect_put', *ref, *bad),), **args)
        end = trace + (('indirect_put', *ref, route),)
        self.assertTrue(Hal.replay_lookup_release(end, **args)['unbind_ready'])

    def test_second_open_does_not_rescue_mapping(self):
        for fd in (-1, 0):
            self.assertTrue(Hal.replay_descriptor_route(fd, 9, ())['method12'])
        for maps in (((7, -1),), ((7, 4096), (7, -1))):
            row = Hal.replay_descriptor_route(7, 9, maps)
            self.assertFalse(row['method12'])
            self.assertEqual(row['close_candidate'], 7)
            self.assertIsNone(row['candidate_elr'])
        for maps in (((9, 4096),), ((7, -1), (7, 4096))):
            with self.assertRaises(ValueError):
                Hal.replay_descriptor_route(7, 9, maps)

    def test_trap_lookup_and_glink_need_live_pin(self):
        record = (512, 1, 129, 1, 22, 4096)
        def read(after=record, handle=129, same=False, permitted=True, pinned=True):
            return Hal.replay_handle_read(handle, record, after, same_object=same,
                                          permitted=permitted, pinned=pinned)
        self.assertEqual(read()['operation10'], 22)
        self.assertEqual(read()['glink_link'], 4096)
        self.assertEqual(read(handle=1)['operation10'], -1)
        self.assertEqual(read(permitted=False)['operation10'], -13)
        self.assertEqual(read(same=True, permitted=False)['operation10'], 22)
        for row in (read(None), read(pinned=False), read((512, 2, *record[2:])),
                    read((*record[:3], 0, 22, 4096)), read((*record[:5], 8192))):
            self.assertIsNone(row['operation10'])
            self.assertIsNone(row['glink_link'])

    def test_rx_clear_requires_same_live_child_and_real_gpio(self):
        events = ('connect', 'stop_connect', 'offline', 'connect_return', 'stop', 'detach')
        args = dict(selected=(1, 2), invoked=(1, 2), online=True, override=False,
                    pin=511, raw=0, registration=(0, 0), initial=False, events=events,
                    tables=((512, 1, True),)*3)
        self.assertTrue(Hal.replay_rx_withdrawal(**args)['drained'])
        for change in (dict(tables=None), dict(tables=((512, 1, False),)*3),
                       dict(tables=((512, 1, True), (512, 2, True), (512, 1, True))),
                       dict(pin=None), dict(pin=512), dict(pin=-1), dict(invoked=(1, 3)), dict(online=False),
                       dict(override=True), dict(raw=-5, initial=True)):
            self.assertFalse(Hal.replay_rx_withdrawal(**dict(args, **change))['drained'])

    def test_usb_cancel_is_neither_exit_nor_tls_cleanup(self):
        args = dict(workers=(11,), frame=0x12e0, stack=0x1000, captures=((11, 0x11f0, 0x1068),))
        start = (('tls_set', 11), ('wait', 11), 'stop', ('cancel_request', 11))
        end = (('wake', 11), ('exit', 11), ('tls_destroy', 11), ('join', 11))
        self.assertTrue(Hal.replay_usb_tls(start + end, **args)['owner_retirable'])
        for trace in (start, start + end[:2] + end[-1:],
                      (('tls_fail', 11),) + start[1:] + end[:2] + end[-1:]):
            self.assertFalse(Hal.replay_usb_tls(trace, **args)['owner_retirable'])
        with self.assertRaises(ValueError):
            Hal.replay_usb_tls(start + end[2:], **args)

    def test_tls_cleanup_is_per_worker(self):
        args = dict(workers=(11, 12), frame=0x12e0, stack=0x1000,
                    captures=((11, 0x11f0, 0x1068), (12, 0x11f0, 0x1068)))
        start = (('tls_set', 11), ('tls_set', 12), 'stop', ('exit', 12), ('exit', 11))
        end = (('tls_destroy', 11), ('join', 11), ('join', 12))
        self.assertEqual(Hal.replay_usb_tls(start + end, **args)['tls_pending'], (12,))
        complete = start + (('tls_destroy', 12),) + end
        self.assertTrue(Hal.replay_usb_tls(complete, **args)['owner_retirable'])
        with self.assertRaises(ValueError):
            Hal.replay_usb_tls((('wait', 11),) + complete, **args)

    def test_mms_unsubscribe_does_not_retire_private_reader(self):
        args = dict(common=('detach', 'grace'), vooc=('detach', 'grace'),
                    allocation=(5, 1), registered=(5, 1))
        for name in ('common', 'vooc'):
            ref = (name, (21, 1))
            for arm in ('notify_up', 'notify_down'):
                trace = (('lookup', name), ('inline', *ref), ('subscribe', *ref),
                         ('return', name), (arm, *ref), ('unsubscribe', *ref),
                         'stop', 'cancel', 'sync')
                self.assertEqual(Hal.replay_lookup_release(trace, **args)['active_readers'], (name,))
                release = (('drop_count', *ref), ('put_device', *ref))
                with self.assertRaises(ValueError):
                    Hal.replay_lookup_release(trace + release, **args)
                done = trace + (('notify_return', *ref),) + release
                self.assertTrue(Hal.replay_lookup_release(done, **args)['unbind_ready'])

    def test_method151_first_absolute_and_last_joined_result(self):
        records = ((b'/', 512, 1, 9), (b'/dev', 1024, 2, -1))
        direct = Hal.replay_file_provider(b'/dev/a', b'/dev/', records)
        self.assertEqual((direct['calls'], direct['result']), (((512, 1),), 9))
        self.assertIsNone(direct['candidate_owner'])
        joined = Hal.replay_file_provider(b'a', b'/dev/', records)
        self.assertEqual(joined['calls'], ((512, 1), (1024, 2)))
        self.assertEqual(joined['result'], -1)
        for length, copied, result in ((510, True, 9), (511, True, -1), (510, False, -1)):
            row = Hal.replay_file_provider(b'x'*length, b'/', records[:1], copied=copied)
            self.assertEqual(row['result'], result)
        with self.assertRaises(ValueError):
            Hal.replay_file_provider(b'x\0y', b'/', records)

    def test_method3_errors_do_not_change_map_failure(self):
        def run(closes, secondary=10):
            return Hal.replay_failed_maps(7, secondary, ((7, -1),), closes)
        self.assertTrue(run(((7, 0),), -1)['cleanup_confirmed'])
        self.assertFalse(run(((7, 0), (7, 0)), 7)['cleanup_confirmed'])
        for calls, pending in (((), (7, 10)), (((7, -1), (10, 0)), (7,)), (((7, 0),), (10,))):
            row = run(calls)
            self.assertEqual(row['pending_closes'], pending)
            self.assertEqual(row['launch_status'], -12)
            self.assertFalse(row['cleanup_confirmed'])
        with self.assertRaises(ValueError):
            run(((10, 0),))

    def test_operation10_mask_is_distinct_from_thread_mask(self):
        obj = (512, 4, 129, 1, 23, 99)
        def read(history, pins=(True,)*3, masks=(0x68,)*3):
            return Hal.replay_reader_profile(129, obj, obj, profiles=history, pin_window=pins,
                                             mask_reads=masks)
        profile = (4, 3, 2)
        self.assertEqual(read((profile,)*3)['operation10'], 23)
        self.assertEqual(read(((4, 4, 2),)*3)['operation10'], -13)
        for row in (read((profile,)*3, (False, False, True)),
                    read((profile,)*3, masks=(0x68, 0x60, 0x68)),
                    read((profile,)*3, masks=(0x7f,)*3),
                    read((profile, (4, 3, 3), profile))):
            self.assertIsNone(row['operation10'])
            self.assertFalse(row['attachment_ready'])

    def test_warm_pages_must_cover_clear_across_same_epoch(self):
        snapshot = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        page = (0xf03b3000, 0x9e6b3000, 0xaeb, 2)
        def run(pages, entry=0xf0100008):
            return Hal.replay_root_pages(('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild'),
                pages=pages, indirect_entry=entry, root_entry=0xf0100008, call_pc=0xf0100060,
                target=0xf0180274, epoch=2, observed_epoch=2, cleared_until=0xf0e9d400,
                initialized=3, old_readers=0, index=0, snapshots=(snapshot,)*3, cursor=0, length=8)
        self.assertTrue(run((page,))['restart_ready'])
        first = (page[0], page[1], 0x100, 2)
        second = (page[0]+0x100000, page[1]+0x100000, 0x9eb, 2)
        self.assertTrue(run((first, second))['restart_ready'])
        for row in (run((first, first, second)), run(((*page[:2], 0xff, 2), second)),
                    run(()), run((page,), 0xfe101aa0), run(((*page[:3], 1),)),
                    run(((*page[:2], 0xaea, 2),)), run(((page[0], page[1]+4096, 0xaeb, 2),))):
            self.assertFalse(row['restart_ready'])
            self.assertEqual(row['candidate_spans'], ())

    def test_usb_failed_tls_does_not_own_a_destructor(self):
        args = dict(workers=(11,), frame=0x12e0, stack=0x1000, captures=((11, 0x11f0, 0x1068),),
                    allocations=((11, 2, 64, 72),))
        def run(*cleanup, setup='tls_fail'):
            events = ((setup, 11), 'stop', ('exit', 11), *cleanup, ('join', 11))
            return Hal.replay_usb_allocations(events, **args)
        capture = ('capture_free', 11, 2, 72)
        release = ('tls_free', 11, 2, 64)
        self.assertEqual(run(capture)['outstanding'], ((11, 'tls'),))
        recovered = run(capture, ('fallback_free', 11, 2, 64))
        self.assertTrue(recovered['storage_released'])
        self.assertFalse(recovered['handoff_ready'])
        self.assertTrue(run(('tls_destroy', 11), release, capture, setup='tls_set')['handoff_ready'])
        for event in (release, ('fallback_free', 11, 3, 64), capture):
            with self.assertRaises(ValueError):
                run(capture, event)
        with self.assertRaises(ValueError):
            run(release, setup='tls_set')

    def test_extra_ocp_and_shunt_markers(self):
        from controller.recovery import board_sense_names
        markers = (b'usb-in-oc-status', b'vbus-oc-notify', b'ibus-isns-scale', b'iin-cs-trim')
        self.assertEqual(board_sense_names(b'\0'.join(markers)), set(markers))

    def test_dual_item_refresh_cannot_be_inferred_from_cache_success(self):
        def read(topic='common', item=16, **updates):
            args = dict(initial=True, mode=0, override=False, slots=(), status=None, written=False)
            return Hal.replay_dual_item(topic, item, **dict(args, **updates))
        for name, item, slot in (('common', 16, 0x1e934), ('vooc', 1, 0x38628), ('vooc', 3, 0x38820)):
            good = dict(mode=int(name == 'vooc'), slots=(slot, slot), status=0, written=True)
            self.assertTrue(read(name, item, **good)['usable_sample'])
            for change in (dict(slots=(slot, slot+4)), dict(status=-5), dict(written=False)):
                self.assertFalse(read(name, item, **dict(good, **change))['usable_sample'])
            self.assertEqual(read(name, item, override=True)['cache_offset'], 120)
            self.assertFalse(read(name, item, initial=False)['update_requested'])
        self.assertFalse(read('vooc', 3)['usable_sample'])
        with self.assertRaises(ValueError):
            read(override=True, slots=(1, 1), status=0)

    def test_mms_failed_and_late_publication_are_not_fresh(self):
        def update(g, value=9, status=0, written=True):
            return (('begin', g), ('finish', g, (0x1e934,)*2, status, written, value))
        def read(g):
            return (('publish', g), ('read', g))
        trace = update(1) + update(2, 4) + read(2) + read(1)
        row = Hal.replay_item_publication('common', 16, trace)
        self.assertEqual(row['reads'], ((2, 2, 4, True), (1, 1, 9, False)))
        for written in (True, False):
            row = Hal.replay_item_publication('common', 16, update(1, 3, -5, written) + read(1))
            self.assertEqual(row['reads'], ((1, 1, 3 if written else 0, False),))
        for trace in (read(1), (('begin', 1), ('begin', 2)), update(1) + read(1)*2):
            with self.assertRaises(ValueError):
                Hal.replay_item_publication('common', 16, trace)

    def test_method150_prepends_only_published_nodes(self):
        sim = (b'/sim/', 1, 0, 6)
        ram = (b'/ramfs/', 2, 0, 7)
        row = Hal.replay_registered_file(b'/ramfs/app', registrations=(sim, ram))
        self.assertEqual(row['candidate_owner'], (0x8198c, 2))
        self.assertEqual(Hal.replay_registered_file(b'/sim/a', registrations=(sim,))['result'], 6)
        duplicate = Hal.replay_registered_file(b'/sim/x', registrations=(sim, (b'/sim/', 3, 0, 8)))
        self.assertEqual(duplicate['result'], 8)
        self.assertIsNone(duplicate['candidate_owner'])
        missing = Hal.replay_registered_file(b'/sim/x', registrations=((b'/sim/', 1, -1, None),))
        self.assertEqual(missing['calls'], ())

    def test_file_release_needs_last_put_and_matching_backing(self):
        for name, callback in ((b'/sim/', 0x81618), (b'/ramfs/', 0x81930)):
            def run(release, tag=0x510000):
                return Hal.replay_wrapper_close(name, 11, wrapper=(128, 2, 8),
                    slots=((128, tag),)*2, release=release)
            good = (128, 2, callback, 8, 0, True)
            self.assertTrue(run(good)['release_matched'])
            self.assertFalse(run(good)['remote_release_verified'])
            for tag in (0x510001, 0x51fffe, 0x51ffff):
                self.assertFalse(run(good, tag)['release_matched'])
            for bad in (None, (128, 3, *good[2:]), (*good[:3], 9, 0, True),
                        (*good[:4], -1, True), (*good[:5], False)):
                self.assertFalse(run(bad)['release_matched'])

    def test_attach_gate_precedes_lookup_pin(self):
        args = dict(handle=4, stored=4, last_index=5, active=True, owner=11,
                    old_parent=11, new_parent=11, previous_byte=1, source_byte=2,
                    caller_profiles=(4,)*3, caller_flags=4, pins=(True,)*3)
        for profile in range(7):
            result = Hal.replay_attach_window(**dict(args, caller_profiles=(profile,)*3))
            self.assertEqual(result['attached'], profile in (4, 1, 0))
        for change in (dict(caller_flags=0), dict(caller_profiles=(2, 1, 0)),
                       dict(pins=(False, True, True)), dict(pins=(True, False, True))):
            row = Hal.replay_attach_window(**dict(args, **change))
            self.assertFalse(row['attached'])
            self.assertEqual(row['inherited'], 1)

    def test_rx_reverse_clear_cannot_drain_a_borrowed_child(self):
        tail = (('zero', 2), ('zero', 1), ('zero', 0), 'free')
        self.assertTrue(Hal.replay_rx_rollback(2, tail)['drained'])
        borrow = (('borrow', 1),)
        released = (('return', 1),)
        for trace in (borrow + tail + released, borrow + tail[:2] + released + tail[2:]):
            row = Hal.replay_rx_rollback(2, trace)
            self.assertTrue(row['overlap'])
            self.assertFalse(row['retry_safe'] or row['drained'])
        for bad in (tail[1:], tail[:2] + ('free',), tail + borrow):
            with self.assertRaises(ValueError):
                Hal.replay_rx_rollback(2, bad)

    def test_restore_rejects_old_last_slot_or_wrong_base(self):
        trace = ('stop', 'drain', 'clear_entry', 'clear_done', 'rebuild')
        sample = (0xf04b1b70, 0xf04b1dc0, 1024, 2)
        base = 0xfe1251a0
        data = bytes(range(256))*8
        args = dict(pages=((0xf03b3000, 0x9e6b3000, 0xaeb, 2),), indirect_entry=0xf0100008,
                    root_entry=0xf0100008, call_pc=0xf0100060, target=0xf0180274,
                    epoch=2, observed_epoch=2, cleared_until=0xf0e9d400, initialized=3,
                    old_readers=0, index=0, snapshots=(sample,)*3, cursor=0, length=8,
                    read_site=0x2f34, readback=(255, 2, data[-8:]),
                    last_steps=('clear255', 'isync', 'load255', 'apply255', 'readback255'),
                    saved=(base, 2, data), restored=(base, 2, data[:-8]), last=(base+2040, 2, data[-8:]))
        self.assertTrue(Hal.replay_translation_restore(trace, **args)['restart_ready'])
        def check_flag(**change):
            flags = dict(written=(2, 1), sampled=(2, 1), reset=(2, 0), snapshot_clear=5,
                         selector=0, r0=0, mode=1, mode5_enabled=True, blocked=False)
            if 'aliases' in change:
                return Hal.replay_snapshot_aliases(trace, **args, **dict(flags, **change))['restart_ready']
            return Hal.replay_snapshot_flag(trace, **args, **dict(flags, **change))['restart_ready']
        self.assertTrue(check_flag(aliases=((0, 2, 1),)*3))
        for bad in ((4, 2, 1), (0, 1, 1), (0, 2, 2)):
            for i in range(3):
                self.assertFalse(check_flag(aliases=((0, 2, 1),)*i + (bad,) + ((0, 2, 1),)*(2-i)))
        for mode, flag in ((1, 1), (4, 2), (5, 3)):
            self.assertTrue(check_flag(mode=mode, written=(2, flag), sampled=(2, flag)))
        self.assertFalse(check_flag(mode=5, written=(2, 3), sampled=(2, 3), mode5_enabled=False))
        for change in (dict(mode=2), dict(mode=4), dict(selector=1), dict(r0=1024), dict(blocked=True)):
            self.assertFalse(check_flag(**change))
        for change in (dict(written=(1, 1)), dict(sampled=(2, 0)), dict(reset=(2, 1)),
                       dict(snapshot_clear=None), dict(snapshot_clear=4)):
            self.assertFalse(check_flag(**change))
        for point in range(6):
            row = Hal.replay_translation_restore(trace, snapshot_clear=point, **args)
            self.assertEqual(row['restart_ready'], point == 5)
        with self.assertRaises(ValueError):
            Hal.replay_translation_restore(trace, snapshot_clear=6, **args)
        for pc in (0x1770, 0x17c8, 0x211c, 0x22d0, 0x23cc, 0x24ec, None):
            row = Hal.replay_translation_restore(trace, **dict(args, read_site=pc))
            self.assertFalse(row['last_confirmed'] or row['restart_ready'])
        for change in (dict(readback=None), dict(readback=(254, 2, data[-8:])),
                       dict(readback=(255, 1, data[-8:])), dict(readback=(255, 2, bytes(8))),
                       dict(last_steps=None), dict(last_steps=args['last_steps'][:-1]),
                       dict(last=(base+2040, 1, data[-8:])), dict(last=(base+2040, 2, bytes(8))),
                       dict(restored=(base+8, 2, data[:-8]))):
            row = Hal.replay_translation_restore(trace, **dict(args, **change))
            self.assertFalse(row['restart_ready'] or row['warm_entry_verified'])
            self.assertEqual(row['candidate_spans'], ())

    def test_create_failure_never_transfers_allocations_to_a_worker(self):
        tls, capture, vector = (32, 4, 8), (40, 4, 24), (64, 4, 32)
        for site, records in ((0x1352c0, (tls, capture)), (0x135370, (vector, tls, capture))):
            cleanup = (('capture', *capture), ('tls', *tls))
            row = Hal.replay_create_failure(site, 11, records, cleanup)
            self.assertFalse(row['worker_started'] or row['tls_installed'] or row['handoff_ready'])
            self.assertEqual(row['caller_reclaimed'], site == 0x1352c0)
            for bad in ((('tls', 32, 3, 8),), cleanup*2, (('tls', *capture),)):
                with self.assertRaises(ValueError):
                    Hal.replay_create_failure(site, 11, records, bad)
        with self.assertRaises(ValueError):
            Hal.replay_create_failure(0x1352c0, 0, (tls, capture), ())

    def test_wired_cutoff_and_gain_names_need_input_context(self):
        from controller.recovery import board_sense_names
        names = (b'vbus-oc-shutdown', b'usb_in_oc_cutoff', b'wired-isns-gain', b'ibus-imon-cal')
        self.assertEqual(board_sense_names(b'\0'.join(names)), set(names))

    def test_mms_delivery_checks_priority_and_original_generation(self):
        def notify(n, priority, queued=True):
            return (('begin', n), ('finish', n, (0x1e934,)*2, 0, True, 7),
                    ('publish', n), ('notify', n, True, False, True, queued, priority))
        def replay(events):
            return Hal.replay_item_notifications('common', 16, events)
        trace = notify(1, 3) + notify(2, 1) + notify(3, 1, False)
        self.assertEqual(replay(trace)['pending'], (2, 3, 1))
        self.assertFalse(replay(trace)['accepted'])
        delivered = trace + (('deliver', 2), ('deliver', 3), ('deliver', 1))
        self.assertEqual(replay(delivered)['accepted'], (3,))
        for bad in (trace + (('deliver', 3),), delivered + (('deliver', 3),)):
            with self.assertRaises(ValueError):
                replay(bad)
        for changed in (False, True):
            direct = notify(1, 1)[:-1] + (('notify', 1, changed, True, None, None, None),)
            self.assertEqual(replay(direct)['accepted'], (1,) if changed else ())

    def test_invalid_list_link_never_delivers_even_when_work_is_queued(self):
        for queued in (True, False):
            events = (('begin', 1), ('finish', 1, (0x1e934,)*2, 0, True, 8), ('publish', 1),
                      ('notify', 1, True, False, False, queued, 1))
            row = Hal.replay_item_notifications('common', 16, events)
            self.assertEqual(row['routes'], {1: 'unlinked'})
            self.assertEqual(row['pending'], ())
            with self.assertRaises(ValueError):
                Hal.replay_item_notifications('common', 16, events + (('deliver', 1),))

    def test_reentrant_item_update_supersedes_inflight_message(self):
        def update(n):
            return (('begin', n), ('finish', n, (0x1e934,)*2, 0, True, 8), ('publish', n))
        events = update(1) + (('notify', 1, True, False, True, True, 1), ('enter_reader', 1))
        self.assertEqual(Hal.replay_item_notifications('common', 16, events)['in_callback'], (1,))
        events += update(2) + (('notify', 2, True, True, None, None, None), ('leave_reader', 1))
        row = Hal.replay_item_notifications('common', 16, events)
        self.assertEqual(row['accepted'], (2,))
        self.assertEqual(row['reads'][-1], (1, 2, 8, False))

    def test_prior_thread_requires_join_after_create_exception(self):
        tls, capture = (32, 4, 8), (40, 4, 24)
        def run(events):
            return Hal.replay_worker_exception(0x1352c0, 11, (tls, capture),
                (('destroy_tls', *tls), ('tls', *tls), ('capture', *capture)),
                workers=(1,), shutdown=events)
        trace = ('stop', ('exit', 1))
        for events in ((), ('stop',), trace):
            row = run(events)
            self.assertTrue(row['terminate_on_destruction'])
            self.assertFalse(row['resources_drained'] or row['termination_observed'])
        row = run(trace + (('join', 1),))
        self.assertTrue(row['resources_drained'])
        self.assertFalse(row['handoff_ready'])

    def test_rx_online_publication_and_requeue_are_independent(self):
        parent = (32, 2)
        args = dict(old=(32, 1), revoked=True, count=2, replacement=parent, online=False,
                    children=((parent, 0, 0), (parent, 1, 0)), budget=1, result=0,
                    queued=None, observed_online=True)
        def run(**changes):
            return Hal.replay_rx_init_work(0, (('zero', 0), 'free'), **dict(args, **changes))
        self.assertTrue(run()['online_consistent'])
        for change in (dict(observed_online=False), dict(children=((parent, 0, 0),)),
                       dict(children=(((32, 1), 0, 0), (parent, 1, 0))), dict(revoked=False)):
            self.assertFalse(run(**change)['online_consistent'])
        for ok in (True, False):
            row = run(result=-11, children=((parent, 0, -11),), queued=ok)
            self.assertTrue(row['retry_requested'])
            self.assertEqual(row['retry_queued'], ok)
            self.assertEqual(row['remaining'], 0)
            self.assertFalse(row['online_consistent'])
        self.assertFalse(run(result=-11, budget=0)['retry_requested'])
        with self.assertRaises(ValueError):
            run(result=-5, queued=True)

    def test_cached_message_must_outlive_captured_pointer(self):
        def run(*events):
            return Hal.replay_string_borrow((10, 1), previous_slot=True, events=events)
        clear = (('clear', 96), ('clear', 104))
        self.assertTrue(run(('read', 96), 'copy', *clear, 'release')['retired'])
        self.assertEqual(run(('clear', 96), 'release')['stale_slots'], (104,))
        self.assertTrue(run(('read', 104), *clear, 'release', 'copy')['stale_copy'])
        reused = run(('read', 96), 'release', ('replace', 96, (10, 2)), ('clear', 104), 'copy')
        self.assertFalse(reused['retired'])
        self.assertTrue(reused['stale_copy'])
        with self.assertRaises(ValueError):
            run('release', 'release')

    def test_tracker_retries_do_not_acknowledge_userspace(self):
        request = (7, 9)
        def run(events, completion=None, wait=0, queued=True):
            return Hal.replay_track_upload(request, initial_queue=queued, attempts=events,
                                           completion=completion, wait=wait)
        fail, success = (-5, True), (0, None)
        self.assertEqual(run((fail,))['retry_delay_ticks'], 125)
        self.assertFalse(run(((-5, False),))['queued'])
        self.assertFalse(run((fail,)*3+((-5, None),))['complete_called'])
        self.assertFalse(run((success,), (7, 8), 1)['completion_matches'])
        self.assertFalse(run((success,), request)['completion_matches'])
        row = run((fail,)*3+(success,), request, 1)
        self.assertTrue(row['completion_matches'])
        self.assertFalse(row['user_ack_verified'])
        for bad in ((success, fail), (fail,)*4, ((-5, False), success)):
            with self.assertRaises(ValueError):
                run(bad)
        with self.assertRaises(ValueError):
            run((success,), queued=False)

    def test_platform_proxy_and_stale_word(self):
        def run(attach, method, output):
            return Hal.replay_platform_output(attach=attach, cached=not attach, method=method,
                    output=output, prior=31)
        self.assertEqual(run((-82, 0), 0, 11)['proxy_method'], 137)
        self.assertEqual(run((-82, -1), None, None)['platform'], 0)
        self.assertTrue(run((), 0, 11)['output_candidate'])
        stale = run((0,), -22, None)
        self.assertEqual(stale['platform'], 31)
        self.assertFalse(stale['output_candidate'])
        with self.assertRaises(ValueError):
            run((-82,), 0, 11)

    def test_directory_publication_is_separate_from_platform_payload(self):
        def publish(table, skip=(False, False)):
            return Hal.replay_dal_registration(skipped=skip, table=table, previous_payload=5, current_payload=5)
        group = 0xf03d57e0
        row = publish((group,)+(0,)*31)
        self.assertEqual((row['publications'], row['inserted'], row['first_group']), (2, 1, 0))
        self.assertTrue(row['duplicate'])
        self.assertFalse(row['payload_changed'] or row['platform_writer_verified'])
        self.assertIsNone(publish((1,)*32)['inserted'])
        self.assertIsNone(publish((0,)*32, (True, True))['first_group'])

    def test_spmi_alias_with_different_window_stride(self):
        def window(owner, other, read):
            return Hal.replay_spmi_alias(base=0, owner=owner, channel=128, other_owner=owner,
                                         other_channel=other, other_read=read)
        self.assertTrue(window(1, 128, True)['alias'])
        self.assertFalse(window(1, 129, True)['alias'])
        self.assertFalse(window(1, 1, False)['alias'])
        # Arithmetic collision only. No evidence that device 7 uses owner 24.
        self.assertTrue(window(24, 1, False)['alias'])
        self.assertFalse(window(24, 1, False)['live_mapping_verified'])
        with self.assertRaises(ValueError):
            window(0, 1024, True)

    def test_smb_release_and_reacquire_are_distinct(self):
        def handoff(releasing, observed):
            return Hal.replay_smb_transfer(owner=(7, 1), releasing=releasing, waiters=2,
                                            contender=(8, 1), observed_owner=observed)
        self.assertEqual(handoff((7, 2), None)['error_trap'], 39)
        row = handoff((7, 1), (9, 1))
        self.assertTrue(row['wake_one'])
        self.assertFalse(row['contender_observed'] or row['drained_verified'])
        self.assertTrue(handoff((7, 1), (8, 1))['contender_observed'])

    def test_alternate_empty_slot_returns_zero_and_rescales_old_word(self):
        for op, slot in ((2, 156), (3, 160)):
            row = Hal.replay_smb_alternate(slot_present=False, operation=op, matched=True,
                    in_flight=False, allocated=(1, 1), sent=(1, 1), dispatched=(1, 1),
                    previous=19, written=None, status=0)
            self.assertEqual((row['slot'], row['reply_word']), (slot, 19000))
            self.assertFalse(row['candidate'] or row['input_current_verified'])

    def test_glink_copy_length_and_locked_recheck(self):
        tag = 0x6e496c47
        def run(count=36, after=tag, remote=2, lower=0):
            return Hal.replay_glink_submit(copied_bytes=count, magic=(tag, after), transport=2,
                    local=3, remote=remote, lower=lower, copy_result=0, source=(1, 1),
                    copied=(1, 1), allocation=(2, 1), callback=(2, (2, 1)))
        self.assertTrue(run()['completion_candidate'])
        self.assertFalse(run(count=35)['completion_candidate'])
        for row in (run(after=0, lower=None), run(remote=0, lower=None)):
            self.assertTrue(row['inline_free'] and row['unexpected_callback'])
            self.assertFalse(row['reference_taken'])
            self.assertEqual(row['tx_status'], -6)
        with self.assertRaises(ValueError):
            run(remote=1)

    def test_tracker_field_lock_after_unpublication_does_not_drain_work(self):
        for site in (0x1a0930, 0x1a161c, 0x1a1d9c, 0x1a2740):
            row = Hal.replay_tracker_work(site=site, captured=(9, 1), current=None, completed=False,
                    monitor_slot=None, owner=(9, 2), readers=0, joined=True, drained=True, monitor_detached=True)
            self.assertTrue(row['pending_access'])
            self.assertEqual(row['field_lock'], site == 0x1a1d9c)
            self.assertFalse(row['retirement_candidate'])

    def test_resolver_input_requires_matching_dispatch_layout(self):
        for extended, scalar in ((False, 0x20200), (True, 0x2020200)):
            def route(value):
                return Hal.replay_resolver_route(extended=extended, scalar=value, sizes=bytes([2])+bytes(7),
                                                 name=b'a\0', capacity=0)
            self.assertTrue(route(scalar)['span_valid'])
            self.assertEqual(route(scalar)['service'], 'remotectl1' if extended else 'remotectl')
            for wrong in (scalar ^ 0x2000000, scalar | 1, scalar ^ 0x100):
                with self.assertRaises(ValueError):
                    route(wrong)

    def test_irq_threshold_and_masked_second_timer_list(self):
        def run(second, masked, tick=49):
            return Hal.replay_timer_irq(tick=tick, secondary=second, masked=masked, first='timeout',
                    deadline=50, current=(1, 1), timer=(1, 1), address=8, ssr=0, expected=1,
                    loaded=1, arrivals=(((1, 1), 1), ((2, 1), 2)), wake=(2, 1))
        self.assertEqual(run(False, True)['timeout_status'], 47)
        self.assertEqual(run(True, False)['woken'], (2, 1))
        self.assertIsNone(run(True, True)['timeout_status'])
        self.assertEqual(run(False, False, 2**64-1)['limit'], 0)

    def test_heap_first_aligns_to_16_then_l2_to_64(self):
        def lock(length):
            return Hal.replay_l2_heap(raw=0x100001, length=length, cached=0, end=0,
                    size=64, release=64, lock_status=0, unlock_status=0)
        row = lock(127)
        self.assertEqual((row['heap_base'], row['initial_end']), (0x100010, 0x100040))
        self.assertTrue(row['paired'])
        self.assertFalse(lock(126)['paired'])

    def test_dal_marker_preserves_unverified_payload(self):
        def view(marker):
            data = (32).to_bytes(4, 'little')+marker+bytes(4081)
            return Hal.replay_dal_bootstrap(directory=data, locked=(16, 1), reloaded=(16, 2))
        self.assertEqual(view(b'dalspinlocX')['clear_span'], (16, 4096))
        old = view(b'dalspinlock')
        self.assertIsNone(old['clear_span'])
        self.assertFalse(old['same_directory'] or old['platform_verified'])

    def test_smb_signal_does_not_confirm_drain(self):
        def wait(status, signal):
            return Hal.replay_smb_wait(register_status=-1, arm_status=0, wait_status=status, signal=signal)
        self.assertFalse(wait(37, None)['signal_helper'])
        self.assertFalse(wait(0, 2)['signal_helper'])
        self.assertTrue(wait(0, 1)['signal_helper'])
        self.assertFalse(wait(0, 1)['drain_verified'])
        with self.assertRaises(ValueError):
            wait(37, 1)

    def test_profile_zero_is_not_a_missing_property(self):
        def load(status=0, option=0, epoch=1):
            return Hal.replay_fcc_profile(published=(32, 1), parsed=(32, 1), consumed=(32, epoch),
                    lookup_status=status, option=option, read_status=0, sample=4)
        self.assertEqual(load()['candidate'], 50)
        self.assertTrue(load()['profile_matches'])
        self.assertFalse(load(option=3)['profile_matches'])
        for row in (load(None), load(512), load(epoch=2)):
            self.assertIsNone(row['candidate'])
            self.assertFalse(row['live_selection_verified'])
        with self.assertRaises(ValueError):
            load(option=None)

    def test_identity_reads_leave_bus_and_sid_distinct(self):
        def observe(revision, subtype, bus=0):
            return Hal.replay_device7_identity_bytes(descriptor=bytes((0, bus, 0, 0, 0, 7))+bytes(15),
                    reads=(revision, subtype))
        for subtype in (50, 71):
            self.assertTrue(observe(1, subtype)['route_candidate'])
            self.assertEqual(observe(1, subtype, 2)['bus'], 2)
            self.assertFalse(observe(1, subtype, 2)['route_candidate'])
        for values in ((None, 71), (1, None), (1, 7)):
            self.assertFalse(observe(*values)['route_candidate'])

    def test_cancel_after_address_reuse_checks_both_branches(self):
        old, new, other = (8, 1), (8, 2), (12, 1)
        def cancel(active, queue, wait=37, same=True):
            return Hal.replay_slot_cancel(active=active, queue=queue, request=old,
                    wait_status=wait, same_context=same)
        self.assertIsNone(cancel(new, ())['current'])
        self.assertTrue(cancel(new, ())['stale_cancel'])
        queue = ((new, 0), (other, 1))
        self.assertEqual(cancel(None, queue)['remaining'], ((other, 1),))
        self.assertTrue(cancel(None, queue)['stale_cancel'])
        self.assertEqual(cancel(new, (), same=False)['current'], new)
        self.assertEqual(cancel(None, queue, 0)['remaining'], queue)
        self.assertFalse(cancel(old, ((other, 2),))['stale_cancel'])

    def test_post_close_link_before_send(self):
        def send(trap=0, endpoint=0, closed=True, status=None, linked=True):
            return Hal.replay_glink_after_close(trap_result=trap, endpoint=endpoint, closed=closed,
                    send_status=status, linked=linked)
        for code in (0, 13, 53):
            self.assertEqual(send(code)['status'], -2147482267)
            self.assertTrue(send(code)['unlink_on_error'])
            self.assertFalse(send(code)['release_verified'])
        self.assertTrue(send(closed=False)['waiting'])
        self.assertTrue(send(endpoint=3, status=0)['transport_called'])
        self.assertFalse(send(linked=False)['unlink_on_error'])
        with self.assertRaises(ValueError):
            send(status=0)

    def test_irq_output_word_requires_a_dispatch_and_bit(self):
        def query(value, table=0xfe125a20):
            return Hal.replay_irq_wrapper(vector_table=table, trap_result=value)
        self.assertEqual(query(0)['candidate'], 0)
        self.assertEqual(query(1)['candidate'], 1)
        self.assertIsNone(query(1, 0xfe125e20)['candidate'])
        self.assertEqual(query(-1)['wrapper_status'], 0)
        self.assertIsNone(query(-1)['candidate'])
        self.assertEqual(query(12)['wrapper_status'], 12)
        self.assertIsNone(query(12)['output'])

    def test_warning_policy_gates_continuation(self):
        def policy(count=1, limit=0, panic=False, mask=0, prior=0):
            return Hal.replay_warning_policy(panic_on_warn=panic, count=count, limit=limit,
                    tainted=prior, panic_mask=mask)
        self.assertTrue(policy()['return_candidate'])
        self.assertEqual(policy(panic=True)['count'], 1)
        self.assertEqual(policy(limit=2)['reason'], 'warn_limit')
        self.assertEqual(policy(limit=3)['tainted'], 512)
        self.assertEqual(policy(mask=512)['reason'], 'panic_on_taint')
        self.assertFalse(policy(mask=1, prior=1)['return_candidate'])
        self.assertEqual(policy(count=0xffffffff)['count'], 0)

    def test_timer_copyout_failure_masks_service_result(self):
        def call(inputs, outputs, status=None, arm=True):
            return Hal.replay_timer_calls(inputs=inputs, outputs=outputs, register_status=status, arm_input=arm)
        self.assertFalse(call((False,), ())['register_called'])
        self.assertEqual(call((True, False), ())['status'], 6)
        self.assertEqual(call((True, True), (True, False), 0)['status'], 6)
        self.assertEqual(call((True, True), (True, True), 17)['status'], 17)
        self.assertFalse(call((True, True), (False,), 0, False)['arm_called'])
        with self.assertRaises(ValueError):
            call((True, True), (False, True), 0)

    def test_fcc_step_override_does_not_repair_failed_input(self):
        def select(value, option, status=0):
            return Hal.replay_fcc_step(read_status=status, sample=value, option=option)
        self.assertEqual([select(v, 0)['candidate'] for v in (0, 4)], [60, 50])
        self.assertEqual([select(0, n)['candidate'] for n in (1, 2, 3)], [50, 60, 120])
        self.assertEqual(select(4, None)['status'], 512)
        stale = select(None, 3, 514)
        self.assertEqual(stale['step'], 120)
        self.assertIsNone(stale['candidate'])
        self.assertFalse(stale['input_feedback_verified'])
        with self.assertRaises(ValueError):
            select(None, 0)

    def test_device7_early_publication_and_zero_fill(self):
        def init(site=0x309b8, generation=1, result=0, fill=0x60003080, bus=0, slot=0):
            return Hal.replay_device7_init(site=site, published=(16, 1), cleared=(16, generation),
                    constructed=(16, 1), observed=(16, 1), fill_target=fill, result=result,
                    descriptor=bytes((0, bus, 0, 0, slot, 7)), controller_generation=1, maps=(True, True),
                    reloaded=(0x602ef4dc, 1), channels=((0x71b00, 3),), peripheral=27, owner_after=3)
        for site in (0x309b8, 0x53998):
            self.assertEqual(init(site)['route']['controller'], 0)
            self.assertFalse(init(site)['runtime_binding_verified'])
        for row in (init(generation=2), init(result=None), init(result=-1), init(fill=0),
                    init(bus=2), init(slot=1)):
            self.assertIsNone(row['route'])

    def test_signed_slot_selection_and_stale_cancellation(self):
        a, b, c = (8, 1), (16, 1), (24, 1)
        def select(queue, cancelled=None, same=True):
            return Hal.replay_request_slot(queue=queue, previous=c, cancelled=cancelled, same_context=same)
        pending = ((a, 1), (b, -1), (c, -1))
        self.assertEqual(select(pending)['current'], b)
        self.assertEqual(select(((a, 2**31-1),))['current'], c)
        self.assertIsNone(select(pending, b)['current'])
        self.assertTrue(select(pending, (16, 2))['stale_clear'])
        self.assertEqual(select(pending, (16, 2), False)['current'], b)
        with self.assertRaises(ValueError):
            select(((a, 1), ((8, 2), 2)))

    def test_glink_error_drain_excludes_detached_and_later_work(self):
        a, b = (8, 1), (16, 1)
        def drain(waiting, after=(), stopped=True):
            return Hal.replay_glink_drain(pending=(a,), waiting=waiting, after_unlock=after,
                    producers_stopped=stopped)
        self.assertTrue(drain((a,))['drain_candidate'])
        self.assertFalse(drain((a,), stopped=False)['drain_candidate'])
        row = drain((a, b), ((8, 2),))
        self.assertEqual(row['wake_status'], ((a, 39),))
        self.assertEqual(row['outstanding'], (b, (8, 2)))
        self.assertFalse(row['drain_candidate'] or row['channel_release_verified'])

    def test_irq_query_uses_selected_bank_and_word(self):
        def read(selector, address, word=2):
            return Hal.replay_irq_query(base=0, vector=65, selector=selector, address=address, word=word)
        for selector, offset in enumerate((66816, 65792)):
            self.assertEqual(read(selector, offset+8)['bit'], 1)
            self.assertEqual(read(selector, offset+8, 1)['bit'], 0)
            self.assertIsNone(read(selector, 66432)['bit'])
            self.assertIsNone(read(selector, offset)['bit'])
        self.assertEqual(read(2, 0)['status'], 12)

    def test_warning_pc_advances_only_after_report_return(self):
        def warning(pc, returned):
            return Hal.replay_warning_handler(saved_pc=pc, reporter_returned=returned, private=(8, 1),
                    cached=(8, 1), before=0, valid_links=None)
        self.assertEqual(warning(0x6c274c, True)['saved_after'], 0x6c2750)
        self.assertIsNone(warning(0x6c274c, False)['continuation_pc'])
        self.assertFalse(warning(0x6c2750, True)['unlock_candidate'])

    def test_rx_parser_needs_live_reference_to_current_object(self):
        def parse(current=(8, 1), held=(8, 1), value=130):
            return Hal.replay_rx_parse(captured=(8, 1), current=current, held=held, initial=1, parsed=value)
        self.assertTrue(parse()['current_candidate'])
        self.assertFalse(parse(held=None)['current_candidate'])
        self.assertFalse(parse(value=None)['store_attempted'])
        self.assertTrue(parse((8, 2))['reused'])
        self.assertFalse(parse((8, 2))['current_candidate'])

    def test_tracker_stop_during_inner_wait(self):
        def wait(stop=False, ready=False, interrupted=False):
            return Hal.replay_tracker_wait(stop_before=stop, stop_during=True, ready=ready,
                                           interrupted=interrupted)
        self.assertEqual(wait(True)['action'], 'return')
        self.assertEqual(wait()['action'], 'schedule')
        self.assertEqual(wait(interrupted=True)['action'], 'unwind')
        self.assertEqual(wait(ready=True, interrupted=True)['action'], 'finish_wait')
        self.assertFalse(wait(True)['join_verified'])

    def test_platform_tail_needs_current_record_and_checked_length(self):
        def copy(count, generation=1):
            return Hal.replay_platform_copy(record=(8, 1), reloaded=(8, generation),
                    payload=bytes(20)+count.to_bytes(4, 'little')+bytes(8))
        self.assertTrue(copy(1)['copy_candidate'])
        self.assertFalse(copy(1, 2)['copy_candidate'])
        self.assertFalse(copy(2)['tail_fits'])
        self.assertTrue(copy(1 << 29)['size_wrapped'])
        self.assertFalse(copy(0)['writer_verified'])

    def test_close_reply_is_bound_to_current_slot(self):
        def receive(status=0, key=1, lengths=(4, 8), taken=(8, 1)):
            header = struct.pack('<IiII', key, status, *lengths)
            return Hal.replay_close_header(header=header, capacities=(4, 8), published=(8, 1),
                    taken=taken, site=0x147ea4, handle=4, dispatch=0, references=1,
                    output=None if status else bytes(4))
        self.assertTrue(receive()['matched_success'])
        stale = receive(taken=(8, 2))
        self.assertTrue(stale['consumed'])
        self.assertFalse(stale['matched_success'] or stale['remote_release_verified'])
        self.assertEqual(receive(-5)['request']['status'], -5)
        for row in (receive(key=0), receive(taken=None), receive(lengths=(5, 0)), receive(lengths=(0, 9))):
            self.assertIsNone(row['request'])

    def test_tracker_error_store_and_wake_before_publish(self):
        def handoff(phase, slot=(32, 1), task=32):
            return Hal.replay_tracker_handoff(phase=phase, created=(task, 1), slot=slot, joined=(32, 1))
        self.assertEqual(handoff('error', None, 2**64-4095)['store_pc'], 0x198474)
        self.assertFalse(handoff('error', None, 2**64-1)['wake_called'])
        self.assertFalse(handoff('wake', None)['join_candidate'])
        self.assertEqual(handoff('published')['store_pc'], 0x198494)
        self.assertTrue(handoff('published')['join_candidate'])
        self.assertFalse(handoff('published', (32, 2))['join_candidate'])
        with self.assertRaises(ValueError):
            handoff('published', task=2**64-1)

    def test_selector_restore_and_failed_parse(self):
        def apply(*writes):
            return Hal.replay_rx_writes(target=(80, 1), initial=130, writes=writes)
        self.assertTrue(apply(((80, 1), None), ((88, 1), 22))['unchanged'])
        self.assertEqual(apply(((80, 1), 1), ((80, 1), 130))['sample'], (130, 3))
        self.assertTrue(apply(((80, 2), 130))['reused'])
        with self.assertRaises(ValueError):
            apply(((80, 1), 2**31))

    def test_bus_exit_separates_two_reset_objects(self):
        def exit_bus(bus, flag, armed=True):
            return Hal.replay_smb_bus_exit(descriptor=bytes([0, bus])+bytes(20)+bytes([flag]),
                    armed=armed, holders=1, waiters=0)
        self.assertFalse(exit_bus(0, 0)['reset_with_users'])
        self.assertTrue(exit_bus(0, 1)['immediate'])
        self.assertFalse(exit_bus(1, 1, False)['immediate'])
        self.assertTrue(exit_bus(2, 0)['delayed'])
        self.assertTrue(exit_bus(2, 1)['reset_with_users'])
        self.assertFalse(exit_bus(2, 1)['drain_verified'])

    def test_glink_list_scopes_stack_match_but_cannot_distinguish_reuse(self):
        def lookup(incoming, linked=True):
            return Hal.replay_glink_lookup(channel=(64, 2), incoming=incoming, linked=linked,
                    pending=(8, 2), reply=(8, 2), first_size=44, first_more=0,
                    tail_size=0, more=0, aborted=False, heap=4096,
                    callback=0xf0112184, lower_return=-1)
        self.assertTrue(lookup((64, 2))['copy_candidate'])
        self.assertFalse(lookup((64, 2), False)['signalled'])
        self.assertFalse(lookup((72, 2))['signalled'])
        stale = lookup((64, 1))
        self.assertTrue(stale['signalled'] and stale['stale_match'])
        self.assertFalse(stale['copy_candidate'] or stale['release_verified'])

    def test_forward_arena_header_and_reuse(self):
        def alloc(limit=8208, cursor=0, existing=None, base=4096):
            return Hal.replay_item404_alternate(base=base, cursor=cursor, limit=limit, existing=existing)
        self.assertEqual(alloc()['address'], 4112)
        self.assertEqual(alloc()['cursor'], 8208)
        self.assertIsNone(alloc(8207)['address'])
        self.assertTrue(alloc(cursor=8208, existing=(4112, 8192))['reused'])
        for pair in ((4112, 8191), (4113, 8192), (4096, 8192)):
            row = alloc(cursor=8208, existing=pair)
            self.assertIsNone(row['address'])
            self.assertFalse(row['payload_verified'])
        with self.assertRaises(ValueError):
            alloc(cursor=8209)
        with self.assertRaises(ValueError):
            alloc(base=2**32-8192)

    def test_spmi_descriptor_routes_sid_separately(self):
        def route(slot, bus=0, sid=7):
            return Hal.replay_device7_route(descriptor=bytes([0, bus, 0, 0, slot, sid]),
                    controller_generation=1, maps=(True, True), reloaded=(0x602ef4dc, 1),
                    channels=((0x71b00, 3),), peripheral=27, owner_after=3)
        self.assertEqual(route(1)['profile']['map_index'], 896)
        self.assertEqual(route(0)['profile']['map_index'], 0)
        self.assertEqual(route(2)['rejection'], 18)
        for bus, sid in ((1, 7), (0, 6)):
            with self.assertRaises(ValueError):
                route(0, bus, sid)

    def test_stale_stack_match_survives_heap_wrapper_success(self):
        def unlock(status, callback=0xf0112184):
            return Hal.replay_glink_unlock(heap=4096, callback=callback, lower_return=status,
                    pending=(8, 2), reply=(8, 1), first_size=44, first_more=0,
                    tail_size=0, more=0, aborted=False)
        row = unlock(-1)
        self.assertTrue(row['stale_match'] and row['signalled'])
        self.assertEqual((row['wrapper_status'], row['lock_address']), (0, 4168))
        self.assertFalse(row['copy_candidate'] or row['release_verified'])
        self.assertIsNone(unlock(None)['wrapper_status'])
        with self.assertRaises(ValueError):
            unlock(0, 0)

    def test_rx_reload_after_selector_replacement(self):
        def access(epoch, generation):
            return Hal.replay_rx_selector_reload(captured=(64, 1), current=(64, generation),
                    samples=((130, 1), (130, epoch)), checked=130, removed=130, inserted=130,
                    epochs=(1, 1, 1))['stable_rx130']
        self.assertTrue(access(1, 1))
        self.assertFalse(access(2, 1))
        self.assertFalse(access(1, 2))

    def test_irq_fixed_word_cannot_confirm_bank_enable(self):
        for vector in (1, 33, 65):
            def sample(offset):
                return Hal.replay_irq_readback(base=4096, vector=vector, previous=0,
                        observed=(vector >> 5, 2), read=(4096+offset, 2))
            row = sample(66432)
            self.assertEqual(row['write_address'], 4096+66560+4*(vector >> 5))
            self.assertTrue(row['fixed_read_seen'])
            self.assertIs(row['bank_zero_bit'], True if vector == 1 else None)
            self.assertFalse(row['enable_verified'] or row['hardware_delivery_verified'])
            self.assertFalse(sample(66560)['fixed_read_seen'])

    def test_firmware_warning_return_is_conditional(self):
        def warning(warned, resumed):
            return Hal.replay_fw_warning(private=(8, 1), cached=(8, 1), before=0xc0000000,
                    valid_links=None, warned=warned, resumed=resumed)
        self.assertFalse(warning(False, False)['unlock_candidate'])
        self.assertTrue(warning(False, True)['unlock_candidate'])
        self.assertEqual(warning(False, True)['continuation_pc'], 0x6c2788)
        self.assertIsNone(warning(False, False)['continuation_pc'])
        self.assertIsNone(warning(True, None)['warning_pc'])
        self.assertFalse(warning(True, None)['final'])
        with self.assertRaises(ValueError):
            warning(True, True)

    def test_close_request_release_and_result_are_independent(self):
        def request(dispatch, status, refs, output=None):
            return Hal.replay_close_request(dispatch=dispatch, request_status=status, references=refs,
                    site=0x147ea4, handle=4, output=output)
        self.assertEqual(request(67, -1, 1)['status'], 67)
        self.assertEqual(request(0, -1, 1)['status'], -1)
        self.assertTrue(request(0, -1, 1)['local_free_called'])
        row = request(0, 0, 2, bytes(4))
        self.assertTrue(row['close_reported_success'])
        self.assertFalse(row['local_free_called'] or row['remote_release_verified'])
        with self.assertRaises(ValueError):
            request(0, 0, 0, bytes(4))

    def test_heap_relocation_requires_both_static_pointers(self):
        def view(root, group):
            return Hal.replay_heap_pointers(delta=4096, root=root, group=group,
                    epochs=(1, 1, 1), client=3, copied=8)
        row = view(0xf01035f8, 0xf0101000)
        self.assertEqual(row['group_slot'], 0xf01045f8)
        self.assertTrue(row['extent_candidate'])
        self.assertFalse(view(0, 0xf0101000)['extent_candidate'])
        self.assertFalse(view(0xf01035f8, 0xf0101004)['extent_candidate'])

    def test_item404_reuse_must_match_recorded_size_and_field(self):
        def alloc(old=None, space=8192):
            return Hal.replay_item404(base=4096, cursor=4096, remaining=space, existing=old,
                    first_word=0, cached=None, locked=(8192, 1), read=(8192, 1), unlocked=(8192, 1))
        self.assertEqual(alloc()['remaining'], 0)
        self.assertTrue(alloc()['directory']['stable_page'])
        self.assertIsNone(alloc(space=8191)['address'])
        reused = alloc((4096, 8192, 3), 0)
        self.assertEqual((reused['address'], reused['cursor']), (8192, 4096))
        self.assertFalse(reused['payload_verified'])
        for old in ((4096, 8191, 0), (4096, 8192, 4), (0xffffffff, 8192, 0)):
            self.assertIsNone(alloc(old)['directory'])

    def test_static_spmi_slots_share_the_base_not_the_record(self):
        def profile(slot, maps, generation=1):
            return Hal.replay_spmi_profile(slot=slot, controller_generation=1, maps=maps,
                    reloaded=(0x602ef4dc, generation), channels=((0x71b00, 3),),
                    peripheral=27, owner_after=3)
        a, b = (profile(slot, (True, True)) for slot in range(2))
        self.assertEqual(a['initial_base'], b['initial_base'])
        self.assertEqual(b['record']-a['record'], 40)
        self.assertEqual((a['map_index'], b['map_index']), (0, 896))
        with self.assertRaises(ValueError):
            Hal.replay_spmi_profile(slot=1, controller_generation=1, channels=((0, 0),)*129)
        self.assertTrue(a['two_maps_observed'])
        self.assertFalse(a['runtime_binding_verified'])
        for maps in (None, (), (True,), (True, False)):
            self.assertFalse(profile(0, maps)['two_maps_observed'])
        self.assertFalse(profile(1, (True, True), 2)['two_maps_observed'])

    def test_both_smb_modes_reset_with_waiters(self):
        for mode in (0, 2):
            row = Hal.replay_smb_dispose(kind=0, mode=mode, active=False, waiters=1)
            self.assertEqual(row['reset_helper'], 0x80f0)
            self.assertTrue(row['reset_with_users'])
            self.assertFalse(row['exclusion_verified'])

    def test_glink_copy_status_and_stack_reuse(self):
        def copy(size=16, tail=28, more=0, tag=(8, 1), abort=False, first_more=28):
            return Hal.replay_glink_copy_reply(pending=(8, 1), reply=tag, first_size=size, first_more=first_more,
                    tail_size=tail, more=more, aborted=abort)
        self.assertTrue(copy()['copy_candidate'])
        self.assertFalse(copy(tag=(8, 2))['copy_candidate'])
        self.assertFalse(copy(tag=(4, 1))['signalled'])
        self.assertFalse(copy(size=7)['signalled'])
        for row in (copy(size=45), copy(tail=27), copy(more=1), copy(abort=True), copy(first_more=0)):
            self.assertEqual(row['status'], 39)
            self.assertTrue(row['signalled'])
            self.assertFalse(row['copy_candidate'] or row['release_verified'])

    def test_different_opens_can_share_a_selector(self):
        def select(written):
            return Hal.replay_rx_overlap(selected_ic=(100, 1), written_ic=written, opened=(8, 1),
                    competing=(32, 1), checked=130, removed=130, inserted=130, epochs=(1, 1, 1))
        self.assertTrue(select((100, 1))['overlap_possible'])
        self.assertFalse(select((200, 1))['overlap_possible'])
        self.assertTrue(select((100, 2))['reused_ic'])
        self.assertFalse(select((100, 2))['stable_rx130'])

    def test_foreign_kthread_stop_is_not_a_tracker_join(self):
        def stop(worker, site=0x1190c, barrier=4):
            return Hal.replay_tracker_shutdown(stop_site=site, task=(32, 2), joined_worker=worker, barrier=barrier,
                    thread=1, retry=2, owner=(8, 2), captured=(8, 2), current=None, completed=True,
                    site=0x1a2740, monitor_slot=None, readers=0, drained=True, monitor_detached=True)
        for site in (0x1190c, 0x12348, 0xacee4):
            self.assertFalse(stop(None, site)['retirement_candidate'])
        self.assertFalse(stop((32, 1))['tracker_joined'])
        self.assertFalse(stop((32, 2), barrier=2)['retirement_candidate'])
        self.assertFalse(stop((8, 2))['tracker_joined'])
        self.assertTrue(stop((32, 2))['retirement_candidate'])

    def test_zero_handle_returns_locally_without_a_reply(self):
        for handle in (-1, 0):
            row = Hal.replay_apps_close(site=0x147ea4, handle=handle, transport=None, output=None)
            self.assertEqual(row['close_called'], handle == 0)
            self.assertFalse(row['reply_received'] or row['remote_release_verified'])
            with self.assertRaises(ValueError):
                Hal.replay_apps_close(site=0x147ea4, handle=handle, transport=0, output=bytes(4))

    def test_close_transport_and_remote_status_are_separate(self):
        def close(rc, data):
            return Hal.replay_apps_close(site=0x147ea4, handle=5, transport=rc, output=data)
        self.assertTrue(close(0, bytes(4))['close_reported_success'])
        self.assertFalse(close(0, bytes(4))['remote_release_verified'])
        self.assertEqual(close(0, b'\xff'*4)['status'], -1)
        self.assertFalse(close(-1, None)['reply_received'])
        for rc, data in ((-1, bytes(4)), (0, bytes(3)), (0, None)):
            with self.assertRaises(ValueError):
                close(rc, data)

    def test_interrupt_write_crosses_bank_boundary(self):
        for vector, bank, mask in ((31, 0, 1 << 31), (32, 1, 1), (33, 1, 2)):
            row = Hal.replay_irq_bank(vector=vector, previous=0, observed=(bank, mask))
            self.assertTrue(row['write_seen'])
            self.assertFalse(row['hardware_delivery_verified'])
        self.assertFalse(Hal.replay_irq_bank(vector=32, previous=1, observed=(1, 1))['write_seen'])

    def test_heap_query_mixed_publication(self):
        def query(epochs, size=8):
            return Hal.replay_heap_config(epochs=epochs, client=3, copied=size)
        self.assertEqual(query((1, 1, 1))['words'], (0xf04b45c0, 0xf092c9c0))
        self.assertTrue(query((1, 1, 1))['extent_candidate'])
        self.assertFalse(query((1, 2, 1))['extent_candidate'])
        self.assertFalse(query((1, 1, 1), 4)['extent_candidate'])

    def test_fw_saturation_survives_put(self):
        for refs in (0, 0x80000000, 0xc0000000, 0xffffffff):
            row = Hal.replay_fw_put(private=(8, 1), cached=(8, 1), before=refs, valid_links=None)
            self.assertEqual((row['ref_after'], row['warning_reason']), (0xc0000000, 3))
            self.assertFalse(row['cache_removal_candidate'] or row['final'])

    def test_apps_handle_reset_is_not_a_close_ack(self):
        for site in (0x1363cc, 0x147ea4, 0x1dceac, 0x1e7cf8):
            failed = Hal.replay_apps_handle(site=site, handle=3, close_status=-1)
            self.assertEqual(failed['local_after'], -1)
            self.assertFalse(failed['close_reported_success'] or failed['remote_release_verified'])
            self.assertFalse(Hal.replay_apps_handle(site=site, handle=-1, close_status=None)['close_called'])
        with self.assertRaises(ValueError):
            Hal.replay_apps_handle(site=0x147ea4, handle=-1, close_status=0)

    def test_directory_cached_pointer_and_unlock_epoch(self):
        def view(cached=None, last=1, raw=4097, offset=0):
            return Hal.replay_directory_view(allocation=raw, first_word=offset, cached=cached,
                    locked=(8192, 1), read=(8192, 1), unlocked=(8192, last))
        self.assertTrue(view()['stable_page'])
        self.assertFalse(view(last=2)['stable_page'])
        self.assertFalse(view(cached=(8192, 2))['stable_page'])
        self.assertFalse(view(raw=8192, offset=1)['stable_page'])
        self.assertFalse(view()['payload_verified'])

    def test_spmi_owner_init_and_skipped_map(self):
        def init(word=2, maps=(True,)):
            return Hal.replay_spmi_owner_init(devices=(1, 1), owner_word=word, maps=maps,
                    reloaded=(1, 1), channels=((0x71b00, 2),), peripheral=27, owner_after=2)
        self.assertTrue(init()['mapping_candidate'])
        self.assertFalse(init(None, None)['published'])
        self.assertFalse(init(maps=(False,))['published'])
        self.assertTrue(init(maps=None)['published'])
        for row in (init(maps=None), init(maps=()), init(258), init(255)):
            self.assertFalse(row['mapping_candidate'])
        with self.assertRaises(ValueError):
            init(None)

    def test_smb_disposal_selects_reset_after_mode_clear(self):
        def drop(kind):
            return Hal.replay_smb_dispose(kind=kind, mode=2, active=True, waiters=0)
        self.assertEqual(drop(1)['helper'], 0x80f0)
        self.assertTrue(drop(1)['reset_with_users'])
        self.assertEqual(drop(0)['helper'], 0x8df4)
        self.assertFalse(drop(0)['exclusion_verified'])

    def test_copy_slot_and_heap_block_checks_are_separate(self):
        def submit(check=52, flags=0, registered=1, lower=-6, returned=(9, 1)):
            return Hal.replay_glink_free_tail(heap_callback=(9, 1), returned=returned,
                    constructed=(5, registered), handle=3,
                    heap=0, header=(check, flags, 52), provider=(5, 1), dispatched=(5, 1),
                    released=(2, 1) if lower else None, copied_bytes=36, copy_result=0,
                    magic=(0x6e496c47,)*2, transport=2, local=3, remote=2, lower=lower,
                    source=(1, 1), copied=(1, 1), allocation=(2, 1),
                    callback=None if lower else (2, (2, 1)))
        self.assertTrue(submit()['rejection_reclaimed'])
        self.assertFalse(submit(returned=None)['rejection_reclaimed'])
        self.assertFalse(submit(returned=(9, 2))['rejection_reclaimed'])
        for flag in (0x4000, 0x1000):
            self.assertFalse(submit(52 ^ flag, flag)['rejection_reclaimed'])
        self.assertFalse(submit(0)['rejection_reclaimed'])
        self.assertTrue(submit(lower=0)['completion_candidate'])
        self.assertFalse(submit(registered=2, lower=0)['completion_candidate'])

    def test_sysfs_mutex_belongs_to_open_file(self):
        def rx(key):
            return Hal.replay_rx_sysfs(opened=(8, 1), competing=key, checked=130, removed=130,
                                       inserted=130, epochs=(1, 1, 1))
        self.assertTrue(rx((8, 1))['same_open_lock'])
        self.assertFalse(rx((8, 2))['same_open_lock'])
        self.assertFalse(rx((16, 1))['cross_open_exclusion'])

    def test_both_tracker_sources_must_precede_final_drain(self):
        def run(thread, retry):
            return Hal.replay_tracker_producers(thread=thread, retry=retry, barrier=4,
                    site=0x1a2740, captured=(2, 1), current=None, completed=True,
                    monitor_slot=None, owner=(2, 1), readers=0, joined=True, drained=True,
                    monitor_detached=True)['retirement_candidate']
        self.assertTrue(run(1, 3))
        self.assertFalse(run(5, 3))
        self.assertFalse(run(1, 5))
        self.assertFalse(run(4, None))

    def test_timer_vector_registration_conflict(self):
        def register(vector, old):
            return Hal.replay_irq_install(vector=vector, previous=old)
        self.assertEqual(register(0, 0)['status'], 91)
        self.assertEqual(register(7, 0)['route'], 0xfe004b90)
        self.assertEqual(register(7, 3)['status'], 51)
        self.assertFalse(register(7, 0xfe004b90)['installed'])

    def test_method78_boundary_origin_and_partial_copy(self):
        def bounds(client=3, mode=0, length=5, copied=8, start=1):
            mapped = mode in (1, 2)
            return Hal.replay_method78(client=client, mode=mode, length=length, copied=copied,
                    base=None if mapped else start*4096, page=start if mapped else None)
        self.assertEqual(bounds()['words'], (4096, 4104))
        for mode in (1, 2, 3):
            self.assertEqual(bounds(mode=mode)['words'], (4096, 8192))
        self.assertEqual(bounds(client=4)['words'], (0xffffffff,)*2)
        for row in (bounds(client=4), bounds(copied=4), bounds(length=0),
                    bounds(length=0xffffffff), bounds(mode=1, start=1 << 20)):
            self.assertFalse(row['extent_candidate'])

    def test_arm64_cache_insert_lookup_completion_and_release(self):
        base = 0xffffff8001000000
        private = (base, 7)
        head = base+512
        added = Hal.replay_fw_insert(private=private, flags=0, head=head, first=head,
                first_prev=head, head_next=head)
        self.assertEqual(added['published_head'], base+8)
        lookup = Hal.replay_fw_lookup(flags=0, name=b'rx', entries=((b'rx', private, 1),),
                                      selected=private)
        self.assertTrue(lookup['wait_candidate'])
        pair = ((base+1024, 1), (base+2048, 1))
        for generation in (6, 7):
            result = Hal.replay_fw_completion(site=0x8d3fdc, waiter=private,
                    signal=(base, generation), state=2, registered=pair, invoked=pair, private=private)
            self.assertEqual(result['completion_candidate'], generation == 7)
        drop = Hal.replay_fw_unlink(private=private, cached=private, following=head, previous=head,
                prev_next=added['published_head'], next_prev=added['published_head'])
        self.assertTrue(drop['cache_removal_candidate'])

    def test_firmware_insert_bypass_and_ordered_traps(self):
        def run(flags=0, head=32, first=48, back=32, current=48, addr=8):
            return Hal.replay_fw_insert(private=(addr, 1), flags=flags, head=head,
                    first=first, first_prev=back, head_next=current)
        self.assertEqual(run()['links'], (48, 32))
        self.assertTrue(run(first=32, current=32)['inserted'])
        self.assertTrue(run(128)['lookup_bypassed'] and run(128)['inserted'])
        self.assertEqual(run(16, first=0)['links'], (16, 16))
        self.assertIsNone(run(16)['published_head'])
        for args, trap in ((dict(head=0, first=0), 0x6db240), (dict(first=0), 0x6db250),
                           (dict(back=1, current=1), 0x6db264), (dict(current=1), 0x6db27c),
                           (dict(addr=24), 0x6db230), (dict(addr=40), 0x6db230)):
            self.assertEqual(run(**args)['trap_site'], trap)
            self.assertFalse(run(**args)['inserted'])

    def test_device7_controller_replaced_after_lookup(self):
        def lookup(after=2, generation=1, initial=2):
            return Hal.replay_device7_lookup(channels=((0x71b00, 2),), peripheral=27,
                    controller=(4, 1), reloaded=(4, generation), owner=initial, owner_after=after)
        self.assertTrue(lookup()['stable_selection'])
        self.assertFalse(lookup(after=3)['stable_selection'])
        self.assertFalse(lookup(generation=2)['stable_selection'])
        self.assertFalse(lookup(initial=3)['issued'])
        self.assertEqual(lookup(initial=3)['output_index'], 0)

    def test_smb_wake_during_reset(self):
        def wait(status, owner):
            return Hal.replay_smb_reset_waiter(wait_status=status, observed_owner=owner,
                    contender=(2, 1), owner=(1, 1), releasing=(1, 1), waiters=1)
        self.assertTrue(wait(0, None)['retry_pending'])
        self.assertTrue(wait(0, (2, 1))['reset_with_users'])
        self.assertTrue(wait(47, (3, 1))['reset_with_users'])
        self.assertFalse(wait(47, None)['reset_with_users'])
        with self.assertRaises(ValueError):
            wait(47, (2, 1))

    def test_glink_rejection_requires_observed_free_and_no_callback(self):
        def reject(released, callback=None, provider=None, lower=None):
            return Hal.replay_glink_cleanup(provider=provider, dispatched=provider, released=released,
                    copied_bytes=0 if provider is None else 36, copy_result=-1 if provider is None else 0,
                    magic=(0x6e496c47,)*2, transport=2, local=3, remote=2, lower=lower,
                    source=(1, 1), copied=(1, 1), allocation=(2, 1), callback=callback)
        self.assertTrue(reject((2, 1))['rejection_reclaimed'])
        self.assertFalse(reject((2, 2))['rejection_reclaimed'])
        self.assertFalse(reject(None)['rejection_reclaimed'])
        self.assertFalse(reject((2, 1), (2, (2, 1)))['rejection_reclaimed'])
        self.assertTrue(reject((2, 1), provider=(5, 1), lower=-6)['rejection_reclaimed'])

    def test_rx_selector_changes_across_lock_sections(self):
        def rx(removed, last):
            return Hal.replay_rx_selection(checked=130, removed=removed, inserted=130, epochs=(1, 1, last))
        self.assertTrue(rx(130, 1)['stable_rx130'])
        self.assertFalse(rx(106, 1)['stable_rx130'])
        self.assertFalse(rx(130, 3)['stable_rx130'])

    def test_timeout_cancel_does_not_drain_tracker(self):
        def cancel(done, again):
            return Hal.replay_tracker_cancel(cancelled=True, requeued=again, site=0x1a0930,
                    captured=(2, 1), current=None, completed=done, monitor_slot=None, owner=(2, 1),
                    readers=0, joined=True, drained=True, monitor_detached=True)
        self.assertFalse(cancel(False, False)['retirement_candidate'])
        self.assertFalse(cancel(True, True)['retirement_candidate'])
        self.assertTrue(cancel(True, False)['retirement_candidate'])

    def test_timer_gate_precedes_secondary_list_selection(self):
        def gate(irq, flag):
            return Hal.replay_timer_gate(irq=irq, configured=7, gate=flag, tick=49, secondary=True,
                    first='timeout', deadline=50, current=(1, 1), timer=(1, 1), address=8, ssr=0,
                    expected=1, loaded=1, arrivals=(((1, 1), 1), ((2, 1), 2)), wake=(2, 1))
        self.assertIsNone(gate(6, 0)['limit'])
        self.assertFalse(gate(7, 1)['scanned'])
        self.assertTrue(gate(7, 0)['scanned'])

    def test_heap_growth_reuses_old_base(self):
        def publish(cached=0, end=512, previous=0):
            return Hal.replay_heap_publication(start=256, end=end, cached=cached, previous_end=previous)
        self.assertEqual(publish()['stored_length'], 256)
        self.assertFalse(publish(128)['usable'])
        self.assertIsNone(publish(previous=512)['stored_length'])
        self.assertEqual(publish(end=1)['stored_length'], 2**32-255)
        self.assertFalse(publish(end=1)['usable'])

    def test_firmware_links_preserve_high_address_bits(self):
        base = 0xffffff8000001000
        def check(addr):
            return Hal.replay_fw_unlink(private=(addr, 2), cached=(addr, 2),
                    following=base+32, previous=base+48, prev_next=base+8, next_prev=base+8)
        self.assertTrue(check(base)['cache_removal_candidate'])
        self.assertTrue(check(base & 0xffffffff)['validation_trap'])
        with self.assertRaises(ValueError):
            check(2**64-8)

    def test_firmware_bad_links_stop_before_poison_or_unlock(self):
        def unlink(*links):
            return Hal.replay_fw_unlink(private=(16, 1), cached=(16, 1), following=links[0],
                    previous=links[1], prev_next=links[2], next_prev=links[3])
        self.assertTrue(unlink(32, 40, 24, 24)['cache_removal_candidate'])
        for index, wrong, site in ((0, 0, 0x6db2f4), (1, 0, 0x6db304),
                (0, 0xdead000000000100, 0x6db31c), (1, 0xdead000000000122, 0x6db32c),
                (2, 16, 0x6db340), (3, 16, 0x6db350)):
            links = [32, 40, 24, 24]
            links[index] = wrong
            row = unlink(*links)
            self.assertEqual(row['trap_site'], site)
            self.assertFalse(row['links_repaired'] or row['poisoned'] or row['cache_removal_candidate'])

    def test_platform_handle_reuse_cannot_establish_method_137(self):
        def query(gen=1, table=0xf036cbf8, maximum=14, device=0x2000139):
            return Hal.replay_platform_proxy(published=(7, 1), invoked=(7, gen), device_id=device,
                    table=table, maximum=maximum, records=(((1, 1), 64, b'DAL_PLATFORM', 31),),
                    observed=(1, 1), attach=(-82, 0), cached=False, method=0, output=31, prior=None)
        self.assertTrue(query()['platform_candidate'])
        self.assertIsNone(query(maximum=8)['slot'])
        for row in (query(gen=2), query(table=0x6025afd8), query(device=7), query(maximum=9)):
            self.assertFalse(row['platform_candidate'] or row['service_verified'])

    def test_delay_and_zero_do_not_identify_a_device7_completion(self):
        def poll(samples, token):
            return Hal.replay_device7_poll(command=(1, 2), completion=token, before=1, samples=samples)
        self.assertTrue(poll((1,), (1, 1))['unchanged_done'])
        row = poll((0, 1), (1, 1))
        self.assertEqual(row['delay_calls'], 2)
        self.assertFalse(row['tagged_copy'] or row['software_clear_seen'])
        self.assertTrue(poll((1,), (1, 2))['tagged_copy'])
        self.assertFalse(poll((9,), (1, 2))['tagged_copy'])
        self.assertFalse(poll((1,), None)['conversion_generation_verified'])

    def test_smb_empty_wait_queue_with_lock_owner(self):
        key = (0x60333000, 1)
        def reset(returned, waiting=0):
            return Hal.replay_smb_holder(holder=(4, 2), returned=returned, queued_at_check=False,
                    enabled=True, waiting=waiting, platform=11, owner=key, clear=key, free=key,
                    revoke=key, readers=0, children=(None, None, None))
        self.assertFalse(reset((4, 2))['reset_with_users'])
        for row in (reset(None), reset((4, 1)), reset((4, 2), 1)):
            self.assertTrue(row['reset_with_users'])
            self.assertFalse(row['queue_observed'] or row['exclusion_verified'])

    def test_glink_method_260_separates_copy_from_return(self):
        def send(copy=0, tx=0, gen=1, event=(2, (2, 1))):
            return Hal.replay_glink_tx73(source=(1, 1), copied=(1, gen), allocation=(2, 1),
                                          copy_result=copy, tx_result=tx, callback=event)
        self.assertTrue(send()['completion_candidate'])
        self.assertFalse(send()['peer_read_verified'])
        self.assertTrue(send(copy=-1, tx=None, event=None)['inline_free'])
        self.assertTrue(send(tx=-1)['unexpected_callback'])
        self.assertTrue(send(tx=256)['accepted'])
        self.assertFalse(send(tx=256)['completion_candidate'])
        self.assertEqual(send(tx=255)['tx_status'], -1)
        self.assertFalse(send(event=None)['callback_free_candidate'])
        self.assertFalse(send(gen=2)['completion_candidate'])
        self.assertTrue(send(event=(2, (2, 2)))['unexpected_callback'])
        aborted = send(event=(9, (2, 1)))
        self.assertTrue(aborted['callback_free_candidate'])
        self.assertFalse(aborted['completion_candidate'])
        with self.assertRaises(ValueError):
            send(copy=-1)

    def test_rx_function_id_reloaded_before_publish(self):
        def store(target, valid=True, linked=True):
            return Hal.replay_rx_registration(checked=130, removed=130, stored=target,
                                              valid=valid, linked=linked)
        self.assertTrue(store(130)['stable_rx'])
        for row in (store(129), store(None, False, False), store(130, linked=False)):
            self.assertTrue(row['removed_rx'])
            self.assertFalse(row['published_rx'] or row['physical_event_verified'])
        with self.assertRaises(ValueError):
            store(None, False)

    def test_wake_first_unlinks_the_timer_before_same_tick_expiry(self):
        def race(first, deadline=20, current=(1, 1)):
            return Hal.replay_mutex_race(first=first, now=20, deadline=deadline, current=current,
                    timer=current, arrivals=(((1, 1), 1), ((2, 1), 2)), wake=(1, 1),
                    address=8, ssr=0, expected=1, loaded=1)
        wake = race('wake')
        self.assertTrue(wake['timer_cancelled'] and wake['wake_matches'])
        self.assertIsNone(wake['timeout_status'])
        expired = race('timeout')
        self.assertEqual((expired['timeout_status'], expired['woken']), (47, (2, 1)))
        self.assertFalse(expired['wake_matches'])
        self.assertEqual(race('wake', current=(2, 1))['remaining'], ())
        self.assertFalse(race('wake', 2**64-1)['timer_cancelled'])

    def test_l2_base_alignment_and_stale_cached_end(self):
        def pair(cached, end, base=0x100003):
            return Hal.replay_l2_initial(base=base, cached=cached, end=end,
                                         size=64, release=64, lock_status=0, unlock_status=0)
        self.assertEqual(pair(0, 0x1234)['initial_end'], 0x100040)
        self.assertTrue(pair(0x100003, 0x100040)['paired'])
        self.assertFalse(pair(0x100003, 0x100080)['paired'])
        with self.assertRaises(ValueError):
            pair(0, 0, 0xfffffffe)

    def test_fw_cache_put_validates_last_owner_and_neighbours(self):
        def put(before, links, gen=1):
            return Hal.replay_fw_put(private=(1, 1), cached=(1, gen), before=before, valid_links=links)
        self.assertTrue(put(1, True)['cache_removal_candidate'])
        self.assertTrue(put(1, False)['validation_trap'])
        for row in (put(2, None), put(1, False), put(1, True, 2), put(0, None)):
            self.assertFalse(row['cache_removal_candidate'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            put(2, True)

    def test_resolver_declared_span_and_effective_name(self):
        for site in (0x150e34, 0x1510e8):
            def resolve(n, data, capacity=4):
                sizes = n.to_bytes(4, 'little') + (4).to_bytes(4, 'little')
                return Hal.replay_resolver_input(site=site, sizes=sizes, name=data, capacity=capacity)
            self.assertTrue(resolve(2, b'x\0')['span_valid'])
            self.assertEqual(resolve(4, b'x\0y\0')['effective_length'], 1)
            self.assertTrue(resolve(4, b'x\0y\0')['embedded_zero'])
            for row in (resolve(0, b''), resolve(2, b'x'), resolve(2, b'xy'), resolve(2, b'x\0', 3)):
                self.assertFalse(row['span_valid'] or row['trace_invocation_verified'])

    def test_tracker_global_and_monitor_slot_are_independent(self):
        def check(monitor, slot):
            return Hal.replay_tracker_aliases(monitor_slot=monitor, slot=slot, owner=(4, 1),
                    monitor_detached=True, readers=0, joined=True, drained=True)
        self.assertTrue(check(None, None)['retirement_candidate'])
        self.assertFalse(check(None, (4, 1))['retirement_candidate'])
        self.assertFalse(check((4, 1), None)['retirement_candidate'])

    def test_smb_scale_is_specific_to_descriptor_zero(self):
        def sample(slot, status=(0, 0), same=True):
            return Hal.replay_smb_measurement(slot=slot, low=0, high=0xff, statuses=status, same_sample=same)
        self.assertEqual(sample(152)['candidate_ma'], -125)
        self.assertEqual(sample(156)['registers'], (0x3677, 0x3678))
        self.assertEqual(sample(160)['registers'], (0x3675, 0x3676))
        for row in (sample(156), sample(160), sample(152, (0, 1)), sample(152, same=False)):
            self.assertIsNone(row['candidate_ma'])
            self.assertFalse(row['shunt_verified'] or row['independent_trip_verified'])

    def test_dal_first_prefix_match_can_hide_later_payload(self):
        first = ((1, 1), 64, b'DAL_PLATFORX', None)
        second = ((2, 2), 64, b'DAL_PLATFORM', 11)
        def read(records):
            return Hal.replay_dal_directory(records=records, observed=(2, 2), attach=(-82, 0),
                    cached=False, method=0, output=11, prior=None)
        self.assertTrue(read((second,))['record_matches'])
        row = read((first, second))
        self.assertEqual(row['proxy_method'], 137)
        self.assertFalse(row['record_matches'] or row['publisher_verified'])
        with self.assertRaises(ValueError):
            read((first, ((2, 2), 4096, b'DAL_PLATFORM', 11)))

    def test_device7_full_count_with_stale_reply(self):
        def read(bus=(1, 1), last=(3, 1)):
            return Hal.replay_device7_epoch(bus=(1, 1), existing=None, allocated=(4, 1),
                    provider=dict(attach=(0,), cached=False, method=0, output=11, prior=None),
                    reads=((0x103, 0, 1, 0), (0x105, 0, 1, 71), (0x4f43, 0, 1, 0)),
                    completions=((bus, (1, 1), (1, 1)), (bus, (2, 1), (2, 1)), (bus, (3, 1), last)))
        self.assertTrue(read()['route_candidate'])
        self.assertFalse(read(last=(3, 2))['route_candidate'])
        self.assertFalse(read(bus=(1, 2))['completion_matches'])

    def test_smb_delay_cannot_drain_lock_waiters(self):
        def exit_row(enabled):
            owner = (0x60333000, 1)
            return Hal.replay_smb_reset(enabled=enabled, waiting=1, platform=11, owner=owner,
                    children=(0, None, None), clear=owner, free=owner, revoke=owner, readers=0)
        self.assertTrue(exit_row(True)['reset_with_users'])
        self.assertFalse(exit_row(True)['exclusion_verified'])
        self.assertIsNone(exit_row(False)['delay_argument'])

    def test_opcode73_early_return_preserves_scaled_output(self):
        def request(previous, written, status, op=1, matched=True, busy=False):
            return Hal.replay_reply_reuse(operation=op, matched=matched, in_flight=busy,
                    allocated=(1, 1), dispatched=(1, 1), sent=(1, 1), status=status,
                    previous=previous, written=written)
        word = request(None, 3, 0)['reply_word']
        self.assertEqual(word, 3000)
        self.assertEqual(request(word, None, 513, matched=False)['reply_word'], word)
        self.assertEqual(request(word, None, 514, op=0)['reply_word'], word)
        self.assertEqual(request(word, None, -1)['reply_word'], 3000000)
        self.assertFalse(request(word, 4, 0, busy=True)['candidate'])
        with self.assertRaises(ValueError):
            request(word, 4, 0, matched=False)

    def test_rx_debug_output_is_not_physical_event(self):
        def event(item):
            return Hal.replay_rx_event_source(physical=None, override=item, posted=(1, 1),
                    observed=(1, 1), queued=True, flag=True)
        self.assertTrue(event(2**32+1)['mode_query'])
        self.assertFalse(event(4)['event_matches'])
        self.assertFalse(event(None)['mode_query'])

    def test_monitor_detach_does_not_retire_global(self):
        row = Hal.replay_tracker_revoke(owner=(1, 1), slot=(1, 1), readers=0, joined=True,
                                       drained=True, monitor_detached=True)
        self.assertFalse(row['global_revoked'] or row['retirement_candidate'])

    def test_expiry_unlinks_only_matching_generation(self):
        def expire(now, deadline=100, generation=1, key=1):
            return Hal.replay_wait_expiry(address=8, ssr=0, expected=1, loaded=1,
                    arrivals=(((1, 1), 0), ((2, 1), 1), ((3, 1), 2)), wake=(2, 1),
                    now=now, deadline=deadline, timer=(key, generation), current=(key, 1))
        self.assertFalse(expire(99)['wake_matches'])
        self.assertTrue(expire(100)['wake_matches'])
        self.assertEqual(expire(101, key=2)['after_timeout'], ((1, 1), (3, 1)))
        self.assertIsNone(expire(101, generation=2)['timeout_status'])
        self.assertIsNone(expire(2**64-1, 2**64-1)['timeout_status'])

    def test_l2_end_after_success_and_failed_unlock(self):
        def pair(size, amount, result):
            return Hal.replay_l2_pair(start=0x100000, size=size, release=amount,
                                      lock_status=0, unlock_status=result)
        self.assertEqual(pair(128, 64, 0)['end_after'], 0x100040)
        self.assertEqual(pair(128, 64, -1)['end_after'], 0x100080)
        self.assertEqual(pair(128, 256, 0)['end_after'], 0)
        self.assertFalse(pair(524320, 64, 0)['end_consistent'])

    def test_shared_firmware_lookup_requires_live_first_match(self):
        def lookup(flags=0, refs=1, generation=1):
            return Hal.replay_fw_lookup(flags=flags, name=b'rx', selected=(2, generation),
                    entries=((b'rx.old', (1, 1), 1), (b'rx', (2, 1), refs), (b'rx', (2, 2), 1)))
        self.assertTrue(lookup()['wait_candidate'])
        self.assertEqual(lookup()['ref_after'], 2)
        for flags in (0x10, 0x80, 0x90):
            self.assertFalse(lookup(flags)['shared'])
        for refs in (0, 0x7fffffff, 0xffffffff):
            self.assertFalse(lookup(refs=refs)['wait_candidate'])
            self.assertEqual(lookup(refs=refs)['ref_after'], 0xc0000000)
        self.assertFalse(lookup(generation=2)['wait_candidate'])

    def test_device7_one_byte_status_and_length(self):
        provider = dict(attach=(0,), cached=False, method=0, output=11, prior=None)
        def run(result, count, reg=0x4f43):
            return Hal.replay_device7_reads(provider=provider, existing=None, allocated=(12, 2),
                    reads=((0x103, 0, 1, 0), (0x105, 0, 1, 71), (reg, result, count, 0)))
        self.assertTrue(run(0, 1)['route_candidate'])
        for status, count, expected in ((-5, 0, 512), (256, 1, 0), (0, 0, 0)):
            row = run(status, count)
            self.assertEqual((row['config_status'], row['config24']), (expected, 1))
            self.assertFalse(row['route_candidate'] or row['independent_trip_verified'])
        with self.assertRaises(ValueError):
            run(0, 1, 0x26a0)

    def test_array_release_between_slot_loads(self):
        def run(generation, address):
            return Hal.replay_smb_array_exit(platform=31, owner=(address, 1), children=(0, -1, None),
                    clear=(address, 1), free=(address, generation), revoke=(address, 1), readers=1)
        row = run(2, 0x60333000)
        self.assertTrue(row['child_error'] and row['heap_path'])
        self.assertEqual(row['reported_status'], 0)
        self.assertFalse(row['same_owner'] or row['retirement_verified'])
        for boundary in (0x60332ed8, 0x603d3ed8):
            self.assertFalse(run(1, boundary)['heap_path'])

    def test_reply_transport_intent_and_channel_lifetime(self):
        def run(transition, intents, result, generation=1):
            return Hal.replay_reply_transport(endpoint=(3, 1), current=(3, generation),
                    transition=transition, intents=intents, result=result, allocated=(4, 1),
                    dispatched=(4, 1), sent=(4, 1), previous=None, written=50, status=0)
        self.assertEqual(run(0, (0,)*6, 0)['method'], 260)
        self.assertFalse(run(0, (0,)*6, 0, 2)['candidate'])
        self.assertFalse(run(0, (0, 5), 0)['candidate'])
        self.assertEqual(run(0, (0,)*6, 255)['send_status'], -1)
        self.assertFalse(run(0, (0,)*6, 256)['candidate'])
        for state in (1, 2):
            self.assertIsNone(run(state, (), None)['method'])
        with self.assertRaises(ValueError):
            run(0, (1, 0), 0)

    def test_virq20_rereads_event_in_work(self):
        def run(code, queued=True, gen=1):
            return Hal.replay_p9415_irq(posted=(1, 1), observed=(1, gen), queued=queued, code=code, flag=True)
        self.assertTrue(run(4)['cancel_requested'])
        self.assertFalse(run(4)['mode_query'] or run(4, gen=2)['event_matches'])
        self.assertTrue(run(1, False)['mode_query'])
        self.assertFalse(run(1)['event_matches'] or run(None)['mode_query'])

    def test_tracker_free_requires_separate_revocation(self):
        def run(slot, readers=0, joined=True):
            return Hal.replay_tracker_revoke(owner=(20, 1), slot=slot, readers=readers, joined=joined, drained=True)
        self.assertTrue(run((20, 2))['aliases_freed_address'])
        for row in (run((20, 1)), run(None, 1), run(None, joined=False)):
            self.assertFalse(row['retirement_candidate'])
        self.assertTrue(run(None)['retirement_candidate'])

    def test_trace_dynamic_collision_chain(self):
        import struct
        from ota_policy import trace_symbol_index
        image = bytearray(0x1f3100)
        base = 0x1e9004
        struct.pack_into('<II', image, base, 1706, 1706)
        struct.pack_into('<I', image, base+8+676*4, 1316)
        link = base+8+(1706+1316)*4
        struct.pack_into('<I', image, link, 695)
        struct.pack_into('<I', image, 0x1ef0cc, 6)
        name = b'qurt_trace_get_marker'
        image[0x1f2ffc:0x1f2ffc+7+len(name)] = b'floor\0'+name+b'\0'
        self.assertEqual(trace_symbol_index(image, name), 0x1ef0cc)
        for bad in (0, 1316, 1706):
            struct.pack_into('<I', image, link, bad)
            with self.assertRaises(ValueError):
                trace_symbol_index(image, name)

    def test_mutex_priority_and_stale_wake(self):
        def run(wake, loaded=7):
            return Hal.replay_mutex_wait(address=0xf03d6270, ssr=0x300, expected=7, loaded=loaded,
                    arrivals=(((1, 1), 50), ((2, 1), 4), ((3, 1), 4)), wake=wake)
        row = run((2, 1))
        self.assertEqual(row['order'], ((2, 1), (3, 1), (1, 1)))
        self.assertTrue(row['wake_matches'])
        self.assertFalse(run((2, 2))['wake_matches'] or row['acquisition_verified'])
        with self.assertRaises(ValueError):
            run((2, 1), 254)

    def test_l2_range_cap_and_partial_release(self):
        def run(size, release, result=0):
            return Hal.replay_l2_pair(start=0x100000, size=size, release=release,
                    lock_status=result, unlock_status=None if result else 0)
        self.assertTrue(run(524288, 524288)['paired'])
        self.assertFalse(run(524320, 524288)['paired'])
        self.assertEqual(run(128, 64)['release_address'], 0x100040)
        self.assertEqual(run(32, 64)['release_address'], 0x100000)
        self.assertIsNone(run(1, 32, 32)['release_address'])
        with self.assertRaises(ValueError):
            run(1, 32)

    def test_firmware_state_and_callback_context(self):
        def run(site, state, generation=1, context=1):
            return Hal.replay_fw_completion(site=site, waiter=(1, 1), signal=(1, generation),
                    private=(1, 1), registered=((2, 1), (3, 1)), invoked=((2, 1), (3, context)), state=state)
        for site in (0x8d3fdc, 0x8d4f5c):
            self.assertTrue(run(site, 2)['completion_candidate'])
            for row in (run(site, 2, 2), run(site, 2, context=2), run(site, 3)):
                self.assertFalse(row['completion_candidate'])
        for site in (0x8d3cfc, 0x8d4d54, 0x8d4f20):
            self.assertFalse(run(site, 2)['completion_candidate'])

    def test_platform_method_output_and_config_failure(self):
        def run(subtype, value, platform=11, query=0, read=0):
            return Hal.replay_smb139x_config(platform=platform, platform_status=query,
                    subtype=subtype, config_byte=value, read_status=(0, 0, read),
                    existing=None, allocated=(8, 1) if platform in (11, 31) else None)
        for bits, expected in enumerate((1, 0, 2, 0)):
            row = run(71, (bits << 6) | 63)
            self.assertEqual((row['register'], row['config24']), (0x4f43, expected))
            self.assertEqual(row['entry'], 0x84750 if expected == 1 else 0x84c30)
        self.assertEqual(run(50, 3, 31)['entry'], 0x84750)
        self.assertEqual(run(50, 2, 8)['entry'], 0x83b90)
        self.assertTrue(run(50, 1)['route_candidate'])
        for row in (run(50, 1, query=-5), run(71, 0, read=513), run(71, 0, 0)):
            self.assertFalse(row['route_candidate'] or row['live_selection_verified'])

    def test_smb_array_constructor_reentry(self):
        def run(existing, allocated):
            return Hal.replay_smb139x_config(platform=31, platform_status=0, subtype=50,
                    config_byte=1, read_status=(0, 0, 0), existing=existing, allocated=allocated)
        old = run((4096, 1), None)
        self.assertEqual((old['array_failure'], old['array']), (512, (4096, 1)))
        self.assertFalse(old['route_candidate'])
        self.assertEqual(run(None, None)['array_failure'], 517)
        with self.assertRaises(ValueError):
            run((4096, 1), (4096, 2))

    def test_writable_smb_gate_read_failure(self):
        for subtype, reg in ((53, 0x2672), (57, 0x2672), (89, 0x2372), (90, 0x2372),
                             (91, 0x2372), (84, None)):
            row = Hal.replay_smb139x_gate(subtype=subtype, status=0, value=2)
            self.assertEqual(row['register'], reg)
            self.assertFalse(row['may_query'] or row['independent_trip_verified'])
        error = Hal.replay_smb139x_gate(subtype=89, status=514, value=None)
        clear = Hal.replay_smb139x_gate(subtype=89, status=0, value=0)
        self.assertEqual(error['slot140'], clear['slot140'])
        self.assertTrue(error['may_query'] and error['read_failed'])
        self.assertFalse(error['independent_trip_verified'])

    def test_opcode73_reused_word_and_reply_generation(self):
        def run(written, status, gen=1):
            return Hal.replay_smb139x_reply(allocated=(8, 1), dispatched=(8, 1), sent=(8, gen),
                    previous=2000, written=written, status=status)
        self.assertEqual(run(2, 0)['reply_word'], 2000)
        stale = run(None, 513)
        self.assertEqual(stale['reply_word'], 2000000)
        self.assertFalse(stale['candidate'] or run(None, 0)['candidate'])
        self.assertIsNone(run(2, 0, 2)['reply_word'])

    def test_rx_readers_error_paths(self):
        for site in (0x83090, 0x8819c, 0x6ccc0, 0x6d5c8):
            row = Hal.replay_rx_reader(caller=site, stack_word=3, provider=(1, 1),
                    snapshots=(((1, 1), 2, 2, ((0x88, -5),)),))
            self.assertIsNone(row['usable_output'])
            self.assertIs(row['unchecked_range_branch'], True if site in (0x83090, 0x8819c) else None)
        with self.assertRaises(ValueError):
            Hal.replay_rx_reader(caller=0, stack_word=0, provider=(1, 1), snapshots=())

    def test_tracker_publication_and_timeout(self):
        def run(global_slot, reader, timeout, pending):
            return Hal.replay_tracker_publish(tracker=(8, 2), published=global_slot, consumed=reader,
                    queue_allocated=False, timed_out=timeout, pending=pending)
        self.assertFalse(run(None, None, None, None)['ready_written'])
        self.assertFalse(run((8, 1), (8, 2), True, False)['same_owner'])
        row = run((8, 2), (8, 2), True, True)
        self.assertTrue(row['cancel_sync_called'])
        self.assertFalse(row['queue_present'] or row['drain_verified'])
        with self.assertRaises(ValueError):
            run((8, 2), None, False, False)

    def test_trap86_unlock_range(self):
        def run(ptr, size):
            return Hal.replay_l2_trap(operation=9, address=ptr, length=size)
        self.assertEqual(run(1, 32)['wrapper_status'], 32)
        self.assertFalse(run(32, 0)['range_call'])
        self.assertFalse(run(0xffffffe0, 32)['range_call'])
        row = run(4096-32, 64)
        self.assertEqual((row['trap'], row['pages'], row['lines']), (86, 2, 2))
        self.assertFalse(row['lock'] or row['release_verified'])
        self.assertEqual(run(32, 32)['first_line'], 0)

    def test_directory_allocation_after_lock_failure(self):
        def run(status):
            return Hal.replay_directory_mutex(lock_result=status, unlock_result=0, locked=(1, 1),
                    allocated=(1, 1), unlocked=(1, 1), callbacks=(0xf0112178, 0xf011218c))
        self.assertTrue(run(0)['paired_candidate'])
        failed = run(47)
        self.assertTrue(failed['allocation_called'] and failed['lock_failed'])
        self.assertFalse(failed['paired_candidate'] or failed['exclusion_verified'])

    def test_busy_work_triple_and_pending_bypass(self):
        key = ((1, 1), (2, 1), (3, 1))
        def run(busy, pending=False):
            return Hal.replay_fw_busy_worker(requested=key, busy=busy,
                    old_pending=pending, linked=None if pending else True)
        self.assertTrue(run(key)['same_generation'])
        for i in range(3):
            stale = run(key[:i]+((i+1, 2),)+key[i+1:])
            self.assertTrue(stale['busy_address_match'])
            self.assertFalse(stale['same_generation'] or stale['worker_release_verified'])
            self.assertFalse(run(key[:i]+((9, 1),)+key[i+1:])['busy_address_match'])
        self.assertFalse(run(None, True)['helper_called'])
        with self.assertRaises(ValueError):
            run(key, True)

    def test_smb139x_constructor_ownership(self):
        def run(layout, index, statuses=(), gen=1):
            return Hal.replay_smb139x_binding(layout=layout, index=index, selector=89,
                    owner=(100, 1), reader=(100+360*index, gen), statuses=statuses)
        self.assertEqual(run('device7', 0)['method'], 0x1f75f0)
        for i in (0, 1):
            ab = run('pair_ab', i)
            self.assertEqual((ab['initial_suffix'], ab['status']), (65+i, 513))
            self.assertFalse(ab['sampled'])
            pair = run('pair_01', i, (0,)*5)
            self.assertTrue(pair['sampled'])
            self.assertIsNone(pair['channel'])
            self.assertFalse(run('pair_ab', i, gen=2)['owner_matches'])
        with self.assertRaises(ValueError):
            run('device7', 0, (0,)*5)
        with self.assertRaises(ValueError):
            run('pair_01', 1, (0,)*5, gen=2)

    def test_smb139x_operation_one_scales_stale_word(self):
        def run(key, address, word, live=True):
            return Hal.replay_smb139x_request(key=key, address=address, output_word=word,
                    records=((True, 7, 52), (live, 7, 53)), platform=11, config24=1, selector=89,
                    owner=(100, 1), reader=(460, 1) if word is not None else None, statuses=())
        row = run(263, 53, 0xffffffff)
        self.assertEqual((row['index'], row['status'], row['scaled_word']), (1, 513, 2**32-1000))
        self.assertFalse(row['output_verified'] or row['release_allowed'])
        self.assertIsNone(run(7, 53, None)['index'])
        self.assertIsNone(run(263, 53, None, False)['scaled_word'])
        with self.assertRaises(ValueError):
            run(263, 52, 1)

    def test_ready_flag_survives_failed_constructor_tail(self):
        init = Hal.replay_smb139x_ready(port=7, address=52, accumulated=0, final=-5)
        self.assertEqual(init['status'], -5)
        row = Hal.replay_smb139x_request(platform=11, config24=1, key=263, address=52,
                records=(init['record'], (False, 7, 53)), selector=89, owner=(8, 3),
                reader=(8, 3), statuses=(), output_word=2)
        self.assertEqual((row['index'], row['status']), (0, 513))
        self.assertFalse(init['hardware_verified'] or row['output_verified'])

    def test_smb139x_platform_gate(self):
        def run(platform, config):
            return Hal.replay_smb139x_request(platform=platform, config24=config, key=256, address=9,
                    records=((True, 0, 9), (True, 0, 11)), output_word=21, selector=89,
                    owner=(100, 1), reader=(100, 1), statuses=(0,)*5)
        row = run(31, 0)
        self.assertEqual((row['scaled_word'], row['initial_role']), (21000, 0))
        self.assertIsNone(row['channel'])
        for args in ((8, 0), (31, 1)):
            with self.assertRaises(ValueError):
                run(*args)

    def test_device7_role_store_after_error(self):
        for selector, pc in ((76, 0x1fd6c0), (89, 0x1fd6c0), (71, 0x1f6370)):
            for request in (0, -1):
                row = Hal.replay_device7_role(selector=selector, request=request, write_status=-5)
                self.assertEqual((row['writer'], row['cached_role']), (pc, request+1))
                self.assertFalse(row['hardware_verified'])
                self.assertIsNone(row['channel'])

    def test_rx_partial_refill_and_late_publication(self):
        child = (2, 1)
        def run(*snapshots):
            return Hal.replay_rx_refill(provider=child, snapshots=snapshots)
        first = (child, 1, 1, ((0x88, 49), (0x84, -5)))
        self.assertIsNone(run(first)['output'])
        self.assertEqual(run(first, (child, 1, 1, ((0x84, 22),)))['output'], 3)
        stale = (child, 1, 2, ((0x84, 22),))
        self.assertEqual(run(first, stale)['mode'], 0)
        self.assertTrue(run(first, ((2, 2), 1, 1, ()))['discarded'])
        with self.assertRaises(ValueError):
            run(first, stale, (child, 2, 2, ((0x84, 22),)))

    def test_tracker_early_worker_and_rollback(self):
        def run(failure, ptr, ready=False, rechecked=False):
            return Hal.replay_tracker_start(failure=failure, subscription=ptr, stopped=False,
                    ready=ready, rechecked=rechecked, phase='wake')
        self.assertTrue(run('notify', 1)['waiting'])
        self.assertTrue(run('notify', 1, True, True)['early_processing'])
        self.assertFalse(run('notify', 1, True)['early_processing'])
        self.assertTrue(run('notify', 2**64-4096)['unsubscribe'])
        self.assertFalse(run('subscribe', 1)['unsubscribe'])
        for ptr in (0, 2**64-4095, 2**64-1):
            self.assertFalse(run('notify', ptr)['unsubscribe'])

    def test_trace_raw_marker_rejected_by_reader(self):
        for lane in range(4):
            def read(token):
                return Hal.replay_marker_input(htid=lane, size=1024, cursor=0, tags=b'',
                        before=2, after=2, token=token)
            valid = read(lane << 29)
            self.assertTrue(valid['valid'])
            raw = read(valid['marker'])
            self.assertTrue(raw['raw_matches'])
            self.assertFalse(raw['valid'] or raw['conversion_verified'])

    def test_heap_middle_reload(self):
        row = Hal.replay_heap_callbacks(locked=(8, 1), allocated=(8, 2), unlocked=(8, 1),
                callbacks=(0xf0112178, 0xf011218c))
        self.assertEqual(row['shared_argument'], 0xf03d6270)
        self.assertFalse(row['same_descriptor'] or row['exclusion_verified'])

    def test_unlock_needs_separate_interval(self):
        def run(locked, first, last):
            return Hal.replay_l2_release(first=1, last=2, locked_lines=locked, probe=1,
                    low=7 << 24, high=0, ssr=0x300, selector=2, restored_ssr=None,
                    unlock_first=first, unlock_last=last)
        self.assertFalse(run(128, None, None)['range_matches'])
        self.assertFalse(run(127, 1, 2)['range_matches'])
        self.assertFalse(run(128, 2, 3)['range_matches'])
        self.assertTrue(run(128, 1, 2)['range_matches'])
        self.assertFalse(run(128, 1, 2)['release_verified'])

    def test_pending_does_not_transfer_drops(self):
        work = (64, 3)
        drops = ('device', 'module', 'name', 'work')
        def run(previous, completed=None, cleanup=()):
            return Hal.replay_fw_pending(descriptor=work, previous=previous,
                    completed=completed, cleanup=cleanup)
        self.assertTrue(run(None)['helper_called'])
        self.assertFalse(run(work)['helper_called'])
        self.assertEqual(run(work)['outstanding'], drops)
        self.assertEqual(run(work, work, drops)['outstanding'], ())
        self.assertEqual(run(work, (64, 2), drops)['outstanding'], drops)
        self.assertEqual(run((64, 2), work, drops)['outstanding'], drops)
        with self.assertRaises(ValueError):
            run(work, work, ('module',))

    def test_tracker_parent_and_exit(self):
        def run(route, exit_id=None, worker=None, events=()):
            return Hal.replay_tracker_teardown(tracker=(1, 1), monitor_slot=(1, 1), buffer=(2, 1),
                    worker_buffer=worker, worker_exit=exit_id, route=route,
                    events=tuple((op, (1, 1)) for op in events))
        self.assertTrue(run('create_error')['retirement_matches'])
        self.assertFalse(run('registration_error')['retirement_matches'])
        stops = ('stop_request', 'stop_confirmed')
        self.assertTrue(run('remove', (1, 1), (2, 1), stops)['retirement_matches'])
        self.assertFalse(run('remove', (1, 2), (2, 1), stops)['retirement_matches'])
        self.assertFalse(run('remove', (1, 1), (2, 2), stops)['retirement_matches'])

    def test_trace_marker_is_not_reader_token(self):
        def run(vector, **scan):
            return Hal.replay_trace_traps(vector=vector, marker_base=0xfe007380, saved_pc=256, **scan)
        self.assertFalse(run(2)['direct'])
        for v in (0, 1):
            row = run(v, token=3 << 29, htid=3, size=1024, cursor=528, tags=bytes([28])*32,
                      before=2, after=2)
            self.assertEqual((row['marker'], row['return_pc']), (0x5e007398, 252))
            self.assertFalse(row['marker_matches'] or row['resumed'])

    def test_directory_heap_selection(self):
        def run(split, size, ptr):
            return Hal.replay_directory_heap(config24=4096, config25=8192, config26=128,
                    config27=size, config30=split, bound=2, allocation=ptr, before=(1, 1), after=(1, 2))
        self.assertEqual(run(0, 128, 4096)['request'], 55)
        self.assertTrue(run(1, 0, 4096)['fallback'])
        self.assertTrue(run(1, 128, 0)['allocation_failed'])
        row = run(1, 71, 8192)
        self.assertTrue(row['inside'])
        self.assertFalse(row['same_heap'] or run(1, 70, 8192)['inside'])
        with self.assertRaises(ValueError):
            run(1, 128, 0xffffffff)

    def test_disconnect_window_and_replaced_rx(self):
        def run(phase, table=1, child=1, **sample):
            return Hal.replay_rx_disconnect(table=(1, 1), child=(2, 1), reloaded_table=(1, table),
                    reloaded_child=(2, child), phase=phase, **sample)
        self.assertEqual(run('irq19', cached_mode=49, cached_power=22, reads=())['output'], 3)
        self.assertTrue(run('irq7', cached_mode=0, cached_power=0, reads=((0x88, 4),))['cleared'])
        self.assertFalse(run('irq7', child=2)['provider_matches'])
        self.assertIsNone(run('irq19', table=2)['output'])
        with self.assertRaises(ValueError):
            run('cleared', cached_mode=49, cached_power=22, reads=())

    def test_l2_range_retry(self):
        def run(lines, restored=None):
            return Hal.replay_tlb_range(first=1, last=2, locked_lines=lines, probe=1, low=5 << 24,
                    high=0, ssr=0x300, selector=2, restored_ssr=restored)
        self.assertEqual(run(64)['retry_address'], 8192)
        self.assertFalse(run(127)['sync_reached'])
        self.assertTrue(run(128, 0x300)['sync_reached'])
        with self.assertRaises(ValueError):
            run(127, 0x300)

    def test_firmware_worker_reference_release(self):
        def run(stage, queued, cleanup, invoked=None):
            return Hal.replay_fw_registration(stage=stage, uevent=True, queued=queued, callback=(2, 1),
                    invoked=invoked, returned=invoked is not None, cleanup=cleanup)
        self.assertTrue(run('module', None, ('name', 'work'))['rollback_complete'])
        self.assertEqual(run('enqueue', False, ())['status'], 0)
        self.assertFalse(run('enqueue', False, ())['worker_released'])
        row = run('enqueue', True, ('device', 'module', 'name', 'work'), (2, 1))
        self.assertTrue(row['worker_released'] and row['callback_matches'])
        self.assertFalse(row['firmware_release_verified'])
        with self.assertRaises(ValueError):
            run('enqueue', True, ('module',), (2, 1))

    def test_sc8547d_local_selector_and_irq(self):
        absent = Hal.replay_sc8547d_irq(source='interrupt', local_phy=False, chip_free=None,
                    probe_read=None, registered=None, checked=None, dispatched=None)
        self.assertFalse(absent['registration_attempted'])
        for path in ('interrupt', 'disable'):
            row = Hal.replay_sc8547d_irq(source=path, local_phy=True, chip_free=True, probe_read=0,
                    registered=True, checked=(3, 1), dispatched=(3, 1), result=10,
                    data=bytes([8])+bytes(8)+bytes([1]), previous=0, pending=0)
            self.assertEqual((row['mirror'], row['cached']), (8, 1))
            self.assertFalse(row['independent_trip_verified'])

    def test_smb139x_roles_and_restore_status(self):
        def run(roles, suffix, statuses=(0,)*5):
            return Hal.replay_smb139x_isns(selector=89, roles=roles, suffix=suffix, statuses=statuses)
        self.assertEqual(run((0,), 65)['channel'], 55)
        row = run((1, 1), 66, (0, 0, 0, 0, -5))
        self.assertEqual((row['channel'], row['status']), (56, -5))
        self.assertFalse(row['independent_trip_verified'] or row['shunt_verified'])
        self.assertEqual(run((4, 4), None, ())['status'], 513)
        with self.assertRaises(ValueError):
            run((0, 1), 65)

    def test_refresh_sources_keep_read_mirror_stale(self):
        def run(pc):
            return Hal.replay_refresh_source((11, 1), pc=pc, output=None, borrowed=True)
        self.assertEqual(run(0x146b78)['stale_slots'], (104,))
        for pc in (0x147118, 0xa79cc, 0x156eec, 0x157adc):
            row = run(pc)
            self.assertEqual(row['stale_slots'], ())
            self.assertTrue(row['stale_copy'])
        with self.assertRaises(ValueError):
            run(0x146b74)

    def test_stop_request_racing_tracker_retry(self):
        def run(*events):
            return Hal.replay_producer_drain((1, 2), path='tracker',
                    events=tuple((op, (1, 2)) for op in events))
        prefix = ('stop_request', 'queue', 'start', 'stop_confirmed', 'retry')
        self.assertTrue(run(*prefix, 'finish')['pending'])
        self.assertFalse(run(*prefix, 'cancel_pending')['drain_matches'])
        self.assertTrue(run(*prefix, 'finish', 'cancel_pending')['drain_matches'])
        row = run(*prefix, 'release', 'finish', 'cancel_pending')
        self.assertTrue(row['premature_release'])
        self.assertFalse(row['drain_matches'] or row['release_allowed'])

    def test_rx_cancel_pending_does_not_join_running(self):
        owner = (12, 4)
        events = tuple((op, owner) for op in ('queue', 'start', 'queue', 'cancel_pending', 'stop_confirmed'))
        row = Hal.replay_producer_drain(owner, path='rx', events=events)
        self.assertTrue(row['running'])
        self.assertFalse(row['drain_matches'])
        for event in [('finish', (12, 3)), ('queue', owner), ('retry', owner)]:
            with self.assertRaises(ValueError):
                Hal.replay_producer_drain(owner, path='rx', events=events+(event,))

    def test_scheduler_tag_window(self):
        def run(offset, cursor, tags, epoch=8):
            return Hal.replay_ring_reader(token=(3 << 29)+offset, htid=3, size=1024,
                                          cursor=cursor, tags=tags, before=8, after=epoch)
        for tag in (0, 1, 9):
            self.assertTrue(run(0, 16, bytes([tag]))['hit'])
        self.assertFalse(run(0, 32, bytes([10, 28]))['hit'])
        self.assertFalse(run(0, 16, bytes([0]), 9)['same_epoch'])
        self.assertEqual(run(1, 16, b'')['result'], run(0, 16, bytes([9]))['result'])
        row = run(0, 528, bytes([28])*32)
        self.assertEqual((row['count'], row['rewind'], row['next_token']), (32, 4, (3 << 29)+512))
        self.assertEqual(run(1008, 16, bytes([28]))['next_token'], 3 << 29)
        self.assertFalse(run(1, 16, b'')['valid'])
        self.assertFalse(run(1 << 29, 0, b'')['valid'])
        self.assertFalse(run(0, 0, b'')['execution_verified'])
        with self.assertRaises(ValueError):
            run(0, 16, b'')

    def test_scheduler_saved_target_and_published_generation(self):
        args = dict(thread=(1, 5), selected=(1, 5), published=(1, 5), saved=0xfe0018c4,
                    jumped=0xfe0018c4, outgoing=3, enabled=True, slow=True, saved_pc=0xf00422cc,
                    returned_pc=None, service_result=None, backing=(9, 1), status=0,
                    record=(9, 1), allocator_returned=True,
                    ring=dict(path=0x2540, mask=0, size=32, cursor=16, before=4, after=4))
        row = Hal.replay_scheduled_target(**args)
        self.assertTrue(row['target_matches'])
        self.assertFalse(row['execution_verified'] or row['close_matches'])
        for change in (dict(selected=(1, 6)), dict(published=(1, 6)), dict(jumped=0xfe0018c8)):
            self.assertFalse(Hal.replay_scheduled_target(**dict(args, **change))['target_matches'])

    def test_directory_fill_alignment_and_aliases(self):
        def run(bound, split, second=0x1000):
            return Hal.replay_directory_zero(allocation=0xfe006fe1, bound=bound, split=split,
                                              entries=5, second=second)
        self.assertEqual(run(0, False)['spans'][0], (0xfe006fe8, 16))
        self.assertEqual(run(0, True, 0xf04a9114)['hits'], (0xfe007000, 0xf04a9124))
        self.assertEqual(run(0, False, 0xf04a9110)['hits'], ())
        with self.assertRaises(ValueError):
            run(0xffffffff, False)

    def test_p9415_epp_thresholds_and_cache(self):
        for raw, power, output in ((0, 10, 4), (19, 10, 4), (20, 20, 2), (21, 20, 2),
                                   (22, 22, 3), (30, 22, 3), (255, 22, 3)):
            row = Hal.replay_p9415_mode(cached_mode=0, cached_power=0, reads=((0x88, 49), (0x84, raw)))
            self.assertEqual((row['power'], row['output']), (power, output))
            cached = Hal.replay_p9415_mode(cached_mode=49, cached_power=power, reads=())
            self.assertEqual(cached['output'], output)
            self.assertFalse(cached['bus_reads'] or cached['hardware_verified'])
        self.assertEqual(Hal.replay_p9415_mode(cached_mode=4, cached_power=0, reads=())['output'], 1)
        with self.assertRaises(ValueError):
            Hal.replay_p9415_mode(cached_mode=49, cached_power=22, reads=((0x84, 20),))

    def test_p9415_second_read_failure_keeps_mode(self):
        row = Hal.replay_p9415_mode(cached_mode=0, cached_power=0, reads=((0x88, 49), (0x84, -5)))
        self.assertEqual((row['status'], row['mode'], row['power'], row['output']), (-5, 49, 0, None))
        self.assertEqual(Hal.replay_p9415_mode(cached_mode=49, cached_power=0,
                                               reads=((0x84, 20),))['output'], 2)

    def test_pinned_tlb_decoder_normal_return(self):
        for value in range(16):
            row = Hal.replay_tlb_entry(probe=255, low=value << 24, high=0xc0000000,
                                       ssr=0x300, selector=1, restored_ssr=0x300)
            self.assertEqual(row['range_call'], value in (5, 7))
            self.assertEqual(row['flags'], 0xc0000 | (value << 8))
            self.assertFalse(row['fatal_path'] or row['mapping_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_tlb_entry(probe=256, low=0, high=0, ssr=0, selector=0, restored_ssr=0)

    def test_firmware_consumers_reject_short_or_wrong_generation(self):
        args = dict(wait=1, state=2, teardown=('del', 'put'), request=(5, 4), private=(5, 4),
                    length=16384, data=True, state_at_lock=2, received=(5, 4), path='wireless')
        def run(**changes):
            return Hal.replay_firmware_consumer(**dict(args, **changes))
        self.assertTrue(run()['version_check_candidate'])
        for change in (dict(length=16383), dict(data=False), dict(received=(5, 3)), dict(path='async')):
            self.assertFalse(run(**change)['version_check_candidate'])
        row = run(path='async', received=None, state_at_lock=3)
        self.assertTrue(row['argument_matches'] and row['null_callback'])
        self.assertFalse(row['transfer_allowed'] or row['consumer_verified'])

    def test_cp_mirror_and_return_byte_are_distinct(self):
        def sample(data, previous=0, pending=0):
            return Hal.replay_cp_status(result=len(data) if data is not None else -5,
                                        data=data or b'', previous=previous, pending=pending)
        row = sample(bytes([8])+bytes(8)+bytes([1]), pending=0x81)
        self.assertEqual((row['mirror'], row['cached'], row['flags'], row['pending_after']), (8, 1, 0x88, 1))
        stale = sample(None, row['mirror_after'], row['pending_after'])
        self.assertEqual((stale['flags'], stale['cached']), (8, 255))
        self.assertFalse(stale['mirror_updated'] or stale['independent_trip_verified'])
        short = sample(bytes([8]))
        self.assertEqual((short['flags'], short['cached']), (8, 0))
        self.assertFalse(short['complete'] or short['release_allowed'])

    def test_additional_trip_and_shunt_names(self):
        for marker in (b'usb-input-trip-latched', b'vbus_trip_irq_count',
                       b'ibus-sns-resistor-uohm', b'usb_input_shunt_gain_ppm'):
            with self.assertRaises(ValueError):
                check_input_markers(marker, 'test')

    def test_refresh_does_not_revoke_borrow(self):
        def run(notify, string, reader=()):
            return Hal.replay_string_borrow((5, 1), previous_slot=True,
                    events=reader + (('refresh', None, notify, string), 'release') + (('copy',) if reader else ()))
        self.assertTrue(run(True, True)['retired'])
        for flags in ((False, True), (True, False)):
            self.assertEqual(run(*flags)['stale_slots'], (104,))
        self.assertTrue(run(True, True, (('read', 96),))['stale_copy'])
        with self.assertRaises(ValueError):
            Hal.replay_string_borrow((5, 1), previous_slot=True,
                                     events=(('refresh', (5, 2), True, True),))

    def test_timeout_can_skip_running_retry(self):
        def run(pending, result, stopped, drained):
            return Hal.replay_upload_timeout(request=(9, 2), initial_queue=True, attempts=((-5, True),),
                    completion=None, wait=0, pending=pending, cancel_result=result, stopped=stopped, drained=drained)
        self.assertFalse(run(False, None, False, None)['cancel_called'])
        self.assertFalse(run(True, True, False, (9, 2))['drain_matches'])
        self.assertFalse(run(True, True, True, (9, 1))['drain_matches'])
        self.assertTrue(run(True, False, True, (9, 2))['drain_matches'])
        with self.assertRaises(ValueError):
            run(False, True, True, (9, 2))

    def test_header_only_event_never_imports_wrapped_payload(self):
        def run(path, halves, end=7):
            return Hal.replay_scheduler_ring(path=path, mask=0xffffffff, size=16, cursor=0,
                                             before=7, after=end, halves=halves)
        row = run(0x2540, (7, 6))
        self.assertEqual((row['tag'], row['next_cursor']), (0x81c, 0))
        self.assertTrue(row['stable_sample'])
        self.assertFalse(run(0x2540, (7, 7))['payload_matches'])
        for halves in ((6, 7), (7, None), None):
            self.assertFalse(run(0x2b4c, halves)['stable_sample'])
        self.assertTrue(run(0x2bf0, (7, 7))['stable_sample'])
        self.assertFalse(run(0x2bf0, (7, 7), 8)['stable_sample'])

    def test_slow_tail_can_select_reused_thread(self):
        ring = dict(path=0x2540, mask=1 << 28, size=32, cursor=16, before=4, after=4, halves=(4, 3))
        args = dict(thread=(8, 1), outgoing=12, ring=ring, enabled=True, slow=True, saved_pc=0xf00422cc,
                    returned_pc=0xf00422cc, service_result=0, backing=(9, 1), status=0,
                    record=(9, 1), allocator_returned=True)
        row = Hal.replay_slow_schedule(selected=(8, 2), **args)
        self.assertTrue(row['event_matches'])
        self.assertFalse(row['same_thread'] or row['close_matches'])
        self.assertEqual(Hal.replay_slow_schedule(selected=None, **args)['schedule']['target'], 0x2b6c)
        self.assertFalse(Hal.replay_slow_schedule(selected=(8, 1), **args)['chain_matches'])

    def test_tlb_decode_failure_precedes_restore(self):
        args = dict(ssr=0x900, selector=3, probe=1, decode_result=-1)
        row = Hal.replay_context_probe(restored_ssr=None, **args)
        self.assertTrue(row['fatal_path'] and row['restore_unconfirmed'])
        self.assertFalse(row['restore_reached'])
        with self.assertRaises(ValueError):
            Hal.replay_context_probe(restored_ssr=0x900, **args)
        miss = Hal.replay_context_probe(ssr=0x900, selector=3, probe=256,
                                        decode_result=None, restored_ssr=0x900)
        self.assertTrue(miss['restored'])
        self.assertFalse(miss['fatal_path'])

    def test_cache_snapshot_aliases_and_adjacent_words(self):
        for base in (0xfe007000, 0xf04a9124):
            def run(offset, value, observed):
                return Hal.replay_cache_copy(base=base, source=base-4, target=base+offset,
                        snapshot=bytes(4)+value.to_bytes(4, 'little'), initial=40, observed=observed)
            self.assertTrue(run(4, 40, 40)['unchanged'])
            row = run(0, 40, 0)
            self.assertTrue(row['aliases'] and row['reads_bound'] and row['matches'])
            self.assertFalse(row['unchanged'] or row['writer_verified'])
            with self.assertRaises(ValueError):
                run(0, 41, 0)

    def test_mode_output_used_despite_error(self):
        def run(count, mode, vote=None, cancel=None, enqueue=None):
            return Hal.replay_mode_loop(count=count, output=mode, status=-5, vote=vote,
                                        cancel=cancel, enqueue=enqueue)
        for mode in (None, 0, 1, 5):
            self.assertFalse(run(30, mode)['vote_checked'])
        self.assertFalse(run(29, 2)['vote_checked'])
        for mode in (2, 3, 4):
            row = run(30, mode, 1, True, False)
            self.assertTrue(row['retry_attempted'])
            self.assertFalse(row['read_succeeded'] or row['drained'] or row['retry_queued'])
        with self.assertRaises(ValueError):
            run(30, 2, 0, False, False)

    def test_firmware_assignment_rechecks_state_and_length(self):
        def run(**changes):
            args = dict(wait=1, state=2, teardown=('del', 'put'), request=(5, 4), private=(5, 4),
                        length=16, data=True, state_at_lock=2)
            return Hal.replay_firmware_assignment(**dict(args, **changes))
        self.assertTrue(run()['buffer_matches'])
        self.assertEqual(run(length=0)['assignment_status'], -2)
        self.assertEqual(run(state_at_lock=3)['assignment_status'], -2)
        for change in (dict(data=False), dict(state_at_lock=1), dict(private=(5, 3))):
            row = run(**change)
            self.assertEqual(row['assignment_status'], 0)
            self.assertFalse(row['buffer_matches'] or row['consumer_verified'])
        with self.assertRaises(ValueError):
            run(teardown=('del',))

    def test_additional_input_fault_and_calibration_identifiers(self):
        for marker in (b'usbin-ocp-latched-status', b'ibus_ocp_trip_count', b'usb-in-shunt-cal-uohm',
                       b'vbus_isense_resistor_nohm', b'usbin_shunt_offset_uv'):
            with self.assertRaises(ValueError):
                check_input_markers(marker, 'test')

    def test_scheduler_record_wrap_and_mask(self):
        def run(mask, epoch):
            return Hal.replay_scheduler_ring(path=0x2bf0, mask=mask, size=64, cursor=48,
                                             before=8, after=epoch)
        self.assertEqual(run(0, 8)['next_cursor'], 48)
        row = run(1 << 10, 8)
        self.assertEqual((row['offset'], row['next_cursor'], row['tag']), (48, 0, 0x80a))
        self.assertFalse(row['execution_verified'])
        self.assertFalse(run(1 << 10, 9)['stable_sample'])

    def test_trap_zero_return_needs_same_pc_and_handle(self):
        args = dict(enabled=True, slow=False, saved_pc=0xf00422cc, returned_pc=0xf00422cc,
                    service_result=0, backing=(8, 1), status=0, record=(8, 1), allocator_returned=True)
        run = Hal.replay_trap_close_feedback
        slow = run(**dict(args, slow=True))
        self.assertTrue(slow['slow_dispatch'])
        self.assertEqual(slow['saved_pc_offset'], 64)
        self.assertTrue(run(**args)['chain_matches'])
        for change in (dict(slow=True), dict(enabled=False), dict(service_result=-1),
                       dict(returned_pc=0xf00422d0), dict(record=(8, 2)), dict(allocator_returned=False)):
            self.assertFalse(run(**dict(args, **change))['chain_matches'])

    def test_partial_computed_bound_stores(self):
        base = 0xf04a9124
        def run(stores, result=8):
            return Hal.replay_bound_writes(base=base, stores=stores, initial=8, observed=result)
        self.assertTrue(run(((base+8, -4, bytes(4)),))['unchanged'])
        patch = (base-8, 7, bytes((2, 1, 1)))
        self.assertTrue(run((patch,), 257)['matches'])
        restored = run((patch, (base, 0, bytes((8, 0)))))
        self.assertTrue(restored['matches'])
        self.assertFalse(restored['unchanged'])
        with self.assertRaises(ValueError):
            run(((1, -2, b'x'),))

    def test_reader_drain_does_not_drain_wireless_work(self):
        owner = (5, 1)
        args = dict(created=1, expected=(3, 2), found=(3, 2), owner=owner, queued=True,
                    events=(('enter', 0, (1, 1)), ('deactivate', 0, None),
                            ('leave', 0, (1, 1)), ('drained', 0, None)),
                    finished=None, producers_stopped=True)
        row = Hal.replay_virq_handoff(**args)
        self.assertTrue(row['drain_matches'])
        self.assertFalse(row['handoff_matches'])
        for change in (dict(finished=(5, 2)), dict(finished=owner, producers_stopped=False)):
            self.assertFalse(Hal.replay_virq_handoff(**dict(args, **change))['handoff_matches'])
        args['finished'] = owner
        row = Hal.replay_wireless_followup(**args, camera_vote=1, retry_queue=False,
                                           worker=owner, force_vote=2, vote_result=-5)
        self.assertTrue(row['handoff_matches'] and row['mode_zero_call'])
        self.assertFalse(row['hardware_verified'] or row['release_allowed'])

    def test_context_restoration_and_probe_miss(self):
        def run(selector, probe, returned, restored):
            return Hal.replay_context_switch(ssr=0x80300, selector=selector, probe=probe,
                                            helper_returned=returned, restored_ssr=restored)
        self.assertFalse(run(0x83, 255, True, 0x300)['switched'])
        row = run(4, 256, True, 0x300)
        self.assertTrue(row['switched'] and row['restored'])
        self.assertIsNone(row['slot'])
        self.assertEqual(row['probe_error'], 12)
        self.assertTrue(row['restore_reached'])
        self.assertFalse(run(4, 15, False, None)['restore_reached'])
        self.assertFalse(run(4, 15, True, 0x400)['restored'])
        self.assertFalse(run(4, 15, False, None)['restored'])
        with self.assertRaises(ValueError):
            run(4, 15, False, 0x300)

    def test_firmware_wait_races_and_teardown(self):
        def run(wait, state, locked=None, **kwargs):
            return Hal.replay_firmware_wait(wait=wait, state=state, locked_state=locked, **kwargs)
        self.assertEqual(run(1, 3)['status'], -2)
        self.assertTrue(run(0, 1, 1)['complete_all'])
        late = run(0, 1, 2)
        self.assertFalse(late['complete_all'])
        self.assertEqual(late['status'], -110)
        self.assertEqual(run(-512, 1, 1)['status'], -4)
        self.assertEqual(run(1, 2, needs_buffer=True)['status'], -12)
        self.assertFalse(run(1, 2, teardown=('del',))['assign_candidate'])
        self.assertTrue(run(1, 2, teardown=('del', 'put'))['assign_candidate'])
        with self.assertRaises(ValueError):
            run(0, 1)
        with self.assertRaises(ValueError):
            run(1, 2, teardown=('put', 'del'))

    def test_error36_message_outlives_upload_copy_only_until_return(self):
        run = Hal.replay_error36
        self.assertIsNone(run(topic=False, subscriber=False)['free_site'])
        failed = run(topic=True, subscriber=True, read_status=-5)
        self.assertEqual((failed['publish_status'], failed['free_site']), (0, 0x147294))
        self.assertFalse(failed['temporary_freed'])
        args = dict(topic=True, subscriber=True, read_status=0, allocated=True, copied=True)
        timeout = run(**args, payload=b'abc\0tail', wait=0, pending=True)
        self.assertEqual(timeout['payload_bytes'], 3)
        self.assertTrue(timeout['temporary_freed'] and timeout['cancel_requested'])
        self.assertFalse(timeout['upload_verified'])
        self.assertEqual(run(**args, payload=b'x'*1023, wait=750)['payload_bytes'], 1023)
        for payload in (b'', b'x'*1024):
            with self.assertRaises(ValueError):
                run(**args, payload=payload, wait=1)

    def test_post_rte_retirement_is_separate_from_fetch(self):
        key = (12, 3)
        record = (4, key, 0x1000)
        def run(step):
            return Hal.replay_after_rte(caller=(5, 3), waiter=key, priorities=(3, 2), running=key,
                                        saved_pc=0xfe002a70, pc=0xfe002a70, trace=7, dispatch_id=4,
                                        execution=(4, key, 0xfe002a70), elr=0x1000, resumed=record,
                                        first_step=step)
        self.assertTrue(run(record)['retired_matches'])
        for step in (None, (3, key, 0x1000), (4, (12, 4), 0x1000), (4, key, 0x1004)):
            self.assertFalse(run(step)['retired_matches'])

        with self.assertRaises(ValueError):
            run((4, key, 0x1001))

    def test_close_return_requires_backing_identity(self):
        def run(route, status, record):
            return Hal.replay_close_return(backing=(6, 1), route=route, status=status,
                                           record=record, allocator_returned=True)
        self.assertTrue(run('local', 0, (6, 1))['chain_matches'])
        self.assertFalse(run('trap', None, None)['chain_matches'])
        self.assertFalse(run('local', 0, (6, 2))['chain_matches'])
        self.assertFalse(run('missing', -1, (6, 1))['close_matches'])
        with self.assertRaises(ValueError):
            run('missing', 0, (6, 1))

    def test_config_lookup_skip_reloads_bound(self):
        row = Hal.replay_config_iteration((8, 3, 3, 2), results=(-1, 5, 4), maximum=4)
        self.assertEqual(row['store_candidates'], (4,))
        self.assertEqual(row['skipped'], (1, 2))
        self.assertTrue(row['finished'])
        for results in ((), (-2,), (False,)):
            with self.assertRaises(ValueError):
                Hal.replay_config_iteration((1, 1), results=results, maximum=4)

    def test_partial_ic_drain_needs_matching_device_and_all_files(self):
        dev = (9, 2)
        enter, leave = ('enter', 0, (3, 1)), ('leave', 0, (3, 1))
        block, done = ('deactivate', 0, None), ('drained', 0, None)
        def run(events, found=dev):
            return Hal.replay_partial_drain(created=2, expected=dev, found=found, events=events)
        self.assertFalse(run((), None)['drain_matches'])
        self.assertFalse(run((), (9, 1))['drain_matches'])
        self.assertEqual(run((enter, block))['waiting'], (0,))
        self.assertFalse(run((enter, block, leave, done))['drain_matches'])
        self.assertTrue(run((enter, block, leave, done, ('deactivate', 1, None),
                             ('drained', 1, None)))['drain_matches'])
        for events in ((enter, block, done), (block, enter), (enter, ('leave', 0, (3, 2)))):
            with self.assertRaises(ValueError):
                run(events)

    def test_resume_probes_cannot_cross_translation_contexts(self):
        pages = ((0xfe102000, 0x9df02000, True), (0xfe124000, 0x9df24000, False),
                 (0xfe125000, 0x9df25000, False))
        probes = tuple((7, (3 << 20) | (page >> 12), i) for i, (page, _, _) in enumerate(pages))
        def run(records, ssr=0x300):
            return Hal.replay_resume_context(ssr=ssr, epoch=7, probes=records, mappings=pages,
                                             mode=1, selector_pa=0x9df02a84, flag_pa=0x9df25144,
                                             table_pa=0x9df24168, target=0xfe1029c0)
        self.assertTrue(run(probes)['context_matches'])
        self.assertFalse(run(probes, 0x200)['context_matches'])
        for tail in ((), (probes[0],), ((6, probes[2][1], 2),), ((7, probes[2][1], 0x80000000),)):
            self.assertFalse(run(probes[:2]+tail)['context_matches'])

    def test_full_loading_write_can_skip_abort(self):
        def run(state, after=3, wake=True, written=2):
            return Hal.replay_failure_store(state=state, state_after=after, completion=wake,
                                            fork='failed', opened=2, written=written,
                                            closed=(112, 116), store_seen=True)
        for state in (0, 1):
            self.assertTrue(run(state)['abort_matches'])
            self.assertFalse(run(state, wake=False)['abort_matches'])
            self.assertFalse(run(state, written=1)['abort_matches'])
        for state in (2, 3):
            row = run(state, state, False)
            self.assertTrue(row['terminal_skip'] and row['failure_marker_complete'])
            self.assertFalse(row['abort_matches'] or row['waiter_exit_verified'])

    def test_mms_nested_subscription_links(self):
        key = (80, 2)
        outer = ('link', key, False, 1)
        inner = ('link', key, True, 2)
        done = ('unlink', key, False, 1)
        run = Hal.replay_mms_links
        self.assertTrue(run((outer, inner, ('unlink', key, True, 2), done))['drained'])
        self.assertEqual(run((outer, ('link', key, False, 2)))['conflict'], 160)
        self.assertEqual(run((inner, ('link', key, True, 3)))['conflict'], 176)
        self.assertFalse(run((outer, ('link', (80, 3), True, 2)))['drained'])
        self.assertIsNone(run((outer, done, ('link', key, False, 3)))['conflict'])
        with self.assertRaises(ValueError):
            run((outer, ('unlink', (80, 3), False, 1)))

    def test_trace_before_jump_is_not_execution(self):
        waiter = (11, 1)
        def run(record):
            return Hal.replay_post_jump(caller=(9, 2), waiter=waiter, priorities=(3, 2),
                                        running=waiter, saved_pc=16, pc=16, trace=77,
                                        dispatch_id=5, execution=record)
        self.assertTrue(run((5, waiter, 16))['waiter_resumed'])
        for record in (None, (4, waiter, 16), (5, (11, 2), 16), (5, waiter, 20)):
            self.assertFalse(run(record)['waiter_resumed'])

    def test_waiter_must_reach_saved_elr(self):
        waiter = (11, 1)
        def run(record):
            return Hal.replay_waiter_rte(caller=(9, 2), waiter=waiter, priorities=(3, 2),
                                         running=waiter, saved_pc=0xfe002a70, pc=0xfe002a70,
                                         trace=None, dispatch_id=5, execution=(5, waiter, 0xfe002a70),
                                         elr=0x1000, resumed=record)
        self.assertTrue(run((5, waiter, 0x1000))['waiter_pc_matches'])
        for record in (None, (5, waiter, 0xfe002a70), (5, (11, 2), 0x1000), (4, waiter, 0x1000)):
            self.assertFalse(run(record)['waiter_pc_matches'])

    def test_config_cache_can_change_without_directory_store(self):
        def run(addr):
            return Hal.replay_config_consumers(8, 8, cached119=8, cached40=8, writes=((addr, 1),))
        self.assertFalse(run(0xfe007003)['slot_matches'])
        self.assertTrue(run(0xfe007003)['gate_matches'])
        self.assertFalse(run(0xf04a9124)['gate_matches'])
        self.assertTrue(run(0xf04a9124)['slot_matches'])
        self.assertFalse(run(0xf01035f8)['gate_matches'])

    def test_config40_reload_can_shorten_or_extend_scan(self):
        run = Hal.replay_config40_scan
        self.assertEqual(run((0,))['iterations'], 0)
        self.assertTrue(run((8, 1))['finished'])
        self.assertFalse(run((1, 3))['finished'])
        self.assertTrue(run((1, 3, 3, 3))['finished'])
        with self.assertRaises(ValueError):
            run((1, 1, 1))

    def test_exception_needs_separate_queue_cleanup(self):
        entry = (('fifo', 11, 8),)
        def run(end, removed):
            return Hal.replay_enqueue_exception(('retry', end), sequence=11, site=0x138a54,
                                                unlocked=True, entries=entry, removed=removed)
        self.assertFalse(run('no_handler', ())['rollback_matches'])
        self.assertFalse(run('handler_threw', (('fifo', 11, 7),))['rollback_matches'])
        self.assertTrue(run('no_handler', entry)['rollback_matches'])
        self.assertFalse(run('no_handler', entry)['rollback_verified'])
        with self.assertRaises(ValueError):
            run('allocated', ())

    def test_rx_sysfs_readers_during_registration_failure(self):
        enter, leave = ('enter', 2, (9, 1)), ('leave', 2, (9, 1))
        def run(events, count=11):
            return Hal.replay_rx_readers(created=count, duplicate=count == 11, events=events)
        self.assertEqual(run((enter, leave, 'destroy'))['explicit_removals'], 11)
        self.assertTrue(run((enter, 'destroy', leave), 3)['quiet_at_free'])
        self.assertFalse(run((enter, 'destroy'))['quiet_at_free'])
        self.assertEqual(run(('destroy',), 0)['explicit_removals'], 0)
        for events in (('destroy', enter), (enter, ('leave', 2, (9, 2)))):
            with self.assertRaises(ValueError):
                run(events)

    def test_resume_runtime_pages(self):
        common = ((0xfe102000, 0x9df02000, True), (0xfe124000, 0x9df24000, False),
                  (0xfe125000, 0x9df25000, False))
        code = (0xfe527000, 0x9e327000, True)
        def run(pages, mode=0, target=0xfe527e00):
            return Hal.replay_resume_pages(mode, mappings=pages, selector_pa=0x9df02a84,
                                           flag_pa=0x9df25144, table_pa=0x9df24168, target=target)
        self.assertTrue(run(common + (code,))['pages_match'])
        self.assertTrue(run(common, 1, 0xfe1029c0)['pages_match'])
        for pages in (common, common+(code, code), common+(code[:2]+(False,),),
                      common+((code[0], code[1]+4096, True),)):
            self.assertFalse(run(pages)['pages_match'])

    def test_foreground_short_failure_marker(self):
        for result in (-1, 0, 1, 2):
            row = Hal.replay_firmware_failure('failed', opened=2, written=result, closed=(112, 116))
            self.assertEqual(row['failure_marker_complete'], result == 2)
            self.assertTrue(row['continue_poll'] and row['close_order_matches'])
            self.assertFalse(row['delivery_verified'])
        for count, closed in ((0, ()), (1, (116,))):
            row = Hal.replay_firmware_failure('disabled', opened=count, written=None, closed=closed)
            self.assertTrue(row['close_order_matches'])
        with self.assertRaises(ValueError):
            Hal.replay_firmware_failure('parent', opened=2, written=2, closed=())

    def test_mms_reentry_samples_under_read_lock(self):
        prefix = (('publish', 1), ('enter', 1))
        nested = (('publish', 2), ('enter', 2), ('lock', 2), ('copy', 2),
                  ('unlock', 2), ('return', 2))
        row = Hal.replay_mms_notifications(prefix + nested + (
            ('lock', 1), ('copy', 2), ('unlock', 1), ('return', 1)))
        self.assertEqual(row['copies'], ((2, 2), (1, 2)))
        self.assertTrue(row['superseded'] and row['drained'])
        self.assertFalse(Hal.replay_mms_notifications(prefix)['drained'])
        for event in (('publish', 2), ('copy', 2), ('return', 1), ('unlock', 1)):
            with self.assertRaises(ValueError):
                Hal.replay_mms_notifications(prefix + (('lock', 1), event))

    def test_dispatch_after_trap_requires_execution(self):
        caller, waiter = (1, 1), (2, 1)
        for priorities, running, pc, resumed in (
                ((5, 5), waiter, 16, True), ((5, 4), waiter, 16, True),
                ((5, 6), caller, 16, False), ((5, 6), waiter, 16, False),
                ((5, 5), None, None, False), ((5, 5), (2, 2), 16, False),
                ((5, 5), waiter, 20, False)):
            row = Hal.replay_trap_dispatch(caller, waiter, priorities, saved_pc=16, running=running, pc=pc)
            self.assertEqual(row['waiter_resumed'], resumed)
            self.assertEqual(row['queued'], waiter if priorities[1] > 5 else caller)
            self.assertFalse(row['wake_verified'])

    def test_close81_does_not_forward_release_error(self):
        for word, callback, status in ((0x510000, -5, 0), (0x510001, None, 0),
                                       (0x51fffe, None, -1), (None, None, -1)):
            row = Hal.replay_method81_return(handle=7, group_limit=2, slot_limit=7, word=word,
                                             callback=callback, observed=status)
            self.assertTrue(row['return_matches'])
            self.assertEqual(row['release_returned'], callback is not None)
            self.assertFalse(row['remote_release_verified'])

    def test_runtime_directory_replacement(self):
        for key, addresses in ((119, (0xfe124638, 0xfe1261b8, 0xfe1248dc)),
                               (40, (0xf03d61c8, 0xf01035f8, 0xf01010a0))):
            for base in addresses:
                row = Hal.replay_config_history(8, 8, writes=((base+3, 1), (base, 4)))
                self.assertEqual(row['unchanged119'], key != 119)
                self.assertEqual(row['unchanged40'], key != 40)
        self.assertFalse(Hal.replay_config_history(8, 0, writes=())['unchanged40'])

    def test_rx_registration_cleanup_window(self):
        self.assertEqual(Hal.replay_rx_probe_failure('allocate')['trace'], ())
        for stage in ('type', 'index'):
            self.assertEqual(Hal.replay_rx_probe_failure(stage, error=-22)['status'], -22)
        for readers, late in ((0, True), (1, False), (0, False)):
            row = Hal.replay_rx_probe_failure('register', readers=readers, gap_lookup=late)
            self.assertEqual(row['trace'], ('publish', 'free', 'clear'))
            self.assertEqual(row['status'], -19)
            self.assertEqual(row['exposed'], bool(readers or late))
            self.assertFalse(row['drain_verified'])

    def test_resume_physical_segments(self):
        args = dict(selector_pa=0x9df02a84, flag_pa=0x9df25144, table_pa=0x9df24168, target=0xfe102720)
        self.assertTrue(Hal.replay_resume_mapping(2, **args)['image_matches'])
        for k in args:
            self.assertFalse(Hal.replay_resume_mapping(2, **dict(args, **{k: args[k]+4}))['image_matches'])
        with self.assertRaises(ValueError):
            Hal.replay_resume_mapping(6, **args)

    def test_usb_handler_and_new_retry(self):
        row = Hal.replay_firmware_handler('failed', 0xffffffff)
        self.assertTrue(row['fallback'] and row['continue_poll'])
        self.assertFalse(row['delivery_verified'])
        self.assertFalse(Hal.replay_firmware_handler('parent', 0)['foreground'])
        for last in ('no_handler', 'handler_threw', 'allocated', 'retry'):
            row = Hal.replay_new_failure(('retry', last))
            self.assertEqual(row['throw_bad_alloc'], last == 'no_handler')
            self.assertEqual(row['allocated'], last == 'allocated')
            self.assertFalse(row['rollback_verified'])
        with self.assertRaises(ValueError):
            Hal.replay_new_failure(('no_handler', 'allocated'))

    def test_async_neighbours_and_cache_are_independent(self):
        keys = ((128, 3), (512, 4), (768, 2))
        events = (tuple(('get', k) for k in keys) + ('capture', 'invoke', 'return')
                  + tuple(('put', k) for k in keys))
        prev, nxt = (96, 3), (32, 2)
        args = dict(publisher=0x193e0, item=16, subscriber=keys[0], private=keys[1],
                    topic=keys[2], observed_topic=keys[2], node=288, events=events, read_status=0,
                    adjacent=(prev, nxt), repaired=(nxt, prev), delete_valid=True, self_linked=True,
                    output=0, written_word=0, cache_word=0, callback_status=0)
        def run(**change):
            return Hal.replay_async_refresh(**dict(args, **change))
        self.assertEqual(run()['accepted_word'], 0)
        self.assertTrue(run(adjacent=(prev, prev), repaired=(prev, prev))['reusable'])
        for change in (dict(repaired=(prev, nxt)), dict(repaired=(nxt, (96, 4))),
                       dict(delete_valid=False), dict(self_linked=False)):
            self.assertFalse(run(**change)['reusable'])
            self.assertIsNone(run(**change)['accepted_word'])
        for change in (dict(callback_status=-5), dict(written_word=None), dict(cache_word=9),
                       dict(output=1), dict(read_status=-19)):
            self.assertTrue(run(**change)['reusable'])
            self.assertIsNone(run(**change)['accepted_word'])

    def test_trap67_return_does_not_prove_wake_or_close(self):
        key, backing = (32, 7), (8, 4)
        steps = tuple((op, key) for op in ('backing_closed', 'allocator_returned', 'destructor_returned'))
        args = dict(site=0xe108, expected=key, compared=key, removed=key, tag=0x510000,
                    destructor=0x81930, completed=steps, heap=(0xf04154f0, 1),
                    current_heap=(0xf04154f0, 1), hook=0xf0112184, backing=backing,
                    confirmation=(0x59d8, backing, 0), method3_handle=backing,
                    caller=(9, 1), owner=(9, 1), depth=0, waiters=1, outcome=0,
                    selected=(11, 1), scheduled=(11, 1))
        close = {k: v for k, v in args.items() if k not in (
            'method3_handle', 'caller', 'owner', 'depth', 'waiters', 'outcome', 'selected', 'scheduled')}
        def final(**change):
            return Hal.replay_final_close(**dict(close, handle=7, group_limit=2, slot_limit=7,
                                                observed=0, callback=0) | change)
        self.assertTrue(final()['chain_matches'])
        for stale in (dict(confirmation=None), dict(completed=steps[:-1]), dict(observed=None),
                      dict(removed=(32, 8)), dict(callback=None)):
            self.assertFalse(final(**stale)['chain_matches'])
        def run(**change):
            return Hal.replay_trap67(**dict(args, **change))
        self.assertTrue(run()['completed'])
        for change in (dict(selected=None, scheduled=None), dict(scheduled=(11, 2)),
                       dict(method3_handle=(8, 5)), dict(confirmation=(0x59d8, backing, -1)),
                       dict(backing=(4, 1), method3_handle=(4, 1), confirmation=(0x59d8, (4, 1), 0))):
            self.assertFalse(run(**change)['completed'])
        with self.assertRaises(ValueError):
            run(depth=1)

    def test_process_slot_increment_and_wrap(self):
        def run(old, observed, gate=8):
            return Hal.replay_process_ids(2, old, observed=observed, config40=gate)
        self.assertTrue(run(None, 3)['id_matches'])
        self.assertTrue(run(3, 131)['id_matches'])
        self.assertFalse(run(3, 3)['id_matches'])
        self.assertFalse(run(3, 131, 0)['gate_nonzero'])
        self.assertFalse(run(3, 131, 1)['matches_image'])
        old = 2**31 - 125
        self.assertTrue(run(old, 3)['wrapped'])
        self.assertFalse(run(old, 3)['identity_verified'])
        with self.assertRaises(ValueError):
            run(4, 132)
        self.assertTrue(Hal.replay_process_ids(8, None, observed=9, config40=8)['id_matches'])
        with self.assertRaises(ValueError):
            Hal.replay_process_ids(9, None, observed=10, config40=8)

    def test_rx_removal_reloads_only_after_exit(self):
        key = (44, 1)
        args = dict(published=key, before_exit=key, after_exit=key, unregistered=key,
                    online=1, drained=True, cleared=True)
        def run(**change):
            return Hal.replay_rx_remove_window(**dict(args, **change))
        self.assertTrue(run()['retired'])
        self.assertTrue(run(online=0, after_exit=None)['retired'])
        for change in (dict(after_exit=(44, 2)), dict(unregistered=(52, 1)),
                       dict(drained=False), dict(cleared=False)):
            self.assertFalse(run(**change)['retired'])
        with self.assertRaises(ValueError):
            run(online=0)

    def test_resume_pc_alignment_and_selector(self):
        for base in (0xfe100000, 0xfe101000, 0x400000):
            def run(offset=0xd7c, target=0x2a84):
                return Hal.replay_resume_bases(base+0x168, base+offset, selector_target=base+target)
            self.assertTrue(run()['selector_matches'])
            self.assertEqual(run()['flag_address'], base+0x25144)
            self.assertFalse(run(offset=0xd80)['selector_matches'])
            self.assertFalse(run(target=0x2a98)['selector_matches'])
            self.assertFalse(run()['caller_verified'])

    def test_usb_direct_returns_and_allocation_cleanup(self):
        self.assertEqual(Hal.replay_direct_listener((), ())['result'], 1)
        handlers = (0x100, 0x200)
        done = ((0x100, 0xffffffff), (0x200, 0))
        self.assertTrue(Hal.replay_direct_listener(handlers, done)['continue_poll'])
        for partial in (done[:1], done[::-1]):
            self.assertFalse(Hal.replay_direct_listener(handlers, partial)['continue_poll'])
        def abort(entries, removed, unlocked=True, site=0x138a54):
            return Hal.replay_enqueue_abort(7, site=site, entries=entries,
                                            removed=removed, unlocked=unlocked)
        self.assertTrue(abort((), (), site=0x137ad8)['rollback_matches'])
        for kind in ('fifo', 'dependency'):
            added = ((kind, 7, 3),)
            self.assertTrue(abort(added, added)['rollback_matches'])
            self.assertTrue(abort(added, added)['resync'])
            for missing in ((), ((kind, 7, 2),), (('index', 7, 3),)):
                self.assertFalse(abort(added, missing)['rollback_matches'])
            self.assertFalse(abort(added, added, False)['rollback_matches'])

    def test_listener_queue_failure_or_duplicate_requires_resync(self):
        def run(**change):
            args = dict(option='enabled', observed=1, history=(), sequence=7,
                        queued=True, inserted=True, notified=True)
            return Hal.replay_listener_enqueue(**dict(args, **change))
        for option in (None, 'disabled'):
            self.assertFalse(run(option=option, observed=0, queued=False, inserted=False,
                                 notified=False)['resync'])
            self.assertTrue(run(option=option)['resync'])
        self.assertEqual(run()['ready'], ((7, 1),))
        self.assertTrue(run(queued=False, inserted=False, notified=False)['resync'])
        self.assertTrue(run(notified=False)['resync'])
        self.assertEqual(run(inserted=False)['orphan'], ('add', 7))
        history = (('add', 7),)
        self.assertTrue(run(history=history)['resync'])
        self.assertFalse(run(history=history, sequence=8, parent=7, notified=False)['resync'])
        self.assertEqual(run(history=history, sequence=8, parent=7, notified=False,
                             inserted=False)['orphan'], ('add', 8, 7))
        with self.assertRaises(ValueError):
            run(option='true')

    def test_async_delivery_and_rx_capture_require_continuous_references(self):
        sub, private, topic = keys = ((128, 3), (512, 4), (768, 2))
        pins = tuple(('get', k) for k in keys)
        puts = tuple(('put', k) for k in keys)
        events = (*pins, 'capture', 'invoke', 'return', *puts)
        def rx(trace=events, reload=(private, topic, 0x3000)):
            return Hal.replay_rx_capture(sub, registration=private, argument=topic,
                                         function=0x3000, reload=reload, events=trace)['capture_matches']
        self.assertTrue(rx())
        for changed in (((512, 5), topic, 0x3000), (private, (768, 3), 0x3000), (private, topic, 4)):
            self.assertFalse(rx(reload=changed))
        for i in range(3):
            self.assertFalse(rx((*pins, 'capture', puts[i], pins[i], 'invoke', 'return', *puts)))
            self.assertFalse(rx((*pins, 'capture', 'invoke', ('free', keys[i]), 'return', *puts)))
            self.assertFalse(rx(events[:-1-i]))
        with self.assertRaises(ValueError):
            rx(events + (puts[0],))
        parent = (896, 1)
        for irq, func in ((0, 0x132e9c), (19, 0x132ee0), (15, 0x132f08), (7, 0x132f30), (20, 0x132f58)):
            def forward(current=parent, fn=func):
                return Hal.replay_rx_forward(irq=irq, parent=parent, current_parent=current,
                    child=sub, registration=private, argument=topic, function=fn, events=events,
                    reload=(private, topic, fn))['forward_candidate']
            self.assertEqual(forward(), (parent, irq))
            self.assertIsNone(forward((896, 2)))
            self.assertIsNone(forward(fn=func+4))
        for site, item in ((0x193e0, 16), (0x3d394, 1), (0x3d140, 3)):
            args = dict(item=item, topic=topic, observed_topic=topic, subscriber=sub,
                        private=private, events=events, node=288, read_status=0)
            def run(**change):
                return Hal.replay_dual_delivery(site, **dict(args, **change))['delivery_matches']
            self.assertTrue(run())
            def read(**change):
                params = dict(args, publisher=site, delete_valid=True, neighbours_fixed=True,
                              self_linked=True, output=8, refreshed=True)
                return Hal.replay_async_read(**dict(params, **change))
            self.assertEqual(read()['accepted_word'], 8)
            for status in (-19, -22, -524):
                failed = read(output=None, read_status=status)
                self.assertEqual(failed['stack_word'], 0)
                self.assertIsNone(failed['accepted_word'])
            self.assertIsNone(read(refreshed=False)['accepted_word'])
            for change in (dict(delete_valid=False), dict(neighbours_fixed=False), dict(node=304)):
                self.assertFalse(read(**change)['reusable'])
            for change in (dict(item=9), dict(observed_topic=(768, 1)), dict(node=304),
                           dict(read_status=-5), dict(events=events[3:6])):
                self.assertFalse(run(**change))

    def test_heap_unlock_is_not_backing_close(self):
        key, backing = (32, 7), (8, 4)
        steps = tuple((op, key) for op in ('backing_closed', 'allocator_returned', 'destructor_returned'))
        for fn, pc in ((0x81618, 0x89964), (0x81930, 0x59d8)):
            args = dict(site=0xe108, expected=key, compared=key, removed=key, tag=0x510000,
                        destructor=fn, completed=steps, heap=(0xf04154f0, 1),
                        current_heap=(0xf04154f0, 1), hook=0xf0112184,
                        backing=backing, confirmation=(pc, backing, 0))
            def run(**change):
                return Hal.replay_allocator_close(**dict(args, **change))['completed']
            self.assertTrue(run())
            for record in (None, (pc, backing, -1), (pc, (8, 3), 0), (pc+4, backing, 0)):
                self.assertFalse(run(confirmation=record))
            self.assertFalse(run(current_heap=(0xf04154f0, 2)))
            def unlock(**change):
                values = dict(args, caller=(9, 1), owner=(9, 1), depth=0, waiters=1, outcome=0)
                return Hal.replay_heap_unlock(**dict(values, **change))
            self.assertEqual(unlock()['unlock_path'], 'trap67')
            self.assertEqual(unlock(waiters=0)['unlock_path'], 'atomic')
            self.assertEqual(unlock(depth=2)['unlock_path'], 'recursive')
            self.assertEqual(unlock(outcome=-1)['wrapper_result'], 0)
            self.assertFalse(unlock(outcome=-1)['completed'])
            self.assertFalse(unlock(owner=(9, 2))['completed'])
            self.assertFalse(unlock(outcome=None)['completed'])
            self.assertFalse(run(hook=0xf0112170))
            self.assertFalse(run(completed=steps[:-1]))

    def test_synchronous_message_disposal_tracks_one_owner(self):
        msg, sub = (64, 2), (512, 5)
        def replay(present=True, changed=True, nodes=(), returns=()):
            return Hal.replay_sync_subscribers(msg, topic_present=present, changed=changed,
                                               subscribers=nodes, returns=returns)
        for present, changed, pc in ((False, False, 0x103dc), (True, False, 0x147254),
                                     (True, True, 0x147294)):
            expected = (pc, msg)
            self.assertTrue(replay(present, changed, returns=(expected,))['accounted'])
            for wrong in ((), (expected, expected), ((pc, (64, 3)),), ((pc+4, msg),)):
                self.assertFalse(replay(present, changed, returns=wrong)['accounted'])
        free = ((0x147294, msg),)
        self.assertTrue(replay(nodes=((sub, sub, 688, True),), returns=free)['accounted'])
        for record in ((sub, (512, 6), 688, True), (sub, sub, 672, True), (sub, sub, 688, False)):
            self.assertFalse(replay(nodes=(record,), returns=free)['accounted'])

    def test_post_rcu_irq_snapshot_must_finish_before_release(self):
        key = (40, 8)
        def replay(*events, irq=19):
            return Hal.replay_rx_irq_release(key, irq=irq, events=events)
        copy, unlock, done = ((op, 1, key) for op in ('copy', 'unlock', 'return'))
        start = (copy, 'unlink', unlock, 'grace')
        self.assertEqual(replay(*start)['pending'], 1)
        for irq in (0, 7, 15, 19, 20):
            self.assertTrue(replay(*start, done, 'free', irq=irq)['drained'])
            late = replay(*start, 'free', done, irq=irq)
            self.assertTrue(late['unsafe'])
            self.assertFalse(late['drained'])
        self.assertTrue(replay(*start, ('return', 1, (40, 9)), 'free')['unsafe'])
        for bad in ((copy, 'unlink', 'grace'), ('unlink', copy), ('free',), (*start, done, done)):
            with self.assertRaises(ValueError):
                replay(*bad)

    def test_method200_packet_binds_trap_result_to_published_object(self):
        obj, handle = (32, 4), (47, 6)
        payload = bytearray(36)
        payload[16:20] = (17).to_bytes(4, 'little')
        payload[20:24] = handle[0].to_bytes(4, 'little')
        opts = dict(trap_result=47, generation=6, packet=bytes(payload), dispatch=0xf0181a1c,
                    published=obj, selector=2, current=obj, pinned=True, heads=((256, 3, 516, 128),)*3)
        def replay(**change):
            return Hal.replay_process_source(7, ((7, obj, handle),), **dict(opts, **change))
        self.assertEqual(replay()['source'], handle)
        routing = dict(route_flag=0, domain=4, limit=4, slot=4, slot_limit=4,
                       receiver=(24, 1), invoked=(24, 1), target=0xf0181a1c)
        def route(**change):
            return Hal.replay_process_route(7, ((7, obj, handle),), **opts, **dict(routing, **change))
        def registered(**change):
            args = dict(opts, **routing, record=(80, 1), reloaded=(80, 1), result4=47,
                        gate=1, registration=((24, 1), 0xf01234b0, 0xf0181a1c))
            return Hal.replay_registered_process(7, ((7, obj, handle),), **dict(args, **change))['source']
        self.assertEqual(registered(), handle)
        for change in (dict(gate=0), dict(result4=12), dict(reloaded=(80, 2)),
                       dict(registration=((24, 2), 0xf01234b0, 0xf0181a1c)),
                       dict(registration=((24, 1), 0xf01234b0, 0xf0181c44))):
            self.assertIsNone(registered(**change))
        self.assertEqual(route()['source'], handle)
        for change in (dict(route_flag=1), dict(domain=3), dict(limit=3), dict(slot=5),
                       dict(slot_limit=3), dict(invoked=(24, 2)), dict(target=0)):
            self.assertIsNone(route(**change)['source'])
        self.assertFalse(replay()['dispatch_verified'])
        for change in (dict(trap_result=-1), dict(trap_result=17), dict(packet=bytes(payload[:24])),
                       dict(generation=7), dict(dispatch=0), dict(published=(32, 5)), dict(pinned=False)):
            self.assertIsNone(replay(**change)['source'])

    def test_callback_directory_reloads_node_before_and_after_call(self):
        key, node = (20, 1), (256, 3, 516, 128)
        def replay(heads, pinned=True):
            return Hal.replay_directory_call(7, ((7, key, (47, 2)),), current=key,
                                             selector=1, heads=heads, pinned=pinned)
        self.assertTrue(replay((node,)*3)['callback_stable'])
        self.assertIsNone(replay((node,)*3, False)['source'])
        reused = (256, 4, *node[2:])
        for history in ((node, reused, node), (node, node, reused), (reused, node, node)):
            row = replay(history)
            self.assertTrue(row['same_pair'])
            self.assertIsNone(row['source'])

    def test_allocator_handoff_alone_cannot_confirm_destruction(self):
        key = (32, 7)
        def replay(*events):
            return Hal.replay_removed_wrapper(site=0xe108, expected=key, compared=key, removed=key,
                tag=0x510000, destructor=0x81930, completed=events)
        steps = tuple((op, key) for op in ('backing_closed', 'allocator_returned', 'destructor_returned'))
        self.assertTrue(replay(*steps)['completed'])
        for i in range(3):
            self.assertFalse(replay(*steps[:i])['completed'])
        self.assertFalse(replay(*steps[:2], (steps[2][0], (32, 8)))['completed'])
        with self.assertRaises(ValueError):
            replay(*reversed(steps))

    def test_waits_follow_transferred_thread_slots(self):
        args = dict(workers=(11, 12), frame=0x12e0, stack=0x1000,
                    captures=((11, 0x11f0, 0x1068), (12, 0x11f0, 0x1068)),
                    initial=((64, 11, 2), (72, 12, 3)), cleared=(64, 72),
                    moved=((128, 11, 2), (136, 12, 3)))
        args['waits'] = args['moved'][::-1]
        events = ('stop', ('exit', 11), ('join', 11), ('exit', 12), ('join', 12))
        def replay(trace=events, **change):
            return Hal.replay_usb_handle_move(trace, **dict(args, **change))
        self.assertTrue(replay()['owner_retirable'])
        threaded = (0x11c0, 0x2b17a8, 0x11f0)
        direct = (0x11f0, 0x2b1760, 0x1068)
        def listener(samples=(threaded,)*3, bounds=(128, 144, 160)):
            return Hal.replay_usb_listener_vector(events, **args, samples=samples,
                                                  bounds=bounds)['handoff_ready']
        self.assertTrue(listener())
        for i in range(3):
            self.assertFalse(listener((threaded,)*i + (direct,) + (threaded,)*(2-i)))
        for bounds in ((128, 136, 160), (128, 144, 136), (64, 80, 88), (128, 144, 0x1200)):
            self.assertFalse(listener(bounds=bounds))
        for change in (dict(cleared=(64,)), dict(waits=args['initial']), dict(waits=()),
                       dict(waits=((128, 11, 1), (136, 12, 3))), dict(moved=args['initial'])):
            self.assertFalse(replay(**change)['handoff_ready'])
        self.assertFalse(replay(events[:-1])['owner_retirable'])

    def test_unlinked_message_requires_separate_return(self):
        events = (('begin', 1), ('finish', 1, (0x1e934,)*2, 0, True, 8), ('publish', 1),
                  ('notify', 1, True, False, False, True, 0))
        def replay(*extra):
            return Hal.replay_item_notifications('common', 16, events + extra)
        self.assertEqual(replay()['unaccounted'], (1,))
        put = ('return_unlinked', 1)
        self.assertEqual(replay(put)['returned'], (1,))
        self.assertEqual(replay(put)['unaccounted'], ())
        for invalid in ((put, put), (('return_unlinked', 2),), (put, ('deliver', 1))):
            with self.assertRaises(ValueError):
                replay(*invalid)

    def test_direct_topic_reentry_requires_mutex_release(self):
        def refresh(n):
            return (('begin', n), ('finish', n, (0x1e934,)*2, 0, True, n), ('publish', n))
        active = refresh(1) + (('enter_sync', 1),) + refresh(2)
        def replay(*extra):
            return Hal.replay_item_notifications('common', 16, active + extra)
        self.assertEqual(replay()['sync_owner'], 1)
        notify = ('notify', 2, True, True, None, None, None)
        for nested in (notify, ('enter_sync', 2), ('leave_sync', 2)):
            with self.assertRaises(ValueError):
                replay(nested)
        self.assertEqual(replay(('leave_sync', 1), notify)['accepted'], (2,))
        self.assertEqual(replay(('notify', 2, False, True, None, None, None))['sync_owner'], 1)

    def test_replaced_exhaustion_target_cannot_confirm_fallback(self):
        def run(samples):
            return Hal.replay_publish80(namespace=2, local=(0, None, 0x510001),
                fallback=(0, 4, None), wrapper=(b'/sim/', 6, 7, 8), hook_samples=samples)
        hook = 0xf0181688
        self.assertEqual(run(((hook, hook),))['handle'], 4)
        for sample in (None, ((hook, 0),), ((1, 1),), ((0, hook),)):
            self.assertIsNone(run(sample)['handle'])
        with self.assertRaises(ValueError):
            run(())

    def test_transient_bulk_writes_between_equal_samples(self):
        obj = (512, 4, 129, 1, 23, 99)
        def read(*writes):
            return Hal.replay_reader_profile(129, obj, obj, profiles=((4, 3, 2),)*3,
                pin_window=(True,)*3, mask_reads=(0x68,)*3, writes=writes)
        mask = 0xfe010f18 + 4*64 + 40
        self.assertEqual(read((mask-4, 4), (mask+4, 32))['operation10'], 23)
        for span in ((mask-8, 9), (mask+3, 16), (0xfe010f18, 448), (0xfe010f18+3*64+60, 1)):
            self.assertFalse(read(span)['attachment_ready'])
            self.assertIsNone(read(span)['operation10'])
        with self.assertRaises(ValueError):
            read((0xffffffff, 2))
        args = dict(namespace=2, local=(0, None, 0x510001), fallback=(0, 4, None),
                    wrapper=(b'/sim/', 6, 7, 8), hook_samples=((0xf0181688,)*2,))
        self.assertIsNone(Hal.replay_publish80(**args, writes=((0xf03d6238, 8),))['handle'])
        self.assertEqual(Hal.replay_publish80(**args, writes=((0xf03d6238, 4),))['handle'], 4)

    def test_removed_wrapper_must_match_after_atomic_retry(self):
        key, newer = (32, 7), (32, 8)
        for site in (0xd598, 0xe108):
            def run(removed, tag=0x510000):
                return Hal.replay_removed_wrapper(site=site, expected=key, compared=key,
                    removed=removed, tag=tag, destructor=0x81618)
            self.assertEqual(run(key)['destructor_target'], 0x81618)
            self.assertIsNone(run(key, 0x510001)['destructor_target'])
            self.assertTrue(run(newer)['slot_reloaded'])
            self.assertIsNone(run(newer)['destructor_target'])
            self.assertFalse(run(key)['backing_close_verified'])

    def test_callback_directory_rejects_split_identity(self):
        key, handle = (20, 1), (47, 2)
        node = (7, key, handle)
        def run(chain, selector=2, current=key):
            return Hal.replay_dispatch_source(7, chain, selector=selector, current=current)
        self.assertEqual(run((node,))['source'], handle)
        self.assertEqual(run((node,), 0)['directory_id'], 3)
        self.assertFalse(run((node,), 0)['via_attach'])
        self.assertIsNone(run((node, (3, (28, 1), handle), (3, (32, 1), handle)), 0)['source'])
        self.assertIsNone(run((node,), current=(20, 2))['source'])
        self.assertIsNone(run((node, (7, (28, 1), handle)))['source'])
        self.assertIsNone(run(())['source'])
        with self.assertRaises(ValueError):
            run((node, node))

    def test_virtual_exit_success_is_not_child_drain(self):
        key = (32, 1)
        good = (key, key, 0, 0)
        def run(*children, online=1, released=1):
            return Hal.replay_rx_exit(online, children, count=2, borrowed=1, released=released)
        self.assertTrue(run(good, good)['exit_consistent'])
        for child in ((key, key, -524, 0), (key, key, 0, 1), (key, (32, 2), 0, 0)):
            row = run(good, child)
            self.assertEqual(row['parent_result'], 0)
            self.assertEqual(row['inconsistent_children'], (1,))
            self.assertFalse(row['exit_consistent'] or row['irq_drain_verified'])
        self.assertFalse(run(good)['exit_consistent'])
        self.assertFalse(run(good, good, released=0)['exit_consistent'])
        self.assertFalse(run(online=3)['cleared'])
        with self.assertRaises(ValueError):
            run(good, online=0)

    def test_late_join_cannot_fix_early_owner_destruction(self):
        tls, capture = (32, 4, 8), (40, 4, 24)
        def run(at):
            return Hal.replay_worker_exception(0x1352c0, 11, (tls, capture),
                (('destroy_tls', *tls), ('tls', *tls), ('capture', *capture)),
                workers=(1,), shutdown=('stop', ('exit', 1), ('join', 1)), destroy_after=at)
        self.assertTrue(run(3)['resources_drained'])
        self.assertEqual(run(2)['pending_at_destruction'], (1,))
        self.assertFalse(run(2)['resources_drained'])
        with self.assertRaises(ValueError):
            run(4)

    def test_failed_publication_needs_distinct_destructor_confirmation(self):
        def run(local, fallback=None, release=None):
            return Hal.replay_publish80(namespace=2, local=local, fallback=fallback,
                wrapper=(b'/ramfs/', 23, 4, 10), release=release)
        self.assertEqual(run((0, 1, None))['handle'], 0x20001)
        self.assertEqual(run((-1, None, None), (0, 2, None))['handle'], 2)
        self.assertEqual(run((0, None, 0x510001), (0, 4, None))['attempts'], 2)
        full = (0, None, 0x510000)
        self.assertTrue(run(full)['last_put'])
        self.assertEqual(run(full)['default_hook_results'], (-1,))
        self.assertEqual(run((-1, None, None))['default_hook_results'], ())
        self.assertEqual(run((0, None, 0x510001), full)['default_hook_results'], (-1, -1))
        self.assertFalse(run(full)['cleanup_observed'])
        release = (23, 4, 0x81930, 10, 0, True)
        self.assertTrue(run(full, release=release)['cleanup_observed'])
        for bad in ((23, 5, *release[2:]), (*release[:2], 0x81618, *release[3:]),
                    (*release[:4], -1, True), (*release[:5], False)):
            self.assertFalse(run(full, release=bad)['cleanup_observed'])
        with self.assertRaises(ValueError):
            run(full, (0, 7, None))

    def test_attach_call_rejects_reused_handle_and_ignored_status(self):
        args = dict(source=(4, 8), current=(4, 8), status=0, handle=4, stored=4,
                    last_index=5, active=True, owner=11, old_parent=11, new_parent=11,
                    previous_byte=1, source_byte=2, caller_profiles=(4,)*3, caller_flags=4,
                    pins=(True,)*3)
        for site in (0x7fd68, 0x7ff3c):
            if site == 0x7ff3c:
                args.update(saved_owner=(11, 5), current_owner=(11, 5), reloaded=(4, 8))
                for change in (dict(current_owner=(11, 6)), dict(reloaded=(4, 9))):
                    self.assertFalse(Hal.replay_attach_call(site, **dict(args, **change))['attached'])
            self.assertTrue(Hal.replay_attach_call(site, **args)['attached'])
            for change in (dict(current=(4, 9)), dict(status=-1), dict(pins=(False, True, True))):
                row = Hal.replay_attach_call(site, **dict(args, **change))
                self.assertFalse(row['attached'])
                self.assertEqual(row['inherited'], 1)

    def test_rx_retry_distinguishes_skipped_store_from_null_store(self):
        def retry(**changes):
            args = dict(old=(32, 1), revoked=False, count=-5, replacement=None, online=False)
            return Hal.replay_rx_retry(0, (('zero', 0), 'free'), **dict(args, **changes))
        self.assertTrue(retry()['stale_parent'])
        self.assertTrue(retry(count=2, online=True)['stale_parent'])
        self.assertIsNone(retry(count=2)['parent'])
        self.assertFalse(retry(count=2, replacement=(32, 2))['retry_safe'])
        self.assertFalse(retry(count=2, replacement=(32, 1), revoked=True)['retry_safe'])
        self.assertTrue(retry(count=2, replacement=(32, 2), revoked=True)['retry_safe'])

    def test_saved_resume_pointer_requires_same_thread_and_epoch(self):
        root = (1024, 2)
        args = dict(selector=0, argument=root, saved_thread=root, loaded_thread=root,
                    hardware_thread=1, assigned_thread=1,
                    restored=root, current=root, restore_pc=0xfe0018c4, entry=0xf0100008)
        def run(**change):
            return Hal.replay_resume_dispatch(root, **dict(args, **change))
        self.assertTrue(run()['context_matches'])
        self.assertFalse(run()['first_execution_verified'])
        for change in (dict(selector=1), dict(selector=6), dict(argument=(1024, 3)),
                       dict(loaded_thread=(1024, 3)), dict(saved_thread=(512, 2)),
                       dict(assigned_thread=2), dict(assigned_thread=255, hardware_thread=255)):
            self.assertFalse(run(**change)['context_matches'])

    def test_root_enqueue_is_separate_from_restore_and_execution(self):
        root, other = (1024, 3), (512, 5)
        def run(queues, priority=1, restored=root, entry=0xf0100008,
                current=root, restore_pc=0xfe0018c4):
            return Hal.replay_root_dispatch(root, queues, restored=restored,
                                           entry=entry, priority=priority, current=current,
                                           restore_pc=restore_pc)
        row = run({2: (other,)})
        self.assertTrue(row['context_matches'])
        self.assertFalse(row['first_execution_verified'])
        for change in (run({0: (other,)}), run({1: (other,)}), run({}, restored=(1024, 2)),
                       run({}, current=(1024, 2)), run({}, restore_pc=0),
                       run({}, entry=0xf0100000), run({}, priority=255)):
            self.assertFalse(change['context_matches'])
        self.assertEqual(run({}, 255)['priority'], 511)
        with self.assertRaises(ValueError):
            run({1: ((1024, 2),)})

    def test_create_failure_requires_destructor_before_tls_storage_release(self):
        tls, capture = (32, 4, 8), (40, 4, 24)
        def unwind(events):
            return Hal.replay_create_failure(0x1352c0, 11, (tls, capture), events)
        frees = (('capture', *capture), ('tls', *tls))
        destroy = ('destroy_tls', *tls)
        self.assertFalse(unwind(frees)['cleanup_confirmed'])
        self.assertTrue(unwind((destroy,) + frees)['cleanup_confirmed'])
        for bad in (frees + (destroy,), (destroy, destroy), (('destroy_tls', 32, 3, 8),)):
            with self.assertRaises(ValueError):
                unwind(bad)

    def test_independent_shutdown_marker_boundaries(self):
        from controller.recovery import board_sense_names
        names = (b'vbus-oc-sticky', b'usb_in_oc_assert', b'ibus-imon-offset', b'wired-isns-trim',
                 b'vbus-oc-alert', b'ibus-shunt-scale', b'usbin-isns-ratio', b'usb_in_imon_trim',
                 b'vbus-oc-pending', b'ibus-cs-slope', b'usbin-imon-ppm', b'wired-isns-cal')
        self.assertEqual(board_sense_names(b'\0'.join(names)), set(names))
        self.assertFalse(board_sense_names(b'vbus\0oc-sticky\0imon-offset'))
