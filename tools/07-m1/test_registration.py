"""Synthetic records only. No writes to hardware or access to live policy."""
import json
import struct
from pathlib import Path
import unittest

from controller.link import Reply
from controller.ramdisk_scope import inspect
from controller.registration import replay_event31, replay_tasklet
from controller.waffle_hal import WaffleHal
from test_protection import record


def newc(name, data=b''):
    fields = [0]*13
    fields[6], fields[11] = len(data), len(name)+1
    raw = b'070701' + b''.join(b'%08x' % x for x in fields) + name + b'\0'
    raw += bytes(-len(raw) % 4) + data
    return raw + bytes(-len(raw) % 4)


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json'
        self.product = json.loads(path.read_text())
        self.trees, self.obs = record('trees'), record('observe')
        self.effects = self.obs['effects']
        self.message = self.effects['charging']['message']

    def hal(self):
        return WaffleHal(self.product, self.trees, self.obs)

    def test_same_controller_completion(self):
        for i, name in enumerate(('tx', 'rx')):
            entry = bytes.fromhex('00300000') + bytes(10) + bytes([0x31, i])
            result = replay_event31(entry, [True, True])
            self.assertEqual((result['channel'], result['event_class'], result['flags']), (name, 0, 0x3000))
            self.assertEqual(result['completion_offset'], self.effects['bus']['shared_completion'])
            self.assertFalse(result['generation_verified'])
            self.assertIsNone(replay_event31(entry, [False, False]))

    def test_invalid_ring_record(self):
        for entry in (bytes(15), bytes(16), bytes(14)+b'\x31\x02'):
            with self.assertRaises(ValueError):
                replay_event31(entry, [True, True])

    def test_irq_reassertion_after_clear(self):
        result = replay_tasklet([9, 4, 4], arrivals=[[4], [], []], descriptors={4})
        self.assertEqual(result['cleared'], [4, 4, 9])
        self.assertEqual(result['dispatched'], [4, 4])
        self.assertFalse(result['remaining'])

    def test_tasklet_still_pending(self):
        result = replay_tasklet([7], arrivals=[[7, 8]], descriptors=set())
        self.assertEqual(result['remaining'], [7, 8])
        self.assertFalse(result['dispatched'])
        with self.assertRaises(ValueError):
            replay_tasklet([], arrivals=[[1]], descriptors=set())

    def test_unsafe_binding_changes(self):
        for obj, key, bad in [(self.effects['bus']['gpi']['event31'], 'channels', ['rx', 'tx']),
                              (self.effects['bus']['gpi']['event31'], 'completion_offset', 0x500),
                              (self.effects['bus']['gpi']['event31'], 'current_message_offset', 1248),
                              (self.effects['bus']['gpi']['event31'], 'nack_uses_current_message', False),
                              (self.message['teardown'], 'inner_stop_check', True),
                              (self.message['teardown'], 'wait_error_unlock', False),
                              (self.effects['thermal']['mask']['tasklet'], 'handler_offset', 104),
                              (self.effects['ramdisks']['images']['init_boot'], 'direct_olc_literals', ['init.rc'])]:
            original = obj[key]
            obj[key] = bad
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original

    def test_rcu_wait_does_not_release_thread_or_work(self):
        self.assertTrue(self.message['cancellation']['rcu_wait_site'])
        self.assertTrue(self.message['teardown']['dispatch_after_rcu_unlock'])
        self.message['cancellation']['abnormal_work_drained'] = True
        self.message['teardown']['subscriber_drain_verified'] = True
        self.message['teardown']['track_thread_stopped'] = True
        self.assertFalse(self.hal().snapshot().reporting_work_drained)
        self.message['cancellation']['retry_quiescence_verified'] = True
        for value in (False, 1, None, True):
            self.message['teardown']['track_thread_stopped'] = value
            self.assertIs(self.hal().snapshot().reporting_work_drained, value is True)

    def test_provider_evidence_requires_both_layers(self):
        self.effects['bus']['gpi']['publication']['late_publication_excluded'] = True
        self.effects['thermal']['mask']['replay']['replay_excluded'] = True
        self.message['attribute']['effective_access_verified'] = True
        snapshot = self.hal().snapshot()
        self.assertFalse(snapshot.late_events_excluded or snapshot.irq_replay_excluded or
                         snapshot.reporting_access_verified)

    def test_ramdisk_scope_is_not_normal_boot_policy(self):
        images = self.effects['ramdisks']['images']
        self.assertEqual(sum(x['entries'] for x in images.values()), 1110)
        self.assertEqual(images['recovery']['common_path_literals'], ['sepolicy'])
        self.assertIn('normal_boot_policy_complete', self.hal().unresolved())

    def test_permission_match_outside_driver(self):
        archive = (newc(b'a.ko', b'chg_olc_config') + newc(b'init.rc', b'chmod 0660 /x/chg_olc_config') +
                   newc(b'TRAILER!!!'))
        result = inspect(archive)
        self.assertEqual(result['direct_olc_literals'], ['init.rc'])
        self.assertEqual(result['modules'], 1)

    def test_review_new_sense_and_unparsed_archive(self):
        for archive in (newc(b'a.ko', b'vbus_shunt') + newc(b'TRAILER!!!'),
                        newc(b'a.rc')[:-1], newc(b'TRAILER!!!') + newc(b'b.rc')):
            with self.assertRaises(ValueError):
                inspect(archive)

    def test_shutdown_order_and_generation(self):
        shutdown = self.hal().replay_shutdown
        actions = ['block_publication', 'mask_irq', 'sync_irq', 'drain_tasklet', 'stop_requested',
                   'unsubscribe', 'join_dispatch', 'thread_exited', 'block_retry', 'free_ring', 'cancel_work_sync']
        steps = [(9, action) for action in actions]
        self.assertTrue(shutdown(9, steps))
        for i in range(len(steps)):
            self.assertFalse(shutdown(9, steps[:i]+steps[i+1:]))
            self.assertFalse(shutdown(9, steps[:i]+[(8, actions[i])]+steps[i+1:]))
        for i, j in [(0, 2), (1, 2), (2, 3), (5, 6), (6, 7), (7, 10), (8, 10), (3, 9)]:
            swapped = steps.copy()
            swapped[i], swapped[j] = swapped[j], swapped[i]
            self.assertFalse(shutdown(9, swapped))
        pending = steps[:-1]+[(9, 'worker_enter'), (9, 'upload_complete')]
        self.assertFalse(shutdown(9, pending+steps[-1:]))
        self.assertFalse(shutdown(9, pending+[(8, 'worker_return')]+steps[-1:]))
        self.assertTrue(shutdown(9, pending+[(9, 'worker_return')]+steps[-1:]))
        for late in ('event31', 'thread_wake', 'queue_work', 'terminate_all', 'irq_schedule', 'worker_enter'):
            self.assertFalse(shutdown(9, steps+[(9, late)]))
        self.assertFalse(self.hal().snapshot().drain_verified())

    def test_no_property_alias_or_release_as_cancel(self):
        for obj, key, value in [(self.obs['wired'], 'property_name', 'INPUT_CURRENT_NOW'),
                                (self.obs['wired'], 'input_current_now_binding_verified', True),
                                (self.effects['bus']['gpi']['event31'], 'terminate_kills_tasklet', True),
                                (self.message['teardown'], 'queue_before_stop', False)]:
            original = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original

    def test_pending_irq_survives_other_drain_proofs(self):
        gpi = self.effects['bus']['gpi']
        gpi['publication']['late_publication_excluded'] = True
        gpi['event31']['generation_verified'] = True
        gpi['event31']['irq_reschedule_excluded'] = True
        self.assertFalse(self.hal().snapshot().late_events_excluded)
        gpi['event31']['release']['prior_mask_verified'] = True
        self.assertFalse(self.hal().snapshot().late_events_excluded)
        gpi['stop']['generation_verified'] = True
        self.assertFalse(self.hal().snapshot().late_events_excluded)
        gpi['stop']['timeout_recovery_verified'] = True
        gpi['stop']['residual_events_excluded'] = True
        for mask in (False, 1, None, True):
            gpi['event31']['scheduling']['reset_masks']['reset_mask_verified'] = mask
            self.assertIs(self.hal().snapshot().late_events_excluded, mask is True)
        for residual_proof in (False, 1, None, True):
            gpi['stop']['residual_events_excluded'] = residual_proof
            self.assertIs(self.hal().snapshot().late_events_excluded, residual_proof is True)
        for proof in (False, 1, None, True):
            gpi['event31']['irq_reschedule_excluded'] = proof
            self.assertIs(self.hal().snapshot().late_events_excluded, proof is True)

    def test_review_wired_nodes_and_residual_work(self):
        attr = self.message['attribute']
        for obj, key, value in [(attr, 'wired_files', attr['wired_files']+['input_current_now']),
                                (attr, 'proc_candidates', ['input_current_now']),
                                (attr, 'dynamic_usb_add', False),
                                (self.message['cancellation'], 'counter_write_after_complete', False),
                                (self.message['cancellation'], 'retry_after_unlock', False)]:
            original = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original

    def test_protection_and_shunt_markers(self):
        from controller.recovery import board_sense_names
        markers = [b'usbin-ocp', b'vbus_fuse', b'protect-wired', b'board,milli-ohm', b'usb-cutoff']
        self.assertEqual(board_sense_names(b'\0'.join(markers)), set(markers))

    def test_retry_cannot_outlive_shutdown(self):
        shutdown = self.hal().replay_shutdown
        before = ['block_publication', 'mask_irq', 'sync_irq', 'drain_tasklet', 'free_ring',
                  'unsubscribe', 'join_dispatch', 'stop_requested', 'thread_exited']
        after = ['block_retry', 'cancel_work_sync']

        def replay(actions):
            return shutdown(7, [(7, action) for action in actions])

        worker = ['worker_enter', 'retry_queued', 'worker_return']
        self.assertTrue(replay(before+worker+after))
        self.assertFalse(replay(before+worker+after[:1]))
        self.assertFalse(replay(before+after[:1]+worker+after[1:]))
        self.assertFalse(replay(before+worker[:-1]+after))
        self.assertFalse(replay(before+after+worker))
        self.assertFalse(replay(before+['retry_queued']+after))

    def test_pending_bit_and_prior_mask_are_separate_evidence(self):
        release = self.effects['bus']['gpi']['event31']['release']
        cancel = self.message['cancellation']
        for obj, key, value in [(release, 'disable_previous_state', 4),
                                (release, 'ring_free_before_disable', False),
                                (release, 'clear_masks', [127]),
                                (cancel, 'timeout_ticks', 125), (cancel, 'cancel_test_bit', 1),
                                (cancel, 'reset_after_processing_unlock', False),
                                (self.message['attribute'], 'dynamic_table_provider_verified', True)]:
            original = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original

    def test_stop_completion_is_shared(self):
        hal = self.hal()
        for channel in (0, 1):
            cases = [
                (3, [], False, False),
                (2, [(12, channel, 3)], True, True),
                (2, [(11, channel, 3)], True, False),
                (3, [(12, 1-channel, 2)], True, False),
                (2, [(12, 1-channel, 3)], False, False),
                (2, [(12, channel, 3), (11, channel, 2)], False, False),
                (2, [(11, channel, 2), (12, channel, 3)], True, False)]
            for state, arrivals, driver, matching in cases:
                result = hal.replay_stop(12, channel, state, arrivals)
                self.assertIs(result['driver_check'], driver)
                self.assertIs(result['single_matching_ack'], matching)
                self.assertFalse(result['release_allowed'])
        self.assertFalse(hal.snapshot().late_events_excluded)

    def test_invalid_stop_completions(self):
        for notification in [(1, 2, 3), (True, 0, 3), (1, 1, 16), (1, False, 3), (-1, 0, 3)]:
            with self.assertRaises(ValueError):
                WaffleHal.replay_stop(1, 0, 0, [notification])

    def test_changed_stop_or_property_table_requires_review(self):
        stop = self.effects['bus']['gpi']['stop']
        desc = self.message['attribute']['descriptor']
        for obj, key, bad in [(stop, 'reset_error_skips_mark_and_free', False),
                              (stop, 'completion_offset', 1248), (stop, 'expected_state', 2),
                              (stop, 'channel_states', [688, 296]), (stop, 'error_can_continue', False),
                              (desc, 'property_ids', desc['property_ids'][:-1]), (desc, 'writable_id', 17),
                              (desc, 'helper_unwind_refs', 0),
                              (self.trees['topology']['protection'], 'shared_ocp_log', '/other')]:
            original = obj[key]
            obj[key] = bad
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original

    def test_initial_usb_modes_are_not_access_grants(self):
        hal = self.hal()
        modes = {idx: hal.initial_property_mode(idx) for idx in range(76)}
        self.assertEqual({idx for idx, mode in modes.items() if mode == 0o444},
                         {4, 8, 12, 16, 17, 52, 64, 65})
        self.assertEqual({idx for idx, mode in modes.items() if mode == 0o644}, {38})
        self.assertEqual(sum(mode == 0 for mode in modes.values()), 67)
        for bad in (-1, 76, True, '17'):
            with self.assertRaises(ValueError):
                hal.initial_property_mode(bad)
        self.assertFalse(hal.snapshot().reporting_access_verified)

    def test_successful_restart_does_not_confirm_stop(self):
        hal = self.hal()
        for codes, count, result in [((-5, 0, 0), 1, -5), ((0, -12, 0), 2, -12),
                                     ((0, 0, -5), 3, -5), ((0, 0, 0), 3, 0)]:
            replay = hal.replay_timeout(*codes)
            self.assertEqual(replay['terminate_result'], result)
            self.assertEqual(replay['stages'], ['reset', 'allocate', 'start'][:count])
            self.assertFalse(replay['stop_confirmed'] or replay['release_allowed'])
        self.assertFalse(hal.snapshot().late_events_excluded)

    def test_reset_mask_request_cannot_retract_delivered_irq(self):
        hal = self.hal()
        for state in (1, 2, 3, 4):
            for enable, low in [(False, 0x47), (True, 0x4f)]:
                replay = hal.replay_reset_irq(state, 8, register=0xa5ff, enable=enable)
                self.assertEqual(replay['requested'], 0xa580 | low)
                self.assertEqual(replay['shadow'], low)
                self.assertEqual(replay['consumers'], ['irq'] if state > 1 else [])
                self.assertFalse(replay['mask_readback_verified'] or replay['release_allowed'])
        self.assertIsNone(hal.replay_reset_irq(3, 8)['requested'])
        with self.assertRaises(ValueError):
            hal.replay_reset_irq(3, 8, enable=1)

    def test_reset_command_and_pending_event_can_coexist(self):
        hal = self.hal()
        for channel in (0, 1):
            replay = hal.replay_reset_command(channel, 3, 8)
            self.assertEqual(replay['command_word'], 0x09000000 + channel)
            self.assertIsNone(replay['requested'])
            self.assertEqual(replay['consumers'], ['irq'])
            self.assertFalse(replay['indirect_mask_verified'] or replay['release_allowed'])
        for bad in (True, -1, 2):
            with self.assertRaises(ValueError):
                hal.replay_reset_command(bad, 3, 8)

    def test_mmio_callback_order_cannot_establish_irq_mask(self):
        hal = self.hal()
        for before, after, expected in [(False, False, ['store']), (True, False, ['pre', 'store']),
                                        (False, True, ['store', 'post']), (True, True, ['pre', 'store', 'post'])]:
            r = hal.replay_reset_command(0, 3, 8, pre_hook=before, post_hook=after)
            self.assertEqual(r['steps'], expected)
            self.assertEqual(r['consumers'], ['irq'])
            self.assertFalse(r['indirect_mask_verified'] or r['release_allowed'])
        with self.assertRaises(ValueError):
            hal.replay_reset_command(1, 2, 8, pre_hook=1)

    def test_trace_address_pair_must_preserve_first_argument(self):
        from controller.stage import trace_argument
        label = '__tracepoint_suspend_resume'
        addresses = {(0, 275): label, (4, 277): label}
        text = (0, 0, 0, 0, 0, 16)
        code = bytearray(struct.pack('<4I', 0x90000000, 0x91000000, 0xaa1f03e2, 0x94000000))
        self.assertEqual(trace_argument(code, text, addresses, 12), 'suspend_resume')
        with self.assertRaises(ValueError):
            trace_argument(code, text, {(0, 275): label+'x', (4, 277): label}, 12)
        struct.pack_into('<I', code, 8, 0xaa1f03e0)
        with self.assertRaises(ValueError):
            trace_argument(code, text, addresses, 12)

    def test_mmio_event_substitution(self):
        events = self.obs['protection']['feedback']['inventory']['trace_events']
        events['ufs_qcom'][0] = 'rwmmio_post_write'
        with self.assertRaisesRegex(ValueError, 'tracepoint events'):
            self.hal()

    def test_direct_imports_exclude_data_and_local_targets(self):
        from controller.stage import imported_calls
        # Minimal ELF64 sections for text, its RELA records, symbols and strings.
        data = bytearray(560)
        data[:6] = b'\x7fELF\x02\x01'
        struct.pack_into('<HH', data, 16, 1, 183)
        struct.pack_into('<Q', data, 40, 64)
        struct.pack_into('<HH', data, 58, 64, 5)
        def section(i, kind, flags, pos, length, link=0, target=0, stride=0):
            struct.pack_into('<IIQQQQIIQQ', data, 64+64*i, 0, kind, flags, 0, pos, length,
                             link, target, 8, stride)
        section(1, 1, 4, 384, 8)
        section(2, 4, 0, 392, 72, 3, 1, 24)
        section(3, 2, 0, 464, 48, 4, 0, 24)
        section(4, 3, 0, 512, 48)
        name = b'nvmem_cell_write'
        data[513:513+len(name)] = name
        struct.pack_into('<I', data, 488, 1)
        for i, kind in enumerate((282, 283, 257)):
            struct.pack_into('<QQq', data, 392+24*i, i*4, (1 << 32) | kind, 0)
        self.assertEqual(imported_calls(data), {'nvmem_cell_write': 2})
        struct.pack_into('<H', data, 494, 1)
        self.assertEqual(imported_calls(data), {})
        struct.pack_into('<I', data, 64+64*2+40, 10)
        with self.assertRaises(ValueError):
            imported_calls(data)

    def test_outer_cleanup_after_scheduler_failure(self):
        replay = self.hal().replay_scheduler_file
        for selected, counts in [([1], [1, 0]), ([2], [0, 1]), ([1, 2], [1, 1])]:
            pending = replay(selected, 'sched_wakeup_new', 'enabled')
            self.assertEqual(pending['remaining'], counts)
            self.assertEqual(pending['registration_attempts'], ['sched_wakeup', 'sched_wakeup_new'])
            self.assertFalse(pending['registration_verified'])
            for outer in ('attach_error', 'disable'):
                result = replay(selected, 'sched_wakeup_new', outer)
                self.assertEqual(result['before_cleanup'], counts)
                self.assertEqual(result['remaining'], [0, 0])
                self.assertEqual(len(result['unregister_attempts']), 3)
                self.assertFalse(result['counter_repair_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay([1, 1], None, 'disable')

    def test_matching_trip_waits_after_cell_put(self):
        replay = self.hal().replay_cooling_remove
        for order in (['begin_set', 'put_cell'], ['put_cell', 'begin_set']):
            pending = order+['unbind_trip']
            self.assertTrue(replay(pending)['unbind_waiting'])
            with self.assertRaises(ValueError):
                replay(pending+['devres_unregister'])
            done = replay(pending+['end_set', 'devres_unregister'])
            self.assertTrue(done['overlap'])
            self.assertFalse(done['quiescence_verified'] or done['write_allowed'])
        self.assertFalse(replay(['put_cell', 'unbind_trip', 'devres_unregister'])['overlap'])

    def test_glink_pending_fifo_survives_owner_reuse(self):
        replay = self.hal().replay_glink_queue
        sequence = ['enqueue', 'disconnect', 'unregister', 'register', 'connect', 'enqueue', 'register', 'enqueue']
        state = replay(sequence)
        self.assertEqual(state['registrations'], [-517, 0])
        self.assertEqual(state['pending'], 3)
        state = replay(sequence+['consume']*3)
        self.assertEqual(state['outcomes'], ['quarantined', 'quarantined', 'same_generation'])
        self.assertFalse(state['reuse_drain_verified'] or state['freshness_verified'] or state['release_allowed'])
        self.assertEqual(replay(['enqueue', 'unregister', 'consume'])['outcomes'], ['unmatched'])
        self.assertEqual(replay(['enqueue', 'disconnect', 'connect', 'consume'])['outcomes'], ['quarantined'])
        for events in (['consume'], ['register'], ['disconnect', 'enqueue']):
            with self.assertRaises(ValueError):
                replay(events)

    def test_first_scheduler_user_and_failed_retry(self):
        acquire = self.hal().replay_scheduler_acquire
        order = ['sched_wakeup', 'sched_wakeup_new', 'sched_switch']
        self.assertEqual(acquire(1, [0, 0])['attempts'], order)
        for i, failure in enumerate(order):
            result = acquire(2, [0, 0], failure=failure)
            self.assertEqual(result['counts'], [0, 1])
            self.assertEqual(result['attempts'], order[:i+1])
            self.assertEqual(result['undo_attempts'], order[:i][::-1])
            retry = acquire(1, result['counts'])
            self.assertEqual(retry['attempts'], [])
            self.assertFalse(retry['registration_verified'] or retry['release_allowed'])
        with self.assertRaises(ValueError):
            acquire(1, [1, 0], failure=order[0])

    def test_gpu_callback_before_managed_unregister(self):
        replay = self.hal().replay_cooling_remove
        for order in (['begin_set', 'put_cell', 'end_set'], ['put_cell', 'begin_set', 'end_set']):
            result = replay(order+['devres_unregister'])
            self.assertTrue(result['overlap'])
            self.assertFalse(result['quiescence_verified'] or result['write_allowed'])
        normal = ['begin_set', 'end_set', 'put_cell', 'devres_unregister']
        self.assertFalse(replay(normal)['overlap'])
        with self.assertRaises(ValueError):
            replay(normal+['begin_set'])

    def test_old_frame_after_glink_owner_reuse(self):
        replay = self.hal().replay_glink_dispatch
        for events, generation in [(['lookup', 'unregister', 'register_same_owner'], 0),
                                   (['unregister', 'register_same_owner', 'lookup'], 1)]:
            result = replay(events+['invoke'])
            self.assertEqual(result['resolved_generation'], generation)
            self.assertTrue(result['owner_reused'])
            self.assertEqual(result['phase'], 'quarantined')
            self.assertFalse(result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(['register_same_owner'])

    def test_bcc_route_and_boundaries(self):
        decode = self.hal().replay_bcc_frame
        def frame(size, owner=0x800a, opcode=0x10003):
            return struct.pack('<III32xi476xI', owner, 1, opcode, -1500, size)
        for length in (36, 512):
            value = decode(frame(length))
            self.assertEqual((value['field'], value['candidate_value']), ('batt_current', -2))
            for flag in ('input_verified', 'freshness_verified', 'units_verified', 'release_allowed'):
                self.assertFalse(value[flag])
        good = frame(36)
        for bad in (good[:-1], good+b'x', good[:12], frame(0), frame(35), frame(513),
                    frame(36, owner=0), frame(36, opcode=4), bytearray(good)):
            with self.assertRaises(ValueError):
                decode(bad)

    def test_platform_flush_cannot_certify_list_empty(self):
        replay = self.hal().replay_glink_queue
        events = ['enqueue', 'disconnect', 'unregister']
        self.assertFalse(replay(events)['platform_flush'])
        result = replay(events+['platform_remove'])
        self.assertTrue(result['platform_flush'])
        self.assertEqual(result['pending'], 1)
        self.assertFalse(result['list_empty_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(events+['platform_remove', 'connect'])

    def test_sysfs_setter_range_and_error(self):
        replay = self.hal().replay_cooling_sysfs
        for state in (-1, 2):
            invalid = replay(state, 1, 2, 0)
            self.assertEqual(invalid['result'], -22)
            self.assertFalse(invalid['setter_under_mutex'])
        for state in (0, 1):
            for status in (0, -5):
                valid = replay(state, 1, 2, status)
                self.assertEqual(valid['result'], status or 2)
                self.assertTrue(valid['setter_under_mutex'])
                self.assertFalse(valid['write_allowed'] or valid['cell_lifetime_verified'])
        with self.assertRaises(ValueError):
            replay(True, 1, 2, 0)

    def test_scheduler_error_retains_selection_bits(self):
        replay = self.hal().replay_scheduler_file
        for selectors, mask in (([1], 2), ([2], 4), ([1, 2], 6)):
            error = replay(selectors, 'sched_switch', 'attach_error')
            self.assertEqual(error['attach_return_bits'], mask)
            self.assertEqual(error['remaining'], [0, 0])
            enabled = replay(selectors, 'sched_switch', 'enabled')
            self.assertEqual(enabled['attach_return_bits'], mask | 0x401)
            self.assertFalse(enabled['registration_verified'])

    def test_adsp_current_needs_complete_word(self):
        decode = self.hal().replay_adsp_current
        for size in (1, 32, 33, 34, 35):
            self.assertIsNone(decode(bytes(size))['candidate_value'])
        for value, expected in [(0, 0), (499, 0), (500, 1), (-500, -1), (1500, 2), (-1500, -2),
                                (2**31-1, None), (-2**31, None)]:
            result = decode(bytes(32)+struct.pack('<i', value))
            self.assertEqual(result['candidate_value'], expected)
            self.assertFalse(result['freshness_verified'] or result['units_verified'] or result['protection_verified'])
        for size in (0, 513):
            with self.assertRaises(ValueError):
                decode(bytes(size))

    def test_candidate_ibus_scaling_and_short_reads(self):
        decode = self.hal().replay_ibus_block
        for table, mask in [(0x17e58, 0xffff), (0x19330, 0xfff)]:
            for word in range(65536):
                sample = decode(table, word.to_bytes(2, 'big'), 2)
                self.assertEqual(sample['candidate_value'], (word & mask)*15//8)
            self.assertFalse(sample['units_verified'] or sample['physical_shunt_verified']
                             or sample['read_only_verified'] or sample['write_allowed'])
            for data, count in [(bytes(2), 1), (bytes(1), 2), (bytes(2), -5), (bytes(3), 3)]:
                self.assertIsNone(decode(table, data, count)['candidate_value'])
        with self.assertRaises(ValueError):
            decode(0x18b80, bytes(2), 2)

    def test_ibus_consecutive_signed_comparison(self):
        monitor = self.hal().replay_ibus_monitor
        for first, active, second in [(101, 0, None), (100, 1, 101), (101, 1, -5)]:
            early = monitor(first, active, second, 100, 1, 31, False)
            self.assertEqual((early['count'], early['next_setting']), (2, 31))
            hit = monitor(first, active, second, 100, 2, 31, False)
            self.assertEqual((hit['count'], hit['next_setting'], hit['setter_branch']), (3, 30, True))
            self.assertFalse(hit['write_allowed'] or hit['units_verified'] or hit['protection_verified'])
        self.assertEqual(monitor(100, 1, 100, 100, 2, 31, False)['count'], 0)
        self.assertFalse(monitor(101, 1, None, 100, 2, 31, True)['setter_branch'])
        self.assertFalse(monitor(101, 0, None, 100, 2, 30, False)['setter_branch'])
        with self.assertRaises(ValueError):
            monitor(1, 0, 10, 100, 0, 31, False)

    def test_scheduler_last_user_cleanup(self):
        replay = self.hal().replay_scheduler_cleanup
        targets = ['sched_switch', 'sched_wakeup_new', 'sched_wakeup']
        for flags, counts in [(1 << 15, [1, 0]), (1 << 16, [0, 1]), (3 << 15, [1, 1])]:
            result = replay(flags, counts)
            self.assertEqual(result['remaining'], [0, 0])
            self.assertEqual(result['unregister_attempts'], targets)
            self.assertFalse(result['rollback_verified'] or result['release_allowed'])
        self.assertEqual(replay(1 << 15, [1, 1])['unregister_attempts'], [])
        self.assertEqual(replay(1 << 16, [1, 0])['remaining'], [1, 0xffffffff])
        with self.assertRaises(ValueError):
            replay(0, [True, 1])

    def test_managed_cell_put_matches_identity(self):
        for requested, count, left, last in [(8, 1, 1, False), (7, 2, 1, False), (7, 1, 0, True)]:
            result = self.hal().replay_cell_put(7, requested, count)
            self.assertEqual((result['remaining'], result['last_reference']), (left, last))
            self.assertEqual(result['managed_callback'], 0xc5b918 if requested == 7 else None)
            self.assertFalse(result['release_observed'] or result['write_allowed'])
        with self.assertRaises(ValueError):
            self.hal().replay_cell_put(7, 7, 0)

    def test_disconnect_does_not_certify_drain(self):
        replay = self.hal().replay_glink_dispatch
        normal = ['lookup', 'invoke', 'return', 'retire']
        for cause in ('endpoint_down', 'ssr_down', 'pdr_down'):
            for i, phase in enumerate(('queued', 'resolved', 'running', 'returned', 'retired')):
                result = replay(normal[:i]+[cause]+normal[i:])
                self.assertEqual(result['disconnect_phases'], [phase])
                self.assertTrue(result['frame_retired'])
                self.assertFalse(result['disconnect_drain_verified'] or result['release_allowed'])

    def test_unregister_around_unlocked_callback(self):
        replay = self.hal().replay_glink_dispatch
        early = replay(['unregister', 'lookup', 'retire'])
        self.assertTrue(early['frame_retired'])
        self.assertFalse(early['lifetime_gap'])
        gap = replay(['lookup', 'unregister', 'invoke'])
        self.assertEqual(gap['phase'], 'quarantined')
        self.assertTrue(gap['lifetime_gap'])
        running = replay(['lookup', 'invoke', 'unregister', 'return', 'retire'])
        self.assertTrue(running['lifetime_gap'])
        self.assertFalse(running['client_lifetime_verified'] or running['release_allowed'])
        for events in (['invoke'], ['lookup', 'retire'], ['unregister', 'lookup', 'invoke']):
            with self.assertRaises(ValueError):
                replay(events)

    def test_trace_attach_failure_paths(self):
        replay = self.hal().replay_trace_failure
        for bits, helpers in [(0, []), (1, [0x1eee3c]), (2, [0x1eef04]), (3, [0x1eee3c, 0x1eef04])]:
            result = replay(0, -16, flags=bits << 15)
            self.assertEqual(result['normal_helpers'], helpers)
            self.assertEqual(result['wrapper_result'], -16)
            self.assertFalse(result['rollback_verified'] or result['release_allowed'])
        last = replay(2, -12)
        self.assertTrue(last['clear_event_pointer'] and last['clear_shared_pointers'])
        shared = replay(2, -12, event_count=2, shared_count=1)
        self.assertEqual(shared['remaining'], 1)
        self.assertFalse(shared['clear_event_pointer'] or shared['clear_shared_pointers'])
        for args in [(1, -1), (0, 0), (2, True)]:
            with self.assertRaises(ValueError):
                replay(*args)

    def test_lookup_unlink_preserves_distinct_matches(self):
        rows = [('buck', 'oplus_soc_backup'), ('other', 'oplus_soc_backup'), ('buck', 'oplus_soc_backup')]
        result = WaffleHal.replay_backup_removal('buck', rows, [0, 1])
        self.assertEqual((result['before'], result['after']), ([0, 2], [2]))
        self.assertFalse(result['write_allowed'] or result['handle_revocation_verified'])
        for bad in ([0, 0], [3], [-1], [False]):
            with self.assertRaises(ValueError):
                WaffleHal.replay_backup_removal('buck', rows, bad)

    def test_late_notification_completes_without_refresh(self):
        for soccp, opcode, key in [(False, 0x32, 42), (True, 0x301, 37)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = soccp
            hal = self.hal()
            ack = (4, Reply(4, key, 0, size=12))
            current = (5, Reply(opcode, key, 0))
            stale = hal.replay_adapter_reconnect(4, 1, [], [ack])
            self.assertEqual(stale['retry_getter'], 1)
            self.assertIsNone(stale['source_epoch'])
            self.assertFalse(stale['freshness_verified'] or stale['refresh_verified'])
            reset = hal.replay_adapter_timeout(4, 1, [ack], [])
            self.assertIsNone(reset['retry_getter'])
            for pair in ([ack, current], [current, ack]):
                mixed = hal.replay_adapter_wait(5, 1, pair)
                self.assertEqual((mixed['cache_word'], mixed['source_epoch']), (0, 5))
                self.assertFalse(mixed['single_current_reply'])
            for bad in (Reply(4, 0, 0, size=11), Reply(4, 0, 0, owner=0), Reply(4, 0, 0, channel='other')):
                self.assertEqual(hal.replay_adapter_wait(5, 1, [(4, bad)])['completions'], [])

    def test_backup_lookup_deferral_and_names(self):
        rows = [('other', 'oplus_soc_backup'), ('buck', 'ocp_log'), ('buck', 'oplus_soc_backup')]
        for result in (0, -517, -2, -22):
            value = WaffleHal.replay_backup_lookup(result, 'buck', rows)
            self.assertEqual(value['deferred'], result == -517)
            self.assertEqual(value['candidates'], [2] if result in (-2, -22) else [])
            self.assertFalse(value['provider_verified'] or value['write_allowed'])
        with self.assertRaises(ValueError):
            WaffleHal.replay_backup_lookup(False, 'buck', rows)

    def test_adapter_disconnect_and_reconnect(self):
        for soccp, opcode, key in [(False, 0x32, 42), (True, 0x301, 37)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = soccp
            replay = self.hal().replay_adapter_reconnect
            old = (4, Reply(opcode, key, 1))
            current = (5, Reply(opcode, key, 0))
            stale = replay(4, 0, [old], [(5, Reply(opcode, 5, 0))])
            self.assertEqual((stale['down_getter'], stale['retry_getter'], stale['source_epoch']), (1, 1, 4))
            self.assertEqual(stale['work_opcode'], 4)
            self.assertFalse(stale['down_sent'] or stale['retention_verified'] or stale['refresh_verified'])
            replaced = replay(4, 1, [], [current])
            self.assertEqual((replaced['down_getter'], replaced['retry_getter']), (1, 0))
            self.assertFalse(replaced['freshness_verified'] or replaced['protection_verified'])
            race = replay(4, 0, [], [current, old])
            self.assertEqual((race['retry_getter'], race['source_epoch']), (1, 4))
            again = replay(4, 1, [], [], work_state=0)
            self.assertTrue(again['work_transport_skipped'])
            self.assertIsNone(again['retry_getter'])
            with self.assertRaises(ValueError):
                replay(4, 1, [], [current], work_state=0)
            with self.assertRaises(ValueError):
                replay(4, 1, [current], [])

    def test_trace_detach_hides_error(self):
        hal = self.hal()
        for op in range(4):
            event = hal.replay_trace_registration(op, -16)
            self.assertEqual(event['caller'], [0x1efe38, 0x1efee8, 0x1f4bbc, 0x1f4dc0][op])
            self.assertEqual(event['probe'], 0x6d8374 if op < 2 else 0x6d844c)
            self.assertEqual(event['wrapper_result'], -16 if op in (0, 2) else 0)
            self.assertFalse(event['registration_verified'] or event['release_allowed'])
        for op in (True, -1, 4):
            with self.assertRaises(ValueError):
                hal.replay_trace_registration(op, 0)

    def test_timeout_reset_does_not_certify_cache(self):
        for soccp, opcode, key in [(False, 0x32, 42), (True, 0x301, 37)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = soccp
            replay = self.hal().replay_adapter_timeout
            old = (0, Reply(opcode, key, 1))
            quiet = replay(0, 0, [old], [])
            self.assertEqual(quiet['timeout_getter'], -1)
            self.assertEqual(quiet['discarded_completions'], [0])
            self.assertIsNone(quiet['retry_getter'])
            for before, during in [([old], [(1, Reply(opcode, 5, 0))]), ([], [old])]:
                stale = replay(0, 0, before, during)
                self.assertEqual((stale['retry_getter'], stale['source_epoch']), (1, 0))
                self.assertFalse(stale['freshness_verified'] or stale['protection_verified'])
            replaced = replay(0, 0, [old], [(1, Reply(opcode, key, 0))])
            self.assertEqual((replaced['retry_getter'], replaced['source_epoch']), (0, 1))
            self.assertFalse(replaced['cache_invalidation_verified'])
            overwritten = replay(0, 0, [], [(1, Reply(opcode, key, 0)), old])
            self.assertEqual(overwritten['retry_completions'], [1, 0])
            self.assertEqual((overwritten['retry_getter'], overwritten['source_epoch']), (1, 0))
            retained = replay(0, 0xffffffff, [], [(1, Reply(opcode, 5, 0))])
            self.assertEqual(retained['retry_getter'], -1)
            self.assertIsNone(retained['source_epoch'])
            with self.assertRaises(ValueError):
                replay(0, 0, [(1, old[1])], [])

    def test_adapter_generation_is_only_lab_metadata(self):
        for soccp, opcode, key, bound in [(False, 0x32, 42, 76), (True, 0x301, 37, 135)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = soccp
            hal = self.hal()
            same = Reply(opcode, key, 1)
            for epoch in (1, 2):
                sample = hal.replay_adapter_wait(2, 0, [(epoch, same)])
                self.assertEqual(sample['cache_word'], 1)
                self.assertEqual(sample['single_current_reply'], epoch == 2)
                self.assertFalse(sample['generation_verified'] or sample['freshness_verified'])
            stale = hal.replay_adapter_wait(2, 1, [(1, Reply(opcode, 5, 0))])
            self.assertEqual(stale['completions'], [1])
            self.assertEqual(stale['cache_word'], 1)
            self.assertIsNone(stale['source_epoch'])
            mixed = hal.replay_adapter_wait(2, 0, [(2, same), (1, Reply(opcode, key, 0))])
            self.assertEqual((mixed['completions'], mixed['cache_word'], mixed['source_epoch']), ([2, 1], 0, 1))
            self.assertFalse(mixed['single_current_reply'] or mixed['protection_verified'])
            invalid = [Reply(opcode, key, 0, size=20), Reply(opcode, bound, 0),
                       Reply(opcode, key, 0, status=1), Reply(opcode, key, 0, owner=1)]
            self.assertEqual(hal.replay_adapter_wait(2, 1, [(2, r) for r in invalid])['completions'], [])
            with self.assertRaises(ValueError):
                hal.replay_adapter_wait(2, 0, [(3, same)])

    def test_adapter_cache_and_late_replies_are_not_current_limits(self):
        for soccp, opcode, key, other in [(False, 0x32, 42, 37), (True, 0x301, 37, 42)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = soccp
            hal = self.hal()
            cached = (0, 1) if soccp else (1, 0)
            late = Reply(opcode, key, 1)
            for reply, match in [(late, True), (None, False), (Reply(opcode, key, 1, status=1), False),
                                 (Reply(opcode, other, 1), False), (Reply(opcode, key, 1, size=20), False)]:
                sample = hal.replay_adapter_query(0, *cached, reply=reply)
                self.assertEqual(sample['request'], (opcode, key))
                self.assertEqual(sample['getter_return'], 1)
                self.assertIs(sample['matching_reply'], match)
                self.assertFalse(sample['freshness_verified'] or sample['independent_limit_verified'])
            changed = hal.replay_adapter_query(0, *cached, after=not soccp, reply=late)
            self.assertTrue(changed['selector_changed'])
            self.assertEqual((changed['cache_index'], changed['getter_return']), (other, 0))
            self.assertFalse(changed['protection_verified'])
            failed = hal.replay_adapter_query(-110, *cached)
            self.assertEqual((failed['cache_index'], failed['getter_return']), (None, -1))
            self.assertEqual(hal.replay_adapter_query(0, 0xffffffff, 0xffffffff)['getter_return'], -1)
            with self.assertRaises(ValueError):
                hal.replay_adapter_query(0, 0, 0, after=1)

    def test_pps_switch_request_cache_is_not_feedback(self):
        hal = self.hal()
        for prior, check, ma in [(True, None, 800), (False, None, 1000), (False, 1, 800),
                                 (True, 0, 1000), (True, -19, 1000)]:
            for results in [(0, 0), (-110, 0), (0, -61)]:
                result = hal.replay_pps_switch(prior, check, results, (None, None))
                self.assertEqual(result['requested_mv_ma'], (5500, ma))
                self.assertEqual(result['cached_mv_ma'], None if min(results) < 0 else (5500, ma))
                self.assertIsNone(result['measured_current_ua'])
                self.assertFalse(result['independent_limit_verified'] or result['application_verified'])
        with self.assertRaises(ValueError):
            hal.replay_pps_switch(True, False, (0, 0), (None, None))

    def test_equal_offsets_in_distinct_sdam_banks(self):
        for bank, offset, length, overlap in [(0x9d00, 0x76, 1, False), (0x7100, 0x48, 1, False),
                                               (0x7100, 0x58, 1, False), (0x7000, 0x76, 6, True),
                                               (0x7000, 0x75, 2, True), (0x7000, 0x7c, 1, False)]:
            result = WaffleHal.review_sdam_range(bank, offset, length)
            self.assertIs(result['overlaps_ocp'], overlap)
            self.assertFalse(result['writer_verified'] or result['write_allowed'] or result['clear_allowed'])
        with self.assertRaises(ValueError):
            WaffleHal.review_sdam_range(0x7000, 255, 2)

    def test_ocp_range_does_not_authorize_storage_access(self):
        for size in (0, 32, 64, 96, 8160):
            result = self.hal().replay_ocp_storage(size)
            self.assertEqual(result['range_fits'], size >= 64)
            self.assertFalse(result['writer_verified'] or result['write_allowed'] or result['clear_allowed'])
        for invalid in (True, -32, 63, 8192):
            with self.assertRaises(ValueError):
                self.hal().replay_ocp_storage(invalid)

    def test_pps_remote_partial_failure_and_late_completion(self):
        self.assertIs(self.trees['topology']['virtual_buck']['soccp_support'], False)
        for flag, opcode, first in [(False, 0x33, 34), (True, 0x300, 29)]:
            self.trees['topology']['virtual_buck']['soccp_support'] = flag
            hal = self.hal()
            a, b = Reply(opcode, first, 0), Reply(opcode, first+1, 0)
            for results, replies, code, wake, match in [
                    ((0, 0), (a, b), 0, [True, True], [True, True]),
                    ((-110, 0), (None, a), -1, [False, True], [False, False]),
                    ((0, -61), (a, None), -1, [True, False], [True, False]),
                    ((0, 0), (None, None), 0, [False, False], [False, False]),
                    ((-110, -110), (Reply(opcode, first, 0, size=23), Reply(opcode, first+1, 0, status=1)),
                     -1, [False, False], [False, False])]:
                r = hal.replay_pps_remote(results, replies)
                self.assertEqual((r['opcode'], r['attempted'], r['setter_return']), (opcode, [first, first+1], code))
                self.assertEqual((r['success_completions'], r['matching_fields']), (wake, match))
                self.assertFalse(r['application_verified'] or r['protection_verified'] or r['generation_verified'])
                self.assertIsNone(r['shunt_mohm'])
            with self.assertRaises(ValueError):
                hal.replay_pps_remote((0, 0), [True, None])

    def test_battery_node_resolution_cannot_supply_shunt(self):
        hal = self.hal()
        for gauge in (True, False):
            for child in (True, False):
                result = hal.replay_pps_selector(gauge_ok=gauge, child_exists=child)
                self.assertEqual(result['node'], 'child' if gauge and child else 'parent')
                self.assertIs(result['child_lookup'], gauge)
                self.assertIsNone(result['shunt_mohm'])
                self.assertFalse(result['protection_verified'])
        with self.assertRaises(ValueError):
            hal.replay_pps_selector(gauge_ok=1, child_exists=True)

    def test_pps_impedance_is_not_shunt_calibration(self):
        hal = self.hal()
        for vac, iin, status, expected in [(4950, 1000, 0xabcd1388, 50), (4950, 0, 5000, 0),
                                            (5010, 1000, 5000, 0), (5010, -3000, 5000, 3),
                                            (4995, 1000, 5000, 5), (0, 1, 0xffff, 65535000)]:
            result = hal.replay_pps_impedance(vac, iin, status)
            self.assertEqual(result['callback_value'], expected)
            self.assertEqual(result['zero_divisor'], iin == 0)
            self.assertIsNone(result['shunt_mohm'])
            self.assertIsNone(result['measured_current_ua'])
            self.assertFalse(result['protection_verified'])
        with self.assertRaises(ValueError):
            hal.replay_pps_impedance(1, True, 0)
        self.assertFalse(hal.snapshot().shunt_verified)

    def test_changed_reset_mask_or_pmic_binding_requires_review(self):
        masks = self.effects['bus']['gpi']['event31']['scheduling']['reset_masks']
        pmic = self.obs['protection']['pmic']
        pps = self.obs['protection']['pps']
        board = self.trees['topology']['protection']
        reset = self.effects['bus']['gpi']['stop']['reset']
        mmio = self.obs['recovery']['kernel']['mmio']
        sdam = self.obs['protection']['sdam']
        calls = self.obs['protection']['feedback']['inventory']['imported_calls']
        verify = pps['remote']['verification']
        writers = self.obs['protection']['cell_writers']
        for target, field, bad in [(writers, 'gpu', 'ocp_log'), (writers, 'live_write_verified', True),
                                   (verify, 'generation_verified', True), (verify, 'timeout_ticks', 1),
                                   (verify, 'freshness_verified', True), (verify, 'selector_reread', False),
                                   (calls['nvmem_cell_write'], 'oplus_chg_v2', 0),
                                   (calls['tracepoint_probe_register'], 'ufs_qcom', 12),
                                   (sdam, 'ocp_writer_verified', True), (sdam, 'write_offset', 0),
                                   (self.obs['protection']['device_write_sites'], 'amoled_ecm_enable', 14),
                                   (verify, 'timeout_errno', 0), (verify, 'cache_invalidation_verified', True),
                                   (mmio, 'file_masks', []), (mmio, 'counter_repair_verified', True),
                                   (self.obs['protection']['ibus']['bcc_current'], 'input_verified', True),
                                   (self.obs['protection']['ibus']['bcc_current'], 'opcode', 4),
                                   (self.obs['protection']['ibus'], 'adsp_probe', 0),
                                   (self.obs['protection']['ibus'], 'slave_matches', []),
                                   (self.obs['protection']['dispatch'], 'queue_head', 0),
                                   (self.obs['protection']['dispatch'], 'reuse_drain_verified', True),
                                   (self.obs['recovery']['kernel']['lookup'], 'setter_callers', []),
                                   (self.obs['recovery']['kernel']['lookup'], 'cooling_mutex', 0),
                                   (mmio, 'acquire', 0), (mmio, 'registration_sites', []),
                                   (self.obs['protection']['ibus'], 'units_verified', True),
                                   (self.obs['protection']['ibus'], 'selected_verified', True),
                                   (self.obs['protection']['ibus'], 'slots', [56, 128]),
                                   (self.obs['protection']['dispatch'], 'remove_wait_verified', True),
                                   (self.obs['recovery']['kernel']['lookup'], 'quiescence_verified', True),
                                   (writers, 'gpu_remove', 0),
                                   (mmio, 'scheduler_counts', []), (mmio, 'scheduler_hooks', []),
                                   (self.obs['recovery']['kernel']['lookup'], 'release_observed', True),
                                   (self.obs['recovery']['kernel']['lookup'], 'managed_release', 0),
                                   (self.obs['protection']['dispatch'], 'disconnect_drain_verified', True),
                                   (self.obs['protection']['dispatch'], 'client_lifetime_verified', True),
                                   (self.obs['protection']['dispatch'], 'unlock', 0xbcc),
                                   (self.obs['protection']['dispatch'], 'platform_flush', False),
                                   (mmio, 'attach_errors', []), (mmio, 'rollback_verified', True),
                                   (verify['link'], 'direct_cache_store', True), (verify['link'], 'reply_target', 0),
                                   (verify['link'], 'completion_offset', 0),
                                   (self.obs['recovery']['kernel']['lookup'], 'handle_revocation_verified', True),
                                   (self.obs['recovery']['kernel']['lookup'], 'remove', 0),
                                   (mmio, 'callers', []), (verify['link'], 'down_return', -1),
                                   (verify['link'], 'refresh_verified', True), (verify['link'], 'up_opcode', 50),
                                   (verify['link'], 'retention_verified', True),
                                   (self.obs['recovery']['kernel']['lookup'], 'runtime_excluded', True),
                                   (mmio, 'registration_verified', True), (mmio, 'reg_callback', 0),
                                   (mmio, 'probes', []),
                                   (mmio, 'raw_args', 4), (mmio, 'event_class', 0),
                                   (pps['remote'], 'cache_offsets', [2900, 2904]),
                                   (pps['remote'], 'switch_args', [5500, 1000, 800]),
                                   (mmio, 'live_hooks_excluded', True), (mmio, 'callback_stride', 16),
                                   (pps['remote'], 'standard', [0x33, 35, 34]),
                                   (pps['remote'], 'application_verified', True),
                                   (reset, 'indirect_mask_verified', True), (reset, 'offset', 0x23088),
                                   (pmic, 'static_lock', 'mutex'), (pps, 'dynamic_rmos_verified', True),
                                   (pps, 'property_calls', 44), (pps, 'battery_selectors', 0),
                                   (masks, 'initial_shadow', 0x47), (masks, 'allocated_state', 4),
                                   (pmic, 'extended_bus', False), (pmic, 'absent_config', 0x1838),
                                   (board, 'pmk_can_sleep_property', True), (board, 'pps_input_node_present', True),
                                   (pps, 'shunt_calibration_verified', True), (pps, 'functions', [307, 310, 1007])]:
            old = target[field]
            target[field] = bad
            with self.assertRaises(ValueError):
                self.hal()
            target[field] = old

    def test_board_irq_can_consume_stale_event_without_tasklet(self):
        hal = self.hal()
        tx = bytes(14)+bytes((0x31, 0))
        for state in range(5):
            irq = hal.replay_irq(state, 8)
            self.assertEqual(irq['consumers'], ['irq'] if state > 1 else [])
            self.assertFalse(irq['pending'] or irq['queued'] or irq['release_allowed'])
            if irq['consumers']:
                result = hal.replay_consumer(0, -5, [tx], [], callback_valid=(True, True))
                self.assertEqual(result['advanced'], 1)
                self.assertFalse(result['completion_accepted'])
        self.assertEqual(hal.replay_irq(3, 4)['consumers'], [])
        self.assertEqual(hal.replay_irq(3, 8, flags=(1, 0))['consumers'], ['irq'])

    def test_deferred_irq_coalesces_and_rechecks_controller(self):
        hal = self.hal()
        first = hal.replay_irq(3, 8, flags=(3, 1))
        self.assertTrue(first['queued'] and first['pending'])
        for state in (1, 2):
            again = hal.replay_irq(3, 8, flags=(1, 1), pending=first['pending'], tasklet_state=state)
            self.assertFalse(again['queued'] or again['pending'] or again['release_allowed'])
            self.assertEqual(again['consumers'], [] if state == 1 else ['tasklet'])
        with self.assertRaises(ValueError):
            hal.replay_irq(3, 8, tasklet_state=2)

    def test_spmi_read_chunks_and_failed_tail(self):
        read = self.hal().replay_spmi_read
        self.assertEqual(read(0x7076, 6)['requests'], [(0x7076, 6, 0x38)])
        self.assertEqual(read(0xf0, 25)['requests'],
                         [(0xf0, 16, 0x20), (0x100, 8, 0x38), (0x108, 1, 0x38)])
        self.assertEqual(read(0xff, 2)['requests'], [(0xff, 2, 0x20)])
        for i in range(3):
            result = read(0x7076, 17, fail_at=i)
            self.assertEqual(len(result['requests']), i+1)
            self.assertEqual(result['completed_bytes'], 8*i)
            self.assertFalse(result['clear_allowed'] or result['coherent_snapshot_verified'])
        for addr, length, fail in [(0xffff, 2, None), (0, 0, None), (0, 1, 1), (True, 1, None)]:
            with self.assertRaises(ValueError):
                read(addr, length, fail_at=fail)

    def test_consumption_after_reset_keeps_callback_before_advance(self):
        hal = self.hal()
        tx = bytes.fromhex('00300000') + bytes(10) + bytes((0x31, 0))
        rx = bytes(14) + bytes((0x31, 1))
        for result, expected in [(-5, [0, 1, 2]), (0, [1, 2])]:
            replay = hal.replay_consumer(0, result, [tx, rx], [tx], callback_valid=(True, True))
            self.assertEqual([i for i, call in replay['callbacks']], expected)
            self.assertEqual(replay['callbacks'][-1][1]['flags'], 0x3000)
            self.assertEqual((replay['advanced'], replay['pending']), (3, 0))
            self.assertFalse(replay['completion_accepted'] or replay['release_allowed'])
        stalled = hal.replay_consumer(0, -5, [rx, tx], [rx], callback_valid=(False, True))
        self.assertEqual((stalled['advanced'], stalled['pending']), (1, 2))
        self.assertEqual(stalled['callbacks'][0][1]['channel'], 'rx')
        with self.assertRaises(ValueError):
            hal.replay_consumer(1, -5, [bytes(16)], [], callback_valid=(True, True))
        self.assertFalse(hal.snapshot().late_events_excluded)

    def test_provider_and_consumer_evidence_changes_rejected(self):
        provider = self.obs['protection']['sdam']
        stop = self.effects['bus']['gpi']['stop']
        schedule = self.effects['bus']['gpi']['event31']['scheduling']
        for obj, key, value in [(schedule, 'direct_when_zero', False), (schedule, 'mode_offset', 0),
                                (self.trees['topology']['switch_bus'], 'channel_flags', [1, 1]),
                                (provider, 'ext_read_limits', [8, 16]), (provider, 'runtime_segmentation_verified', True),
                                (provider, 'effective_lock_verified', True),
                                (provider, 'cross_read_snapshot_verified', True),
                                (provider, 'regmap_lock_slots', [56, 48]), (provider, 'read_offset', 0x278),
                                (stop, 'event31_state_gate', True), (stop, 'cursor_offset', 40),
                                (stop, 'callback_before_advance', False)]:
            old = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = old

    def test_reset_failure_preserves_old_event_and_success_misses_late_event(self):
        hal = self.hal()
        for channel in (0, 1):
            own = bytes(14) + bytes((0x31, channel))
            other = bytes(14) + bytes((0x31, 1-channel))
            for result, indices in [(-5, [0, 2]), (0, [2])]:
                replay = hal.replay_reset_events(channel, result, [own, other], [own])
                self.assertEqual(replay['callback_candidates'], indices)
                self.assertEqual(replay['entries'][0][14], 0x31 if result else 0xff)
                self.assertEqual(replay['entries'][1:], [other, own])
                self.assertFalse(replay['completion_accepted'] or replay['release_allowed'])
        for entry in [bytes(15), bytes(17), bytes(15)+b'\x02', bytearray(16)]:
            with self.assertRaises(ValueError):
                hal.replay_reset_events(0, -5, [], [entry])

    def test_ocp_publication_interrupted_between_fields(self):
        hal = self.hal()
        old = bytes.fromhex('01 02 03 ff')*3
        cell = bytes.fromhex('a4 55 b5 66 c6 77')
        expected = bytes.fromhex('55 0a 04 ff 66 0b 05 ff 77 0c 06 ff')
        for count, end in enumerate((0, 2, 4, 6, 8, 10, 12)):
            sample = hal.replay_ocp_update(old, cell, count)
            self.assertEqual(sample['state'], expected[:end]+old[end:])
            self.assertEqual(sample['between_fields'], count % 2 == 1)
            self.assertFalse(sample['coherent_snapshot_verified'] or sample['clear_allowed'])
        partial = hal.replay_ocp_update(old, cell[:2], 1)
        self.assertEqual(partial['records'], [(3, 0xa55), (3, 0x201), (3, 0x201)])
        updated = hal.replay_ocp_update(old, cell[:2], 2)
        self.assertEqual(updated['records'], [(4, 0xa55), (3, 0x201), (3, 0x201)])
        for invalid in (-1, 7, False):
            with self.assertRaises(ValueError):
                hal.replay_ocp_update(old, cell, invalid)

    def test_equal_length_rereads_can_mix_ocp_records(self):
        hal = self.hal()
        a = bytes.fromhex('ab 01 21 02 32 03')
        b = bytes.fromhex('44 04 55 05 66 06')
        mixed = hal.replay_ocp_cells(a, [a, b, a], device_present=True)
        self.assertEqual(mixed['records'], [(3, 0xa01), (5, 0x505), (2, 0x303)])
        self.assertTrue(mixed['changed'] and mixed['clear_path'])
        for cell in (a, b):
            stable = hal.replay_ocp_cells(cell, [cell]*3, device_present=True)
            self.assertNotEqual(stable['records'], mixed['records'])
            self.assertFalse(stable['changed'])
            for sample in (stable, mixed):
                self.assertFalse(sample['coherent_snapshot_verified'] or sample['clear_allowed'])

    def test_ocp_cell_truncation_stops_decode(self):
        hal = self.hal()
        short = hal.replay_ocp_cells(bytes(6), [bytes(2), bytes(3), bytes(6)], device_present=True)
        self.assertEqual(short['records'], [(0, 0)])
        self.assertEqual(short['error'], -22)
        self.assertFalse(short['clear_path'])
        with self.assertRaises(ValueError):
            hal.replay_ocp_cells(bytes(2), [2], device_present=True)

    def test_ocp_log_size_is_not_a_clear_guard(self):
        hal = self.hal()
        for size in range(7):
            reads = [size]*(size//2)
            self.assertTrue(hal.replay_ocp(size, reads, device_present=True)['clear_path'])
            self.assertEqual(hal.replay_ocp(size, reads, device_present=False),
                             dict(clear_path=False, error=-517))
        for reads in ([1, 6, 6], [6, 3, 6], [6, 6, 5]):
            self.assertEqual(hal.replay_ocp(6, reads, device_present=True),
                             dict(clear_path=False, error=-22))
        for size, reads in [(7, []), (6, [6]), (6, [6, True, 6])]:
            with self.assertRaises(ValueError):
                hal.replay_ocp(size, reads, device_present=True)
        self.assertFalse(hal.snapshot().protection_verified)

    def test_visibility_and_recovery_changes_require_review(self):
        attr = self.message['attribute']['descriptor']
        stop = self.effects['bus']['gpi']['stop']
        for obj, key, value in [(attr, 'runtime_access_verified', True), (attr, 'always_visible_id', 17),
                                (attr, 'visibility_callback', 0), (stop, 'restart_can_hide_stop_error', False)]:
            original = obj[key]
            obj[key] = value
            with self.assertRaises(ValueError):
                self.hal()
            obj[key] = original
