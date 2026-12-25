"""Synthetic records only. No writes to hardware or access to live policy."""
import json
from pathlib import Path
import unittest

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
        for target, field, bad in [(masks, 'initial_shadow', 0x47), (masks, 'allocated_state', 4),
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
