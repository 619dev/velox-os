"""Synthetic records only. No writes to hardware or access to live policy."""
import json
import struct
from pathlib import Path
import unittest
from tempfile import TemporaryDirectory

from controller.link import Reply
from controller.ramdisk_scope import check_boot_arguments, inspect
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

    def test_boot_argument_scope_and_alignment(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('boot', 'init_boot', 'recovery'):
                (root / (name+'.img')).write_bytes(bytes(4096))
            vendor = root / 'vendor_boot.img'
            header = bytearray(4096)
            struct.pack_into('<I', header, 2112, 108)
            info = dict(ramdisk_bytes=4097, dtb_bytes=1, bootconfig_bytes=16)
            headers = dict(vendor_boot=info)
            for value in (b'bootconfig', b'panic_on_warn', b'ibus_rsns'):
                vendor.write_bytes(header + bytes(16384) + value.ljust(16, b'\0'))
                if value == b'bootconfig':
                    check_boot_arguments(root, headers)
                else:
                    with self.assertRaisesRegex(ValueError, 'review .* arguments'):
                        check_boot_arguments(root, headers)
            vendor.write_bytes(header + bytes(16384+15))
            with self.assertRaisesRegex(ValueError, 'short vendor bootconfig'):
                check_boot_arguments(root, headers)
            (root / 'init_boot.img').write_bytes(bytes(44)+b'warn_limit'.ljust(4052, b'\0'))
            with self.assertRaisesRegex(ValueError, 'warning arguments in init_boot'):
                check_boot_arguments(root, headers)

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

    def test_review_warning_and_input_literals_before_module_skip(self):
        for name, token in ((b'init.rc', b'kernel.panic_on_warn'), (b'init', b'WARN_LIMIT'),
                            (b'a.ko', b'panic_on_taint'), (b'a.ko', b'IBUS_OCP_IRQ'),
                            (b'config', b'ibus_rsns')):
            with self.assertRaisesRegex(ValueError, 'review'):
                inspect(newc(name, token) + newc(b'TRAILER!!!'))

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
        markers = [b'usbin-ocp', b'vbus_fuse', b'protect-wired', b'board,milli-ohm', b'usb-cutoff',
                   b'usbin-oc-latch', b'vbus_efuse', b'input-i-sense', b'wired-oc-irq', b'fault-latched-usbin', b'vbus-input-trip',
                   b'oc_alert_port_usbin', b'ibus-monitor-r_sample', b'oc-flag-usbin', b'vbus_sense_ratio', b'oc-feedback-wired', b'vbus_oc_readback']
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

    def test_remote_project_type_and_runtime_flags_are_separate(self):
        select = self.hal().replay_gauge_selection
        self.assertIsNone(select(None)['project_type'])
        self.assertEqual(select(None)['getter_result'], select(bytes(100))['getter_result'])
        self.assertTrue(select(bytes(75)+bytes([2])+bytes(24))['type_two_branch'])
        self.assertFalse(select(bytes(100))['active_gauge_verified'])
        with self.assertRaises(ValueError):
            select(bytes(99))

    def test_remote_bcc_roundtrip_and_error_length(self):
        hal = self.hal()
        for value in (-32768, -1, 0, 1, 32767):
            for flags, kind in [((False, False), -1), ((True, False), 0), ((False, True), 1), ((True, True), 1)]:
                packed = hal.replay_remote_bcc(gate=True, sample=value, read_status=0, flags=flags)
                frame = packed['frame']
                self.assertEqual(struct.unpack_from('<i', frame, 44)[0], -1000*value)
                self.assertEqual(struct.unpack_from('<i', frame, 80)[0], kind)
                self.assertEqual(packed['candidate_value'], -value)
                self.assertFalse(packed['freshness_verified'] or packed['release_allowed'])
        stale = hal.replay_remote_bcc(gate=True, sample=42, read_status=514, flags=(True, False))
        self.assertIsNone(stale['candidate_value'])
        self.assertEqual(struct.unpack_from('<I', stale['frame'], 524)[0], 0)
        with self.assertRaises(ValueError):
            hal.replay_bcc_frame(stale['frame'])
        disabled = hal.replay_remote_bcc(gate=False, sample=42, read_status=0, flags=(True, False))
        self.assertIsNone(disabled['candidate_value'])
        self.assertEqual(struct.unpack_from('<i', disabled['frame'], 44)[0], 0)
        with self.assertRaises(ValueError):
            hal.replay_remote_bcc(gate=True, sample=32768, read_status=0, flags=(True, False))

    def test_ibat_scale_and_otg_do_not_authorize_input(self):
        replay = self.hal().replay_remote_power
        for model in (47, 74, 76, 255):
            for raw in range(256):
                out = replay(model, raw, raw, read_ok=True, setter_ok=True)
                self.assertEqual(out['ibat_scale_tenths'], (20 if raw == 1 else 25 if raw == 2 else 10)
                                 if model in (74, 76) else None)
                self.assertEqual(out['otg_request_ma'], (raw % 128)*50)
                self.assertIsNone(out['input_limit_ma'])
                self.assertFalse(out['hardware_feedback_verified'] or out['release_allowed'])
        self.assertIsNone(replay(74, 1, 100, read_ok=False, setter_ok=False)['ibat_scale_tenths'])

    def test_last_active_reference_wakes_once(self):
        replay = self.hal().replay_cooling_remove
        pending = ['begin_show', 'begin_set', 'put_cell', 'remove_groups']
        for first, last in [('end_show', 'end_set'), ('end_set', 'end_show')]:
            self.assertEqual(replay(pending+[first])['wakeups'], 0)
            done = replay(pending+[first, last])
            self.assertEqual((done['active_refs'], done['wakeups']), (0, 1))
        self.assertEqual(replay(['put_cell', 'remove_groups'])['wakeups'], 0)

    def test_endpoint_rebuild_does_not_accept_previous_owner_frame(self):
        replay = self.hal().replay_endpoint_rebuild
        for matched, waits in [(True, [280]), (False, [280, 312])]:
            result = replay(matched=matched, completions=[True]*len(waits), queued=True)
            self.assertEqual(result['queue']['outcomes'], ['quarantined'])
            self.assertEqual(result['waits'], waits)
            for i in range(len(waits)):
                failed = replay(matched=matched, completions=[True]*i+[False], queued=True)
                self.assertFalse(failed['callback_installed'] or failed['release_allowed'])
                self.assertEqual(failed['queue']['outcomes'], ['unmatched'])
        with self.assertRaises(ValueError):
            replay(matched=False, completions=[False, True], queued=False)

    def test_last_user_unregister_failure_continuation(self):
        replay = self.hal().replay_scheduler_users
        for selector in (1, 2):
            for fault in ('missing_array', 'allocation_failure'):
                events = [('acquire', 'a', selector, None), ('release', 'a', selector, ('sched_switch', fault))]
                out = replay(events)
                self.assertEqual(out['remaining'], [0, 0])
                self.assertEqual(len(out['steps'][-1]['unregister']), 3)
                error = out['unregister_faults'][0]
                self.assertEqual(error['returned'], -2 if fault == 'missing_array' else 0)
                self.assertEqual(error['in_place_stub'], fault == 'allocation_failure')
                self.assertFalse(out['registration_verified'] or out['release_allowed'])
                with self.assertRaises(ValueError):
                    replay([('acquire', 'b', 1, None)]+events)

    def test_shared_scheduler_failure_until_last_release(self):
        replay = self.hal().replay_scheduler_users
        events = [('acquire', 'a', 1, 'sched_wakeup_new'), ('acquire', 'b', 2, None),
                  ('acquire', 'b', 1, None), ('release', 'a', 1, None),
                  ('release', 'b', 2, None), ('release', 'b', 1, None),
                  ('acquire', 'c', 2, None)]
        result = replay(events)
        steps = result['steps']
        self.assertEqual([s['counts'] for s in steps], [[1, 0], [1, 1], [2, 1], [1, 1], [1, 0], [0, 0], [0, 1]])
        self.assertEqual(steps[0]['undo'], ['sched_wakeup'])
        self.assertEqual([i for i, s in enumerate(steps) if s['register']], [0, 6])
        self.assertEqual([i for i, s in enumerate(steps) if s['unregister']], [5])
        self.assertFalse(result['registration_verified'] or result['release_allowed'])
        for bad in (events[:1]*2, events[3:4], events[:1]+[('acquire', 'b', 2, 'sched_switch')]):
            with self.assertRaises(ValueError):
                replay(bad)

    def test_cooling_attribute_drain(self):
        replay = self.hal().replay_cooling_remove
        events = ['begin_show', 'begin_show', 'begin_set', 'put_cell', 'remove_groups']
        for step in ['end_show', 'end_set', 'end_show']:
            state = replay(events)
            self.assertTrue(state['sysfs_waiting'] and state['callback_pending'])
            for blocked in ('begin_show', 'begin_set', 'free_stats', 'put_device'):
                with self.assertRaises(ValueError):
                    replay(events+[blocked])
            events.append(step)
        done = replay(events+['free_stats', 'put_device'])
        self.assertEqual(done['phase'], 'released')
        self.assertTrue(done['overlap'])
        self.assertFalse(done['sysfs_waiting'] or done['quiescence_verified'])
        with self.assertRaises(ValueError):
            replay(['begin_show', 'put_cell', 'devres_unregister'])

    def test_endpoint_destroy_serializes_callback_only(self):
        replay = self.hal().replay_rx_pending
        events = ['begin_rx', 'unregister_rpmsg']
        self.assertTrue(replay(events)['destroy_waiting'])
        events += ['publish', 'end_rx']
        state = replay(events)
        self.assertTrue(state['pending'])
        self.assertFalse(state['producer_registered'] or state['callback_drain_verified'])
        self.assertEqual(replay(events+['start', 'finish'])['consumed'], 1)
        for bad in ('begin_rx', 'publish', 'end_rx'):
            with self.assertRaises(ValueError):
                replay(events+[bad])

    def test_smart_bcc_uses_transport_status_and_signed_average(self):
        replay = self.hal().replay_smart_bcc
        first = (0, -10, None, None)
        other = (-5, None, 0, 3)
        for mode, expected in [(0, -7), (1, -3)]:
            result = replay([first, other], mode)
            self.assertEqual(result['paths'], [490, 404])
            self.assertEqual(result['candidate_value'], expected)
            self.assertFalse(result['freshness_verified'] or result['input_verified'] or result['release_allowed'])
        self.assertIsNone(replay([first, (-5, None, -110, 3)], 0)['candidate_value'])
        self.assertIsNone(replay([(0, 2**30, None, None)]*2, 1)['candidate_value'])
        for invalid in ([], [first]*3, [(0, 1, -5, 2)], [(-5, None, None, 2)]):
            with self.assertRaises(ValueError):
                replay(invalid, 0)

    def test_bcc_error_cannot_release_cache(self):
        query = self.hal().replay_bcc_query
        frame = struct.pack('<III32xi476xI', 0x800a, 1, 0x10003, 1500, 512)
        for status in (-107, -110, -5, 0):
            for epoch in (True, False):
                sample = query(status, frame, same_epoch=epoch)
                self.assertEqual(sample['candidate_value'], 2 if status == 0 and epoch else None)
                self.assertFalse(any(sample[key] for key in ('freshness_verified', 'units_verified',
                                     'input_verified', 'protection_verified', 'release_allowed')))
        self.assertIsNone(query(0, same_epoch=True)['candidate_value'])
        with self.assertRaises(ValueError):
            query(False, frame)

    def test_smb_wait_mask_and_state_dispatch(self):
        replay = self.hal().replay_smb_events
        mask = (1 << 25) | (1 << 24) | (1 << 15) | 4
        self.assertEqual(replay(mask | 1, 6, 6)['events'], [])
        self.assertEqual(replay(mask, 6, 6)['events'], [2, 15, 24])
        self.assertEqual(replay(mask, 6, 6)['requested_substate'], 1)
        self.assertEqual(replay(mask, 6, 7)['route'], 'transition')
        self.assertEqual(replay(4, 6, 6)['route'], 'absent')
        self.assertEqual(replay(mask, 9, 9)['route'], 'unmodeled')
        for bad in (-1, True, 1 << 32):
            with self.assertRaises(ValueError):
                replay(bad, 6, 6)
            with self.assertRaises(ValueError):
                replay(mask, 7, 7, vin_word=bad)

    def test_smb_wireless_screening_never_proves_cutoff(self):
        replay = self.hal().replay_smb_events
        for state in (7, 8):
            for present, flag, word, parent, sub in (
                    (None, None, None, None, None), (False, True, 10000, 4, None),
                    (True, False, 10000, None, None), (True, True, 10000, None, 1),
                    (True, True, 9999, 2 if state == 7 else None, None if state == 7 else 1),
                    (True, True, None, None, None if state == 7 else 1)):
                result = replay(1 << 15, state, state, parallel_smb=present,
                                screen_flag=flag, vin_word=word)
                self.assertEqual((result['requested_parent'], result['requested_substate']), (parent, sub))
                self.assertFalse(result['latch_clear_verified'] or result['input_cutoff_verified']
                                 or result['release_allowed'])

    def test_smb_vin_failure_does_not_suppress_unsigned_comparison(self):
        replay = self.hal().replay_smb_events
        for word, parent in ((0, 2), (9999, 2), (10000, None), (0xffffffff, None)):
            result = replay(1 << 15, 7, 7, parallel_smb=True, screen_flag=True,
                            vin_word=word, vin_status=512)
            self.assertEqual(result['requested_parent'], parent)
            self.assertTrue(result['vin_compared'])
            self.assertFalse(result['vin_read_ok'] or result['input_cutoff_verified'])
        with self.assertRaises(ValueError):
            replay(1 << 15, 7, 7, vin_status=True)

    def test_platform_teardown_cannot_recover_unready_gauge(self):
        replay = self.hal().replay_gauge_sampling
        for first in ('init_error', 'init'):
            result = replay([first, 'platform_deinit', 'init', 'sample'])
            self.assertEqual(result['retry_blocked'], first == 'init_error')
            self.assertEqual(result['outcomes'][-1], 'zero_without_read' if first == 'init_error'
                             else 'attempt_read')
            self.assertFalse(result['sample_verified'] or result['release_allowed'])

    def test_cv_irq_request_priority_and_entry(self):
        replay = self.hal().replay_cv_irq
        for rt, fault, config, ma, request in (
                (0, 0, 0, 299, 0), (0, 0, 0, 300, 2), (0, 128, 0, 299, 1),
                (0, 129, 1, 300, 0), (4, 129, 1, 300, 1)):
            for state in range(5):
                r = replay(state, rt, fault, config, ma, (0,)*4, slot_present=True)
                self.assertEqual(r['handler'], 'main' if state == 1 else 'init')
                self.assertEqual(r['request'], request)
                self.assertEqual(r['candidate_latch'], bool(rt & 4))
                self.assertEqual(r['adjustment'], ('increase', 'decrease', None)[request])
                self.assertFalse(r['input_cutoff_verified'] or r['latch_clear_verified'] or r['release_allowed'])

    def test_cv_irq_query_failures_leave_default_target(self):
        replay = self.hal().replay_cv_irq
        for failed in range(5):
            statuses = tuple(int(i == failed) for i in range(4))
            result = replay(1, 4, 128, 1, 0, statuses, slot_present=failed != 4)
            self.assertIsNone(result['candidate_latch'])
            self.assertEqual((result['request'], result['next_target'], result['handler_status']), (2, 4, 0))
        with self.assertRaises(ValueError):
            replay(5, 0, 0, 0, 0, (0,)*4, slot_present=True)

    def test_vin_mux_masked_write_and_adc_after_error(self):
        hal = self.hal()
        for model in (32, 41, 46, 50):
            result = hal.replay_vin_mux(model, 0)
            self.assertEqual(result['mux_status'], 513)
            self.assertIsNone(result['proposed_byte'])
        for model in (71, 76, 89):
            for previous in range(256):
                result = hal.replay_vin_mux(model, previous)
                self.assertEqual(result['proposed_byte'], previous | 3)
                self.assertFalse(result['read_only_verified'] or result['release_allowed'])
            for read, write in ((1, 0), (0, 2)):
                result = hal.replay_vin_mux(model, 0, read_status=read, write_status=write)
                self.assertEqual(result['proposed_byte'], None if read else 3)
                self.assertTrue(result['adc_attempted'])
                sample = hal.replay_pm07_adc(11, available=True, result=1, mux_status=result['mux_status'])
                self.assertFalse(sample['candidate_sample'])
        with self.assertRaises(ValueError):
            hal.replay_vin_mux(60, 0)

    def test_pm07_missing_current_lookup_does_not_infer_channel(self):
        replay = self.hal().replay_pm07_adc
        miss = replay(46, available=False, result=1)
        self.assertEqual(miss['lookup_status'], 0)
        self.assertIsNone(miss['selected'])
        self.assertIsNone(miss['channel'])
        self.assertFalse(miss['candidate_sample'])
        with self.assertRaises(ValueError):
            replay(46, available=True, result=1, mux_status=1)

    def test_pm07_stale_copy_and_failed_selection(self):
        replay = self.hal().replay_pm07_adc
        for logical, channel in ((11, 0x12), (46, 0x17)):
            for status in range(5):
                r = replay(logical, available=True, result=status)
                self.assertEqual(r['channel'], channel)
                self.assertEqual(r['output_copied'], status in (1, 4))
                self.assertEqual(r['candidate_sample'], status == 1)
                self.assertFalse(r['shunt_verified'] or r['independent_protection_verified'] or r['release_allowed'])
            self.assertFalse(replay(logical, available=True, result=1, transport_status=1)['output_copied'])
        mux = replay(11, available=True, result=1, mux_status=513)
        self.assertTrue(mux['output_copied'])
        self.assertFalse(mux['candidate_sample'])

    def test_platform_rebind_requires_release_and_matching_selector(self):
        replay = self.hal().replay_platform_rebind
        for selector in (3, 4, 5):
            for gate in (True, False):
                for ready in (True, False):
                    for called in (True, False):
                        r = replay(selector, gate=gate, prior_ready=ready, teardown_called=called)
                        self.assertEqual(r['reconstructed'], selector == 4 and gate and ready and called)
                        self.assertEqual(r['retry_blocked'], not ready)
                        self.assertFalse(r['teardown_invocation_verified'] or r['release_allowed'])
        with self.assertRaises(ValueError):
            replay(True, gate=True, prior_ready=True, teardown_called=True)

    def test_cv_four_initialization_is_not_main_or_cutoff(self):
        hal = self.hal()
        irq = hal.replay_cv_irq(1, 0, 0, 0, 300, (0,)*4, slot_present=True)
        self.assertEqual(irq['next_target'], 4)
        result = hal.replay_cv_four(1, exit_status=0)
        self.assertEqual((result['current'], result['step_write'], result['interval_write']), (4, 20, 300))
        for previous, status in ((4, 0), (1, 513)):
            result = hal.replay_cv_four(previous, exit_status=status)
            self.assertEqual(result['current'], previous)
            self.assertIsNone(result['step_write'])
            self.assertIsNone(result['interval_write'])
            self.assertFalse(result['input_cutoff_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            hal.replay_cv_four(4, exit_status=1)

    def test_wireless_priority_and_neutral_history(self):
        from itertools import product
        replay = self.hal().replay_wireless_irq
        for state, count in ((7, 3), (8, 2)):
            for requests in product(range(3), repeat=count):
                result = replay(state, requests)
                expected = next(value for value in (1, 0, 2) if value in requests)
                self.assertEqual(result['request'], expected)
                self.assertFalse(result['release_allowed'] or result['input_cutoff_verified'])
                for _ in range(2):
                    result = replay(state, (2,)*count, previous=result['retained'])
                    self.assertEqual(result['next_target'], 1 if expected == 0 else 4)
                    self.assertEqual(result['adjustment'], 'increase' if expected == 0 else None)

    def test_wireless_toggle_and_dx_adjustment(self):
        replay = self.hal().replay_wireless_irq
        for flags in ((False, True), (True, False), (True, True)):
            self.assertTrue(replay(7, (1, 2, 2), toggle_flags=flags)['toggle_attempted'])
        self.assertTrue(replay(8, (0, 2), dx_double=True)['double_step'])
        self.assertFalse(replay(8, (2, 2), previous=0, dx_double=True)['double_step'])
        for args in ((8, (1, 2, 2)), (7, (0, 1)), (8, (False, 0))):
            with self.assertRaises(ValueError):
                replay(*args)

    def test_smb_branch_signed_conversion(self):
        replay = self.hal().replay_smb_branch
        for raw, ma in ((0, 0), (3, 1), (-3, -1), (32767, 16014), (-32768, -16015)):
            result = replay(raw & 255, (raw >> 8) & 255)
            self.assertEqual((result['raw'], result['candidate_ma']), (raw, ma))
            self.assertFalse(result['coherent_pair_verified'] or result['shunt_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(0, 256)

    def test_pm07_branch_reuse_and_untrusted_output(self):
        replay = self.hal().replay_pm07_total
        self.assertTrue(replay(100, (), available=True, result=1)['base_only_candidate'])
        for status in (0, 514):
            result = replay(100, ((0, 25), (status, None)), available=True, result=1)
            self.assertEqual(result['log_word'], 150)
            self.assertTrue(result['branch_unreliable'])
            self.assertFalse(result['base_only_candidate'] or result['release_allowed'])
        self.assertIsNone(replay(100, ((0, 25),), available=False, result=1)['log_word'])
        self.assertFalse(replay(100, (), available=True, result=4)['base_only_candidate'])
        self.assertEqual(replay(2147483647, ((0, 1),), available=True, result=1)['log_word'], -2147483648)
        with self.assertRaises(ValueError):
            replay(0, ((0, 0),)*3, available=True, result=1)

    def test_dx_skipped_slave_preserves_software_flag(self):
        replay = self.hal().replay_dx_limit
        trip = replay(601, 10, 310, 311, prior_slave=False, requests=None)
        self.assertEqual(trip['threshold'], 310)
        self.assertTrue(trip['retained_slave'])
        skipped = replay(601, 10, 310, None, prior_slave=trip['retained_slave'], requests=None)
        self.assertEqual(skipped['threshold'], 611)
        self.assertTrue(skipped['query_bypassed'])
        self.assertEqual(skipped['adjustment'], 'decrease')
        self.assertFalse(skipped['independent_protection_verified'] or skipped['release_allowed'])
        cleared = replay(601, 10, 299, 310, prior_slave=True, requests=(0, 2), low_master_retry=True)
        self.assertFalse(cleared['query_bypassed'] or cleared['retained_slave'])
        self.assertTrue(cleared['double_step'])
        with self.assertRaises(ValueError):
            replay(601, 10, 612, None, prior_slave=False, requests=(0, 0))

    def test_dx_reentry_does_not_assume_slave_reset(self):
        hal = self.hal()
        prior = hal.replay_dx_limit(600, 10, 200, 311, prior_slave=False, requests=None)
        skipped = hal.replay_dx_reentry(600, 10, 200, None, prior=prior, requests=None)
        self.assertTrue(skipped['retained_slave'] and skipped['query_bypassed'])
        updated = hal.replay_dx_reentry(600, 10, 200, 310, prior=skipped, requests=(2, 2))
        self.assertFalse(updated['retained_slave'] or updated['query_bypassed'] or updated['release_allowed'])
        with self.assertRaises(ValueError):
            hal.replay_dx_reentry(600, 10, 200, None, prior={}, requests=None)

    def test_adc_registration_failure_and_prior_availability(self):
        hal = self.hal()
        for logical, index, code in ((46, 14, 0x17), (55, 3, 6), (56, 3, 6)):
            replay = hal.replay_adc_registration
            ok = replay(logical, handle_ok=True, lookup_status=0)
            self.assertEqual((ok['physical_index'], ok['channel']), (index, code))
            self.assertTrue(ok['current_lookup_ok'])
            missed = replay(logical, handle_ok=True, lookup_status=-1, previous=True)
            self.assertEqual(missed['pass_status'], 0)
            self.assertFalse(missed['availability_bit'])
            stale = replay(logical, handle_ok=False, lookup_status=None, previous=True)
            self.assertEqual(stale['pass_status'], 512)
            self.assertTrue(stale['availability_bit'])
            self.assertFalse(stale['current_lookup_ok'] or stale['release_allowed'])
        sample = hal.replay_pm07_adc(46, available=missed['current_lookup_ok'], result=1)
        self.assertFalse(sample['candidate_sample'])
        with self.assertRaises(ValueError):
            replay(46, handle_ok=False, lookup_status=0)

    def test_qrd_failed_setup_still_attempts_read_and_followup(self):
        replay = self.hal().replay_qrd_total
        result = replay(100, ((1, 2, 4, 25), (0, 0, 0, -10)))
        self.assertEqual((result['log_word'], result['configuration_calls'], result['status_bits']), (115, 4, 7))
        self.assertFalse(result['restoration_verified'] or result['read_only_verified']
                         or result['independent_protection_verified'] or result['release_allowed'])

    def test_qrd_reuses_scaled_scratch_and_wraps_at_word_width(self):
        replay = self.hal().replay_qrd_total
        for status in (0, 514):
            r = replay(100, ((0, 0, 0, 25), (0, status, 0, None)))
            self.assertTrue(r['scratch_reused'])
            self.assertEqual(r['contributions'], [25, 25000])
            self.assertEqual(r['log_word'], 25125)
        self.assertEqual(replay(0, ((0, 0, 0, 2147484),))['log_word'], -2147483)
        self.assertIsNone(replay(None, ((0, 0, 0, 50),))['log_word'])
        with self.assertRaises(ValueError):
            replay(0, ((0, 0, 0, True),))

    def test_current_curve_rounding_ratio_and_clamp(self):
        replay = self.hal().replay_current_curve
        for logical in (46, 55, 56):
            for code, point, ma in ((-28900, 0, 0), (-8, 0, 0), (0, 0, 0), (7, 0, 0),
                                    (8, 1, 3), (28900, 1875, 5859)):
                result = replay(logical, code)
                self.assertEqual((result['table_input'], result['candidate_ma']), (point, ma))
                self.assertFalse(result['calibrated'] or result['shunt_verified']
                                 or result['independent_protection_verified'] or result['release_allowed'])
        self.assertEqual(replay(46, 14450)['candidate_ma'], 2931)
        self.assertEqual(replay(55, 14450)['table_input'], 961)
        self.assertEqual(replay(55, 14450), replay(56, 14450))
        for args in ((11, 1), (46, True), (46, 28901)):
            with self.assertRaises(ValueError):
                replay(*args)

    def test_adc_dispatch_stops_on_first_attached_match(self):
        replay = self.hal().replay_adc_dispatch
        absent = (False, 0, None)
        for logical, device, count, row in ((46, 1, 28, 14), (55, 2, 5, 3), (56, 3, 5, 3)):
            devices = [absent] * 5
            self.assertIsNone(replay(logical, tuple(devices))['selected'])
            devices[device] = (True, count, row)
            devices[0] = (False, 1, 0)
            self.assertTrue(replay(logical, tuple(devices))['matches_board'])
            devices[0] = (True, 1, 0)
            hit = replay(logical, tuple(devices))
            self.assertEqual(hit['selected'], (0, 0))
            self.assertFalse(hit['matches_board'] or hit['release_allowed'])
            devices[0] = (True, 1, 1)
            self.assertFalse(replay(logical, tuple(devices))['in_range'])
        with self.assertRaises(ValueError):
            replay(46, (absent,)*4)

    def test_adc_listener_slots_are_per_client_and_not_per_event(self):
        replay = self.hal().replay_adc_listeners
        events = ((1, 0, 101, 10, 0), (1, 1, 102, 50, 0), (2, 0, 201, 20, 0),
                  (2, 1, 202, 40, 0), (1, 0, None, None, 0), (1, 1, None, None, 0),
                  (3, 1, 301, 45, 0), (4, 0, 401, 30, 0))
        state = replay(events)
        self.assertEqual(state['slots'], [1, 2, 3])
        self.assertEqual(state['attempts'], [(0, 10), (1, 50), (0, 20), (1, 40), (0, 20), (1, 40), (1, 40)])
        self.assertEqual(state['statuses'][-1], 10)
        self.assertNotIn((1, 0), state['listeners'])
        self.assertFalse(state['hardware_state_verified'])

    def test_adc_failed_registration_can_affect_next_threshold(self):
        replay = self.hal().replay_adc_listeners
        state = replay(((7, 0, 1, 200, 3), (8, 0, 2, 100, 0), (7, 0, None, None, 5)))
        self.assertEqual(state['statuses'], [12, 0, 13])
        self.assertEqual(state['attempts'], [(0, 200), (0, 200), (0, 100)])
        with self.assertRaises(ValueError):
            replay(((7, 0, 0, 200, 0),))

    def test_spmi_precheck_and_reused_done_do_not_prove_freshness(self):
        replay = self.hal().replay_adsp_spmi_chunk
        blocked = replay(8, ())
        self.assertEqual(blocked['status_code'], 1)
        self.assertFalse(blocked['submitted'])
        for samples, same in (((1,), True), ((0, 1), False)):
            result = replay(1, samples)
            self.assertEqual(result['unchanged_done'], same)
            self.assertTrue(result['data_copy_path'])
            self.assertFalse(result['stale_status_excluded'] or result['fresh_candidate'])
        with self.assertRaises(ValueError):
            replay(0, (1,))

    def test_qrd_root_low_branch_clears_cache_even_after_failed_write(self):
        replay = self.hal().replay_qrd_vote_root
        for state, boundary, callback in ((6, 1000, 0x1b3d70), (7, 800, 0x1b8f10), (8, 500, 0x1bd530)):
            self.assertFalse(replay(state, boundary, model=53)['low_branch'])
            for model, offset in ((53, 0x2631), (57, 0x2631), (89, 0x2331)):
                result = replay(state, boundary-1, model=model, write_status=512)
                self.assertEqual(result['callback'], callback)
                self.assertEqual(result['masked_attempt'], (offset, 1, 0))
                self.assertEqual((result['cached_byte'], result['method_status']), (0, 512))
                self.assertFalse(result['hardware_state_verified'] or result['release_allowed'])
        self.assertIsNone(replay(6, 0, model=84)['masked_attempt'])
        self.assertEqual(replay(6, 0, model=None)['method_status'], 0)
        with self.assertRaises(ValueError):
            replay(6, 0, model=84, write_status=0)

    def test_qrd_failed_write_can_hide_later_measurement(self):
        hal = self.hal()
        root = hal.replay_qrd_vote_root(6, 750, model=53, write_status=512)
        replay = hal.replay_qrd_cached_query
        for slot, selector, skip, forced in ((152, 0, True, True), (152, 89, False, False),
                                            (160, 0, False, True), (164, 0, False, False)):
            result = replay(slot, selector=selector, cached=root['cached_byte'])
            self.assertEqual(result['skipped_with_zero_status'], skip)
            self.assertEqual(result['output_forced_zero'], forced)
            self.assertEqual(result['cache_only'], slot == 164)
            self.assertFalse(result['fresh_candidate'] or result['release_allowed'])
        self.assertFalse(replay(152, selector=0, cached=1)['output_forced_zero'])

    def test_adc_retirement_keeps_old_dispatch_until_return(self):
        replay = self.hal().replay_adc_retirement
        early = (('attach', 1), ('dispatch', 10), ('detach', 1))
        state = replay(early)
        self.assertEqual(state['in_flight'], 1)
        self.assertFalse(state['registered'] or state['firmware_drain_verified'])
        late = early + (('attach', 2), ('dispatch', 11), ('return', 10), ('return', 11))
        self.assertEqual(replay(late)['outcomes'][-2:], ['discarded', 'current'])
        for event in (('return', 10), ('detach', 1), ('dispatch', 10)):
            with self.assertRaises(ValueError):
                replay(late + (event,))

    def test_physical_adc_last_reference_does_not_drain_listener(self):
        detach = self.hal().replay_physical_adc_detach
        events = (('attach', 1), ('dispatch', 7), ('detach', 1))
        def run(device, driver, active=True):
            return detach(events, client_refs=1, device_refs=device, driver_refs=driver,
                          driver_active=active)
        last = run(1, 1)
        self.assertEqual(last['method_offsets'], [12, 4])
        self.assertEqual(last['driver_callback'], 0x6001c574)
        self.assertEqual(last['in_flight'], 1)
        self.assertFalse(last['firmware_drain_verified'] or last['release_allowed'])
        self.assertIsNone(run(1, 1, False)['driver_callback'])
        self.assertIsNone(run(1, 2)['driver_callback'])
        self.assertEqual(run(2, 3)['method_offsets'], [4])
        self.assertEqual(run(2, 3)['remaining_refs'], (0, 1, 2))
        with self.assertRaises(ValueError):
            run(2, 1)
        with self.assertRaises(ValueError):
            detach(events[:-1], client_refs=1, device_refs=1, driver_refs=1, driver_active=True)

    def test_spmi_owner_mismatch_leaves_only_an_output_index(self):
        lookup = self.hal().replay_spmi_channels
        pairs = ((0, 2), (0x71200, 1), (0x71200, 0xf2), (0x71200, 2), (0x81200, 1))
        match = lookup(pairs, sid=7, peripheral=18, owner=2)
        self.assertEqual(match['chain'], [1, 2, 3, 4])
        self.assertEqual(match['channel'], 2)
        self.assertEqual(lookup(pairs, sid=7, peripheral=18, owner=2, reserved=2)['channel'], 3)
        miss = lookup(pairs, sid=7, peripheral=18, owner=3)
        self.assertEqual((miss['status_code'], miss['output_index'], miss['channel']), (27, 3, None))
        self.assertFalse(miss['completion_clear_verified'] or miss['release_allowed'])
        self.assertIsNone(lookup((), sid=0, peripheral=1, owner=0)['output_index'])
        with self.assertRaises(ValueError):
            lookup(((0, False),), sid=7, peripheral=18, owner=2)

    def test_qrd_target_requires_same_tagged_object(self):
        def slot(ssr, tag=0xffff0100, cleared=None):
            return self.hal().replay_qrd_target(ssr=ssr, primary=1, alternate=2, registration=2,
                                                tag=tag, target=0x400, cleared=cleared)
        self.assertIsNone(slot(0)['slot'])
        self.assertIsNone(slot(1 << 19, tag=1)['slot'])
        self.assertEqual(slot(1 << 19, cleared=1)['slot'], 0x400)
        clear = slot(1 << 19, cleared=2)
        self.assertEqual(clear['slot'], 0)
        self.assertEqual(clear['fallback_if_flag_set'], 3)
        self.assertFalse(clear['binding_verified'] or clear['release_allowed'])
        with self.assertRaises(ValueError):
            slot(-1)

    def test_qrd_mode_cache_can_reverse_write_order(self):
        replay = self.hal().replay_qrd_mode_overlap
        w0, w2 = ('write', 0, 0), ('write', 2, 0)
        c0, c2 = ('cache', 0, None), ('cache', 2, None)
        race = replay((w2, w0, c0, c2))
        self.assertEqual((race['candidate_bit'], race['cache_byte']), (1, 0))
        self.assertFalse(race['hardware_state_verified'] or race['competition_verified'] or race['release_allowed'])
        failed = replay((w0, c0, ('write', 2, 512), c2))
        self.assertEqual((failed['candidate_bit'], failed['cache_byte']), (None, 0))
        for bad in ((c2, w2, w0, c0), (w0, c0, w0, c0), (w0, c0, ('write', 2, True), c2)):
            with self.assertRaises(ValueError):
                replay(bad)

    def test_qbg_scale_failure_can_be_hidden_by_write_status(self):
        replay = self.hal().replay_qbg_caller
        for site, target, preserve in ((0xec5c8, 0x2664, True), (0xece84, 0x2664, False),
                                       (0xf92a8, 0x4f53, False), (0xfadfc, 0x4f6e, True),
                                       (0xfb760, 0x4f53, False)):
            index = 3 if target == 0x4f53 else None
            result = replay(site, status=512, write_status=0, index=index)
            self.assertEqual(result['write_target'], target)
            self.assertEqual(result['returned_status'], 512 if preserve else 0)
            self.assertEqual(result['scale_error_hidden'], not preserve)
            self.assertFalse(result['read_succeeded'] or result['release_allowed'])
            both = replay(site, status=512, write_status=4, index=index)
            self.assertEqual(both['returned_status'], 516 if preserve else 4)
        self.assertEqual(replay(0xfadfc, status=0, raw=2, write_status=4,
                                prior_status=1)['returned_status'], 5)
        with self.assertRaises(ValueError):
            replay(0xfb760, status=1, write_status=0, index=4)

    def test_adc_destroy_continues_after_unlink_failure(self):
        replay = self.hal().replay_adc_destroy
        state = replay(pending=1, failures=('list_lock', 'unlink'))
        self.assertEqual(state['status'], -1)
        self.assertEqual(state['attempts'][-4:], ('request_pool', 'unlink', 'event', 'queues'))
        self.assertTrue(state['resume_at_risk'] and state['event_handle_cleared'])
        self.assertFalse(state['release_allowed'] or state['firmware_drain_verified'])
        self.assertEqual(replay(pending=0)['status'], 0)
        with self.assertRaises(ValueError):
            replay(pending=True)

    def test_spmi_last_live_registration_controls_masking(self):
        replay = self.hal().replay_spmi_unregister
        def run(entries, **changes):
            args = dict(token=7, remove=1, dynamic=True, owner_ok=True, irq_capable=True)
            return replay(entries, **{**args, **changes})
        self.assertEqual(run(((7, 3),))['records'], [(7, 2)])
        self.assertFalse(run(((7, 1), (8, 4)))['disable_attempted'])
        self.assertFalse(run(((8, 4), (7, 1)))['disable_attempted'])
        self.assertEqual(run(((8, 4),))['status'], 29)
        last = run(((7, 1),), dynamic=False)
        self.assertEqual(last['records'], [None])
        self.assertTrue(last['clear_bit_zero'])
        self.assertFalse(last['hardware_mask_verified'] or last['callbacks_drained'])
        self.assertEqual(run(((7, 1),), owner_ok=False)['status'], 4)
        self.assertEqual(run((), irq_capable=False)['status'], 4)
        with self.assertRaises(ValueError):
            run(((True, 1),))

    def test_spmi_detach_discards_errors_explicit_unregister_stops(self):
        replay = self.hal().replay_spmi_client
        slots = ((3, 0), (1, 4), (5, 0))
        explicit = replay(slots, detach=False, remove=1)
        self.assertEqual(explicit['remaining'], [2, 1, 5])
        self.assertEqual(explicit['status'], 4)
        self.assertEqual(len(explicit['attempts']), 2)
        detached = replay(slots, detach=True)
        self.assertEqual(detached['attempts'], [(0, 255, 0), (1, 255, 4), (2, 255, 0)])
        self.assertTrue(detached['drop_reference'])
        self.assertFalse(detached['hardware_mask_verified'] or detached['release_allowed'])
        with self.assertRaises(ValueError):
            replay(slots*3, detach=True)

    def test_trap_claim_precedes_enable_and_exchange_precedes_clear(self):
        replay = self.hal().replay_qrd_publication
        state = replay(flags=1, target=0x400)
        stages = {x['phase']: x for x in state['snapshots']}
        self.assertEqual([k for k, v in stages.items() if v['dispatch_candidate']], ['enable'])
        self.assertTrue(stages['claim']['occupied'])
        self.assertEqual(stages['claim']['target'], 0)
        self.assertEqual(stages['exchange']['target'], 0x400)
        self.assertFalse(stages['exchange']['occupied'])
        self.assertEqual(stages['exchange']['flags'], 5)
        self.assertEqual(stages['clear']['flags'], 1)
        self.assertFalse(state['reader_sync_verified'] or state['release_allowed'])
        self.assertTrue(replay(flags=5, target=4)['snapshots'][2]['dispatch_candidate'])
        with self.assertRaises(ValueError):
            replay(flags=0, target=4)

    def test_descriptor_mismatch_stops_after_atomic_exchange(self):
        result = self.hal().replay_qrd_publication(flags=3, target=24, exchange_matches=False)
        last = result['snapshots'][-1]
        self.assertEqual(result['removal_status'], 20)
        self.assertEqual((last['phase'], last['flags'], last['target']), ('exchange', 7, 24))
        self.assertFalse(last['occupied'] or result['release_allowed'])

    def test_adc_worker_uses_wait_snapshot_before_clearing_both_bits(self):
        replay = self.hal().replay_adc_worker
        late = replay(1, (0, -1), before_clear=2)
        self.assertTrue(late['late_stop_cleared'])
        self.assertFalse(late['exit_path'] or late['join_verified'] or late['release_allowed'])
        self.assertEqual(replay(1, (), after_clear=2)['next_bits'], 2)
        self.assertEqual(replay(3, ())['thread_id_store'], -1)
        self.assertTrue(replay(1, (0, 1))['exit_path'])
        for signals, returns in ((3, (0,)), (1, (1, 0)), (True, ()), (0, ())):
            with self.assertRaises(ValueError):
                replay(signals, returns)

    def test_spmi_retries_after_removal_without_live_handler(self):
        replay = self.hal().replay_spmi_retry
        for dynamic in (False, True):
            result = replay(token=7, mask=3, dynamic=dynamic,
                            attempts=((False, True), (True, False), (True, True)))
            steps = result['history']
            self.assertEqual([s['status'] for s in steps], [4, 4, 0])
            self.assertEqual([s['client_mask'] for s in steps], [3, 3, 0])
            self.assertEqual([s['clear_requested'] for s in steps], [False, False, True])
            self.assertTrue(all(s['records'] == ([] if dynamic else [None]) for s in steps))
            self.assertFalse(result['automatic_retry_verified'] or result['hardware_mask_verified'])
        with self.assertRaises(ValueError):
            replay(token=7, mask=1, dynamic=True, attempts=((True, True), (True, True)))

    def test_descriptor_reuse_before_trailing_clear(self):
        replay = self.hal().replay_qrd_reuse
        def run(phase):
            return replay(old_target=4, new_target=8, claim_after=phase)
        self.assertEqual(run('enable')['claim_status'], 51)
        for phase, flags in [('exchange', 1), ('disable', 5)]:
            result = run(phase)
            self.assertTrue(result['occupied'] and result['overwritten'])
            self.assertEqual((result['target'], result['flags']), (0, flags))
            self.assertFalse(result['overlap_verified'] or result['release_allowed'])
        self.assertEqual(run('clear')['target'], 8)
        with self.assertRaises(ValueError):
            run('unknown')

    def test_qbg_main_table_error_normalization(self):
        replay = self.hal().replay_qbg_request
        for model, site, expected in ((50, 0xec5c8, 512), (71, 0xece84, 0)):
            state = replay(model, value=7, status=4, write_status=0)
            self.assertEqual((state['site'], state['wrapper_status']), (site, expected))
            self.assertEqual(state['operation'], 'PmSchgChgr_SetDigIterm')
            self.assertEqual(state['argument_word'], 0xfffffff9)
            self.assertFalse(state['read_succeeded'] or state['model_binding_verified']
                             or state['usb_shunt_verified'] or state['release_allowed'])
            failed = replay(model, value=-(1 << 31), status=0, raw=2, write_status=9)
            self.assertEqual((failed['argument_word'], failed['wrapper_status']), (1 << 31, 512))
        with self.assertRaises(ValueError):
            replay(76, value=0, status=1, write_status=0)

    def test_charger_worker_drain_is_ordered_within_one_snapshot(self):
        replay = self.hal().replay_charger_batch
        word = (1 << 24) | (1 << 31) | 0x104
        batch = replay(word, arrived_before_clear=0x108, arrived_after_clear=0x100)
        self.assertEqual(batch['events'], [2, 8, 24])
        self.assertEqual((batch['coalesced'], batch['remaining']), (0x100, 0x108))
        self.assertTrue(batch['event8_dispatched'])
        self.assertFalse(batch['cross_thread_exclusion_verified'] or batch['release_allowed'])
        self.assertEqual(replay(word | 1)['events'], [])
        with self.assertRaises(ValueError):
            replay(1 << 32)

    def test_adc_join_waiter_and_errors(self):
        join = self.hal().replay_adc_join
        self.assertFalse(join(-1, 'skipped')['trap_requested'])
        self.assertTrue(join(7, 'running')['waiting'])
        for state in ('running', 'terminal'):
            row = join(7, state, exit_status=-3)
            self.assertEqual(row['waiter_installed'], state == 'running')
            self.assertEqual(row['exit_status'], -3)
            self.assertFalse(row['waiting'] or row['queue_empty_verified'] or row['release_allowed'])
        for state, error in [('missing', 30), ('claimed', 30), ('self', 4),
                             ('foreign', 13), ('occupied', 4), ('ineligible', 4)]:
            self.assertEqual(join(7, state)['error'], error)
        with self.assertRaises(ValueError):
            join(-1, 'running')
        with self.assertRaises(ValueError):
            join(7, 'terminal')

    def test_adc_cleanup_after_join_failure(self):
        def destroy(state, header=4, status=None):
            return self.hal().replay_adc_worker_destroy(-1 if state == 'skipped' else 7, state,
                header=header, queued=3, child=True, buffer=True, exit_status=status)

        pending = destroy('running')
        self.assertEqual(pending['steps'], ['signal_stop', 'join'])
        self.assertIsNone(pending['destructor_status'])
        self.assertEqual(pending['detached'], 0)
        for state in ('missing', 'self', 'foreign', 'occupied'):
            row = destroy(state)
            self.assertIsNotNone(row['join_error'])
            self.assertEqual(row['destructor_status'], 0)
            self.assertEqual(row['detached'], 3)
            self.assertEqual(row['steps'][2:], ['unlink_queue', 'reset_signal',
                'destroy_child', 'free_buffer', 'zero_56_bytes'])
            self.assertFalse(row['callbacks_drained_verified'] or row['release_allowed'])
        self.assertNotIn('join', destroy('skipped')['steps'])
        self.assertEqual(destroy('running', 0x80000004, -1)['steps'][-1], 'free_object')
        with self.assertRaises(ValueError):
            destroy('missing', 3)

    def test_device7_record_base_and_revision(self):
        hal = self.hal()
        for raw in (89, 90, 91):
            row = hal.replay_sdam_device(7, bytes(5)+bytes([raw, 2]))
            self.assertEqual((row['model'], row['icl_argument']), (89, 0x2952))
        data = bytearray(113)
        data[0] = 1
        data[57:65] = bytes([76, 0, 0, 0, 2, 2, 7, 8])
        row = hal.replay_device7_record(bytes(data))
        self.assertEqual((row['model'], row['dcdc_revision']), (76, 2))
        self.assertFalse(row['physical_model_verified'] or row['release_allowed'])
        data[63] = 8
        with self.assertRaises(ValueError):
            hal.replay_device7_record(bytes(data))
        # SID 7 belongs to the device starting at 6. Ignore stale slot 7.
        data[49:57] = bytes([41, 0, 0, 0, 1, 2, 6, 7])
        self.assertIsNone(hal.replay_device7_record(bytes(data))['icl_argument'])
        data[0] = 2
        with self.assertRaises(ValueError):
            hal.replay_device7_record(bytes(data))
        with self.assertRaises(ValueError):
            hal.replay_device7_record(bytes(112))

    def test_device7_normalized_copy_matches_raw_dispatch(self):
        hal = self.hal()
        for raw in (30, 31, 32, 38, 39, 41, 46, 47, 48, 49, 50, 71, 74, 76, 89, 90, 91):
            scan = hal.replay_sdam_device(7, bytes(5)+bytes([raw, 1]))
            data = bytearray(113)
            data[0] = 1
            data[57:65] = bytes([scan['model'], 0, 0, 0, 1, 1, 7, 0])
            record = hal.replay_device7_record(bytes(data))
            self.assertEqual(record['icl_argument'], scan['icl_argument'])
        for invalid in (60, 68, 90, 91, 92, 255):
            data[57] = invalid
            with self.assertRaises(ValueError):
                hal.replay_device7_record(bytes(data))
        data[0] = 0
        data[57] = 92
        self.assertIsNone(hal.replay_device7_record(bytes(data))['model'])

    def test_adc_close_orders_methods_and_masks_returned_error(self):
        close = self.hal().replay_adc_client_close
        shared = close(device_refs=2, driver_refs=2)
        self.assertEqual(shared['methods'], [4])
        self.assertIsNone(shared['removal'])
        last = close(device_refs=1, driver_refs=2, pending=1, failures=('unlink',))
        self.assertEqual(last['methods'], [12, 4])
        self.assertEqual(last['remaining_refs'], (0, 1))
        self.assertIsNone(last['driver_callback'])
        self.assertEqual(last['removal']['status'], -1)
        self.assertTrue(last['removal']['resume_at_risk'])
        self.assertEqual(last['close_status'], 0)
        self.assertFalse(last['callback_drain_verified'] or last['release_allowed'])
        self.assertEqual(close(device_refs=1, driver_refs=1)['driver_callback'], 0x1ab40)

    def test_usb_reused_table_address_does_not_revive_alias(self):
        replay = self.hal().replay_usb_lifetime
        def bind(model):
            return ('bind', bytes(5) + bytes((model, 2)))
        rows = replay((bind(76), ('capture',), ('unbind',), bind(89), ('capture',)))['history']
        self.assertEqual(rows[1]['captured'], (1, 0x602f5e10))
        self.assertIsNone(rows[2]['table_pointer'])
        self.assertEqual(rows[3]['table_pointer'], rows[1]['table_pointer'])
        self.assertEqual([r['alias_current'] for r in rows], [False, True, False, False, True])
        for model, index in ((32, 0), (46, 0), (41, 1), (50, 2), (71, 3)):
            row = replay((bind(model),))['history'][0]
            self.assertEqual(row['table_pointer'], 0x602f5c20 + 124*index)
        for trace in ((('capture',),), (bind(76), ('sdam_failed',), ('capture',))):
            with self.assertRaises(ValueError):
                replay(trace)

    def test_debug_cache_formatted_even_on_send_failure(self):
        replay = self.hal().replay_debug_cache
        for status in (0, -110):
            for start, end in ((0, 0), (1, 1), (0, 1), (1, 0), (2, 2)):
                row = replay(start, end, status)
                self.assertEqual(row['requested'], 22 if start == 1 else 27)
                self.assertEqual(row['formatted_from'], 22 if end else 27)
                self.assertEqual(row['mismatched'], start != end or start == 2)
                self.assertEqual(row['write_failed'], status != 0)
                self.assertFalse(row['fresh_verified'] or row['hardware_trip_verified']
                                 or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(True, 0, 0)

    def test_tcpci_cleanup_waits_for_low_half(self):
        replay = self.hal().replay_tcpci_cleanup
        stalled = ('acquire', 'wait_47', 'cleanup') + ('poll',) * 64
        row = replay(stalled)
        self.assertEqual((row['tokens'], row['polls'], row['waiting']), (0, 64, True))
        self.assertFalse(row['reset'])
        for trace in (stalled + ('post', 'poll'), ('cleanup', 'poll'),
                      ('acquire', 'post', 'post', 'cleanup', 'poll')):
            row = replay(trace + ('reset',))
            self.assertEqual((row['tokens'], row['reset']), (1, True))
            self.assertFalse(row['consumption_verified'] or row['release_allowed'])
        for trace in (('poll',), ('acquire', 'acquire'), ('acquire', 'cleanup', 'poll', 'reset')):
            with self.assertRaises(ValueError):
                replay(trace)

    def test_glink_alternate_close_methods(self):
        replay = self.hal().replay_glink_transport
        for state in range(8):
            row = replay(0x947d8, 7, state)
            self.assertEqual(row['state_rejected'], state not in (4, 5))
            self.assertFalse(row['abort_verified'] or row['release_allowed'])
        packed = replay(0x95cb0, 7, 2)
        self.assertEqual(packed['command'], 0x70003)
        self.assertFalse(packed['abort_verified'])
        with self.assertRaises(ValueError):
            replay(0, 7, 2)

    def test_glink_reuse_failure_selects_first_equal_length(self):
        replay = self.hal().replay_glink_client
        trace = (('post', 1), ('post', 2), ('event_1', 1), ('reuse_begin', 1))
        self.assertEqual(replay(trace)['posted'], (2, 1))
        row = replay(trace + (('reuse_failed', 1),))
        self.assertEqual(row['rollbacks'], ((1, 2),))
        self.assertEqual(row['free_calls'], (2,))
        self.assertEqual(row['posted'], (1,))
        row = replay(trace + (('event_8', 2), ('reuse_failed', 1)))
        self.assertEqual(row['rollbacks'], ((1, 1),))
        self.assertEqual(row['free_calls'], (2, 1))
        row = replay(trace + (('reuse_ok', 1), ('disconnect', 0)))
        self.assertTrue(row['channel_free_called'])
        self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(trace + (('reuse_ok', 2),))

    def test_adsp_reply_without_current_callback(self):
        replay = self.hal().replay_adsp_vphy
        with self.assertRaises(ValueError):
            replay(('register', 'lookup_713'))
        start = ('register', 'init', 'lookup_713')
        for tail, calls in [(('exit', 'invoke'), 0), (('missing_ops',), 0), (('invoke',), 1)]:
            row = replay(start + tail)
            self.assertEqual((row['zero_returns'], row['callbacks']), (1, calls))
            self.assertFalse(row['runtime_binding_verified'] or row['current_verified'] or row['release_allowed'])

    def test_vooc_other_queue_does_not_select_setter(self):
        replay = self.hal().replay_vooc_setter
        for opcode, prop in [(768, 74), (49, 28)]:
            row = replay(opcode, prop, 123, present=True, cached=12, receiver=0xb8d34)
            self.assertFalse(row['setter_reached'] or row['hardware_verified'])
            self.assertEqual(row['cached'], 12)
        with self.assertRaises(ValueError):
            replay(768, 74, 123, present=False, cached=None, receiver=0)

    def test_vooc_selection_soc_boundaries(self):
        replay = self.hal().replay_vooc_selection
        for soc, expected in [(75, (55, 55, 80)), (76, (17, 30, 30)),
                              (85, (17, 30, 30)), (86, (17, 20, 20))]:
            row = replay(80, limit42=80, limit44=65, limit45=60, limit46=55,
                         previous38=17, previous39=17, soc=soc, countdown=2)
            self.assertEqual((row['level38'], row['level39'], row['limit42']), expected)
            self.assertEqual(row['countdown'], 5 if soc == 75 else 2)
            self.assertFalse(row['hardware_verified'])
        row = replay(60, limit42=80, limit44=65, limit45=60, limit46=0,
                     previous38=17, previous39=40, soc=86, countdown=0)
        self.assertEqual((row['level38'], row['level39'], row['limit42']), (40, 40, 80))

    def test_all_vooc_reply_encodings(self):
        replay = self.hal().replay_vooc_dispatch
        for word in range(1024):
            for shift in (False, True):
                expected = int(format(word, '010b')[::-1], 2) >> shift
                row = replay(word & 255, 252 | (word >> 8), shifted=shift, device=10, callback_result=0)
                self.assertEqual(row['args'], (10, expected >> 8, expected & 255))
                self.assertTrue(row['called'])
                self.assertEqual(row['wrapper_result'], 0)
                self.assertFalse(row['hardware_verified'] or row['release_allowed'])

    def test_vooc_local_success_can_skip_transport(self):
        send = self.hal().replay_vooc_send
        for extended, opcode, prop in ((True, 768, 74), (False, 49, 28)):
            for online in (True, False):
                for debug, blocked in ((True, True), (False, True), (True, False), (False, False)):
                    row = send(42, extended=extended, online=online, debug_enabled=debug, blocked=blocked)
                    if online and not (debug and blocked):
                        self.assertEqual(row['words'], (32778, 1, opcode, 0, prop, 42))
                        self.assertIsNone(row['local_result'])
                    else:
                        self.assertEqual((row['words'], row['local_result']), (None, 0))
                    self.assertFalse(row['delivery_verified'] or row['release_allowed'])

    def test_sched_clock_truncation_wrap_and_quota(self):
        replay = self.hal().replay_track_clock
        seq = (('report', 1), 'start_track')
        for ns, skipped in ((86400999999999, 1), (86401000000000, 0)):
            self.assertEqual(replay(seq, count=10, last_s=0, clock_ns=ns)['skipped'], skipped)
        row = replay(seq, count=10, last_s=0xffffffff, clock_ns=(2**32+1)*10**9)
        self.assertEqual((row['sampled_seconds'], row['elapsed'], row['skipped']), (1, 2, 1))
        self.assertEqual(replay(seq, count=10, last_s=7, clock_ns=0)['elapsed'], -7)

    def test_dual_handle_rejects_error_pointers_and_waits_for_callback(self):
        replay = self.hal().replay_dual_subscription
        for err in (0, -12, 2**64-22, 2**64-4095):
            self.assertFalse(replay('common', err, ())['valid'])
            with self.assertRaises(ValueError):
                replay('vooc', err, ('enter',))
        for topic, offset in (('common', 56), ('vooc', 64)):
            seq = ('enter', 'detach')
            with self.assertRaises(ValueError):
                replay(topic, 16, seq + ('grace',))
            row = replay(topic, 16, seq + ('return', 'grace'))
            self.assertEqual((row['handle_slot'], row['owner_offset'], row['drained']), (offset, 136, True))
            self.assertFalse(row['device_unsubscribe_verified'] or row['release_allowed'])

    def test_startup_copy_ranges_stop_before_key_and_flag(self):
        import struct
        from ota_policy import check_startup_ranges
        part = bytearray(0x26b3c)
        for i, pair in enumerate(((0x602ee000, 12), (0x602ee00c, 12), (0x602ee020, 0x190),
                                  (0x602ef000, 0x9908), (0x603fe000, 0x110))):
            struct.pack_into('<II', part, 0x26af0 + i*16, *pair)
        check_startup_ranges(part)
        struct.pack_into('<I', part, 0x26b24, 0x40000)
        with self.assertRaises(ValueError):
            check_startup_ranges(part)

    def test_tls_error_consumers_distinguish_wait_null_and_stale(self):
        replay = self.hal().replay_key_caller
        for caller in (0x8618, 0x8c60, 0x1872c0):
            args = dict(caller=caller, old_key=0, values=(5,), allocation=False)
            self.assertTrue(replay(1, gate=0, **args)['null_store_risk'])
            self.assertFalse(replay(1, gate=1, **args)['null_store_risk'])
            row = replay(1, gate=2, **args)
            self.assertTrue(row['unknown_owner'])
            self.assertFalse(row['null_store_risk'] or row['store_allowed'])

    def test_trap_observer_is_not_the_faulting_receiver(self):
        replay = self.hal().replay_fault_handoff
        args = dict(faulting=17, priority=4, continuation=0xfe002a70, outgoing=2)
        row = replay({}, observer=19, **args)
        self.assertEqual((row['selected'], row['saved_return'], row['receiver_selected']), (19, True, False))
        self.assertFalse(replay({}, observer=None, **args)['linked'])
        self.assertFalse(replay({}, observer=19, parked=True, **args)['linked'])

    def test_cep_retry_signed_byte_and_cancel_race(self):
        replay = self.hal().replay_cep
        args = dict(online=True, checked=True, send_ok=True)
        for sample, signed, retry in ((3, 3, 1000), (253, -3, 1000), (4, 4, 3000),
                                      (252, -4, 3000), (128, -128, 3000)):
            row = replay(sample, **args)
            self.assertEqual((row['cep'], row['retry_ms']), (signed, retry))
            self.assertTrue(row['pending'])
        row = replay(4, timeout=True, **args)
        self.assertEqual((row['status'], row['pending'], row['producer_drain_verified']), (-110, False, False))
        self.assertEqual(replay(None, timeout=True, **args)['credits'], 1)
        self.assertEqual(replay(None, online=True, checked=False, send_ok=True)['outcome'], 'sent')

    def test_waiter_cleared_even_if_priority_skips_enqueue(self):
        replay = self.hal().replay_waiter_drop
        args = dict(waiter=7, continuation=0xfe0018c4, queues={})
        self.assertEqual(replay(2, priority=3, **args)['waiter_slot'], 7)
        row = replay(1, priority=255, **args)
        self.assertEqual((row['attempted'], row['linked'], row['waiter_slot']), (True, False, None))
        self.assertEqual(replay(1, priority=3, **args)['ready'], {3: ((7, 0xfe0018c4),)})
        self.assertEqual(args['queues'], {})
        with self.assertRaises(ValueError):
            replay(0, priority=3, **args)

    def test_named_open_compares_registered_length_in_order(self):
        replay = self.hal().replay_named_open
        entries = ((b'/service', 9, 5), (b'/service', 8, 6))
        self.assertEqual(replay(b'/service', entries)['callback'], 5)
        row = replay(b'/service/sub', entries)
        self.assertEqual(row['callback'], 6)
        self.assertFalse(row['flags_verified'])
        self.assertTrue(replay(b'/other', entries)['fallback'])

    def test_usb_dependency_prefix_ancestors_and_narrowing(self):
        replay = self.hal().replay_path_dependency
        parent = b'/devices/soc'
        item = parent + b'/usb'
        self.assertEqual(replay(item, 8, ((parent, 3), (item+b'2', 7)))['parent'], 7)
        self.assertEqual(replay(item, 8, ((parent, 3), (b'/devices/so', 7)))['parent'], 3)
        for key in (2**31, 2**32-1, 2**32+3):
            row = replay(item, key+1, ((parent, key),))
            self.assertTrue(row['resync'])
            self.assertIsNone(row['parent'])
        with self.assertRaises(ValueError):
            replay(item, 7, ((parent, 7),))

    def test_usb_drain_keeps_active_owner_and_drops_blocked_children(self):
        replay = self.hal().replay_usb_index
        events = (('add', 2), ('pop', 2), ('add', 3, 2), ('add', 4))
        row = replay(events, drain=True)
        self.assertEqual((row['discarded'], row['indexed'], row['drained']), (2, ((2, 1),), False))
        row = replay(events + (('finish', 2),), drain=True)
        self.assertEqual((row['discarded'], row['ready'], row['drained']), (2, (), True))
        self.assertTrue(row['resync'])
        self.assertFalse(row['release_allowed'])

    def test_track_guard_and_payload_can_observe_different_errors(self):
        replay = self.hal().replay_track_report
        seq = (('report', 1), 'start_track', ('report', 2))
        self.assertEqual(replay(seq + ('published',))['published'], (1,))
        row = replay(seq + ('reread', 'published', 'start_track'))
        self.assertEqual((row['published'], row['skipped']), ((2,), 1))

    def test_track_quota_survives_error_overwrite_until_strict_expiry(self):
        replay = self.hal().replay_track_report
        seq = (('report', 1), ('report', 2), 'start_track')
        row = replay(seq, count=10, elapsed=86400)
        self.assertEqual((row['skipped'], row['error'], row['count']), (1, 2, 10))
        row = replay(seq + ('published',), count=10, elapsed=86401)
        self.assertEqual((row['published'], row['count']), ((2,), 1))
        row = replay(seq + ('alloc_failed', ('report', 3), 'start_track'), count=9)
        self.assertEqual((row['error'], row['skipped']), (3, 1))

    def test_key_gate_failure_is_not_a_follower_retry(self):
        replay = self.hal().replay_key_initialization
        args = dict(old_key=1, values=(0, 8))
        self.assertTrue(replay(0, gate=1, **args)['waiting'])
        row = replay(2**64 - 1, gate=0, **args)
        self.assertEqual((row['registration_status'], row['reused']), (23, True))
        row = replay(0, gate=2, **args)
        self.assertEqual((row['registration_status'], row['existing']), (None, 8))
        row = replay(0, gate=0, setter=12, **args)
        self.assertTrue(row['released_on_failure'] and row['null_result'])
        self.assertTrue(replay(0, gate=2, old_key=0, values=(), allocation=False)['null_result'])

    def test_spmi_storage_must_be_outside_file_backing(self):
        from ota_policy import check_startup_segment
        import struct
        data = bytearray(52 + 19*32)
        pos = 52 + 18*32 + 8
        struct.pack_into('<4I', data, pos, 0x602ee000, 0, 0xa908, 0x110000)
        check_startup_segment(data)
        struct.pack_into('<I', data, pos+8, 0x100000)
        for bad in (data, data[:52]):
            with self.assertRaises(ValueError):
                check_startup_segment(bad)

    def test_requeue_priority_and_continuation_do_not_identify_receiver(self):
        replay = self.hal().replay_requeue
        args = dict(candidate=7, receiver=8, continuation=0xfe0029fc, outgoing=1)
        row = replay({}, priority=255, **args)
        self.assertFalse(row['linked'] or row['receiver_selected'])
        row = replay({3: ((8, 0xfe002a70),)}, priority=3, **args)
        self.assertTrue(row['receiver_selected'] and row['saved_return'])
        self.assertFalse(row['candidate_is_receiver'] or row['receiver_resumed_verified'])
        self.assertEqual(row['remaining'], {3: ((7, 0xfe0029fc),)})
        row = replay({}, priority=0, **args)
        self.assertTrue(row['saved_return'])
        self.assertFalse(row['receiver_selected'])

    def test_send_error_can_complete_without_hardware_feedback(self):
        replay = self.hal().replay_send_wait
        for event in ('offline', 'cep_error', 'send_error'):
            row = replay(('start', event, 'consume'))
            self.assertEqual(row['status'], 0)
            self.assertFalse(row['hardware_verified'])
        for event, ms in (('sent', 1000), ('defer', 3000)):
            row = replay(('start', event))
            self.assertEqual((row['retry_ms'], row['pending'], row['credits']), (ms, True, 0))
        late = ('start', 'timeout', 'send_error', 'cancel_return')
        self.assertEqual(replay(late)['status'], -110)
        self.assertEqual(replay(late)['credits'], 1)
        self.assertEqual(replay(late + ('reinit',))['credits'], 0)
        with self.assertRaises(ValueError):
            replay(('start', 'timeout', 'cancel_return'))

    def test_trap28_short_route_restart_and_park_are_distinct(self):
        replay = self.hal().replay_trap28
        for method, state in ((4, 1), (5, 4)):
            self.assertEqual(replay(method, selector=1, state=state)['status'], 12)
            row = replay(method, selector=0, state=state, restart=True)
            self.assertEqual((row['pc_delta'], row['status'], row['state']), (-4, None, method))
        row = replay(5, selector=0, state=4, outstanding=2, drained=True)
        self.assertTrue(row['parked'] and row['requeue_attempt'])
        self.assertIsNone(row['status'])
        self.assertFalse(row['final_free_verified'])
        self.assertEqual(replay(5, selector=0, state=4)['status'], 0)

    def test_allocator_query_failure_does_not_select_from_stale_flags(self):
        replay = self.hal().replay_allocator_query
        row = replay(7, -1, 1, alternate_enabled=True)
        self.assertEqual((row['close_attempt'], row['table']), (7, None))
        self.assertEqual(replay(7, 0, 1, alternate_enabled=True)['table'], 0x22c0b0)
        self.assertEqual(replay(7, 1, 2, alternate_enabled=False)['table'], 0x22c0a8)

    def test_usb_dependencies_share_wake_after_parent_cleanup(self):
        replay = self.hal().replay_usb_index
        seq = (('add', 4), ('pop', 4), ('add', 6, 4), ('add', 9, 4))
        self.assertEqual(replay(seq)['ready'], ())
        row = replay(seq + (('finish', 4),))
        self.assertEqual((row['wakes'], row['ready']), ((4, 4), ((6, 1), (9, 1))))
        self.assertFalse(row['resync'])
        with self.assertRaises(ValueError):
            replay(seq + (('pop', 6),))

    def test_usb_stale_fifo_cannot_consume_rebuilt_index(self):
        replay = self.hal().replay_usb_index
        seq = (('add', 4), ('pop', 4), ('add', 4), ('finish', 4), ('add', 4))
        self.assertEqual(replay(seq)['ready'], ((4, 1), (4, 2)))
        row = replay(seq + (('pop', 4),))
        self.assertEqual((row['active'], row['indexed']), ((), ((4, 2),)))
        self.assertTrue(row['resync'])
        self.assertFalse(row['release_allowed'] or row['device_generation_verified'])

    def test_track_sync_cancel_does_not_prevent_report_or_late_clear(self):
        replay = self.hal().replay_track_report
        check = ('start_check', ('check', 1), 'cancel_check_sync')
        self.assertTrue(replay(check)['pending'])
        seq = check + ('start_track', ('report', 2), 'publish_failed')
        row = replay(seq)
        self.assertEqual((row['freed'], row['error'], row['pending']), ((1,), 0, True))
        self.assertEqual(replay(seq + ('start_track',))['skipped'], 1)
        self.assertEqual(replay(check + ('start_track', 'alloc_failed'))['error'], 1)
        row = replay(check + ('start_track', 'published'))
        self.assertEqual((row['published'], row['freed']), ((1,), ()))
        self.assertFalse(row['unsubscribe_verified'])

    def test_spmi_lookup_after_failed_registration_can_reuse_old_value(self):
        replay = self.hal().replay_stale_key
        full = (1 << 64) - 1
        row = replay(full, old_key=1, values=(0, 99))
        self.assertEqual((row['existing'], row['stale_lookup'], row['setter_called']), (99, True, False))
        row = replay(full, old_key=2, values=(0, 99), setter=12)
        self.assertTrue(row['setter_called'] and row['released_on_failure'])
        self.assertFalse(row['ownership_verified'])
        self.assertFalse(replay(0, old_key=1, values=(), allocation=False)['setter_called'])

    def test_startup_address_extenders_cover_packet_variants(self):
        from ota_policy import check_startup_extenders
        for middle in ('09', '49', '89', 'c9'):
            with self.assertRaises(ValueError):
                check_startup_extenders(9, bytes.fromhex('1a' + middle + '030602d6919b'))
        with self.assertRaises(ValueError):
            check_startup_extenders(17, b'')

    def test_scheduler_keeps_same_bit_until_ready_list_empty(self):
        replay = self.hal().replay_ready_queue
        queues = {32: ((3, 0xfe0018c4),), 31: ((1, 4), (2, 8))}
        first = replay(queues, outgoing=4)
        self.assertEqual((first['selected'], first['next_index']), (1, 31))
        second = replay(first['remaining'], outgoing=4)
        self.assertEqual((second['selected'], second['next_index']), (2, 32))
        last = replay(second['remaining'], outgoing=4)
        self.assertTrue(last['saved_return'])
        self.assertFalse(last['receiver_resumed_verified'])
        self.assertEqual((last['next_index'], replay({}, outgoing=4)['target']), (511, 0x2b6c))
        with self.assertRaises(ValueError):
            replay({0: ((1, 4), (1, 8))}, outgoing=4)

    def test_fe_first_read_can_disagree_with_locked_completion_check(self):
        replay = self.hal().replay_fe_completion
        row = replay(60, before=1, locked=None, waiting=2)
        self.assertEqual((row['cache_write'], row['complete'], row['wake']), (True, False, None))
        row = replay(61, before=None, locked=2, waiting=2)
        self.assertEqual((row['cache_write'], row['cancel_send'], row['wake']), (None, True, 2))
        row = replay(61, before=1, locked=1, waiting=2)
        self.assertEqual((row['cache_write'], row['changed'], row['wake']), (False, True, 2))
        self.assertFalse(row['fresh_verified'])
        self.assertFalse(replay(60, before=2, locked=2, waiting=2)['fresh_verified'])

    def test_pid_pop_releases_record_before_lookup_and_method_errors(self):
        replay = self.hal().replay_pid_consumer
        records = ((9, 42), (10, 17))
        row = replay(records, found=False)
        self.assertEqual((row['record_release'], row['handle'], row['remaining']), (True, 9, records[1:]))
        self.assertEqual(row['calls'], ())
        self.assertEqual(replay(records, found=True, op4=1)['calls'], (4,))
        row = replay(records, found=True, op5=-1)
        self.assertEqual(row['calls'], (4, 5))
        self.assertFalse(row['continued'] or row['final_free_verified'])
        self.assertTrue(replay(records, found=True)['continued'])
        self.assertFalse(replay((), found=False)['record_release'])

    def test_group_release_can_fall_back_to_shared_allocator(self):
        replay = self.hal().replay_group_allocator
        self.assertEqual(replay(2, alternate_enabled=True)['release'], 0x1f864)
        for enabled in (True, False):
            row = replay(3, alternate_enabled=enabled)
            self.assertEqual((row['release'], row['alternate_heap']), (0x7e0ac, enabled))
            self.assertFalse(row['reader_drain_verified'])

    def test_direct_listener_serializes_handlers_without_native_index(self):
        replay = self.hal().replay_usb_handoff
        seq = ('join', ('snapshot', 1), ('live', 2, b'a'), ('live', 3, b'b'), 'pop')
        self.assertEqual(replay(seq, threaded=False)['indexed'], ())
        with self.assertRaises(ValueError):
            replay(seq + ('pop',), threaded=False)
        done = seq + (('finish', 2), ('live', 2, b'a'), 'pop')
        self.assertEqual(replay(done, threaded=False)['started'], (2, 3))
        self.assertEqual(replay(seq)['indexed'], (2, 3))
        self.assertEqual(replay(done)['indexed'], (3,))
        self.assertTrue(replay(done + (('live', 2, b'changed'),))['resync'])

    def test_dual_vooc_cancel_leaves_track_and_subscriber(self):
        replay = self.hal().replay_gauge_cache
        seq = ('subscribe_vooc', 'queue_check', 'reader_enter', 'queue_track', 'cancel_check',
               'external_clear', 'reader_leave', 'remove', 'devres')
        row = replay(seq)
        self.assertEqual((row['works'], row['subscribers'], row['readers']), (('track',), ('vooc',), 0))
        self.assertEqual(replay(seq + ('drain_track', 'drain_vooc'))['works'], ())
        with self.assertRaises(ValueError):
            replay(('reader_enter', 'external_clear', 'reader_enter'))

    def test_destructor_registration_full_bitmap_leaves_old_key(self):
        replay = self.hal().replay_slot_registration
        args = dict(registered=9, allocation=True, setter=0)
        for n in (0, 31, 32, 63):
            row = replay((1 << n) - 1, **args)
            self.assertEqual((row['lookup_slot'], row['destructor_slot']), (n, n))
        row = replay((1 << 64) - 1, **args)
        self.assertEqual((row['state'], row['registration_status'], row['lookup_slot']), (2, 23, 9))
        self.assertFalse(row['bound_to_new_slot'] or row['startup_write_verified'])
        args['setter'] = 12
        self.assertTrue(replay(0, **args)['released_on_failure'])
        args['allocation'] = False
        self.assertFalse(replay(0, **args)['released_on_failure'])

    def test_trap_tail_can_transfer_without_receiver_resume(self):
        replay = self.hal().replay_trap_schedule
        row = replay(6, 0x1000)
        self.assertEqual((row['old_byte'], row['selected_byte'], row['target']), (255, 6, 0x2af4))
        self.assertFalse(row['receiver_resumed_verified'])
        self.assertEqual(replay(6, None)['target'], 0x2b6c)
        with self.assertRaises(ValueError):
            replay(256, None)

    def test_ae_timeout_and_cache_reset_are_distinct(self):
        replay = self.hal().replay_quiet_commands
        seq = (0xae, (0xfe, 60), 'complete', 0xae, 'timeout', (0xfe, 61), 0xac, (0xfe, 61))
        row = replay(seq)
        self.assertEqual((row['timeouts'], row['ignored'], row['valid'], row['cached']), (1, 2, True, True))
        row = replay(seq + ('reset',))
        self.assertEqual((row['pending'], row['valid'], row['cached']), (0xac, False, False))
        row = replay((0xae, 'timeout', 0xae, (0xfe, 60)))
        self.assertTrue(row['valid'])
        self.assertFalse(row['fresh_verified'])
        with self.assertRaises(ValueError):
            replay((0xae, 0xac))

    def test_pid_work_wakes_only_on_first_enqueue(self):
        replay = self.hal().replay_pid_work
        args = dict(closing=False, same_thread=False, ready=True, allocated=True, empty=True)
        self.assertTrue(replay(7, **args)['wake'])
        for field in args:
            row = replay(7, **{**args, field: not args[field]})
            self.assertEqual(row['queued'], field == 'empty')
            self.assertFalse(row['wake'] or row['direct_cleanup'] or row['final_free_verified'])
        with self.assertRaises(ValueError):
            replay(3, **args)

    def test_group_callback_must_return_before_stores(self):
        row = self.hal().replay_group_retirement(5, returned=False)
        self.assertEqual(row['steps'], ('table_callback',))
        self.assertFalse(row['reader_drain_verified'])

    def test_usb_coldboot_bypass_requires_fresh_floor(self):
        replay = self.hal().replay_usb_handoff
        seq = (('live', 2, b'a'), ('live', 3, b'b'))
        self.assertTrue(replay(seq, cold_boot_done=True)['resync'])
        row = replay(seq + (('snapshot', 2), 'pop'), cold_boot_done=True)
        self.assertEqual(row['started'], (3,))
        for op in ('join', ('cold', 2, b'a'), 'pop'):
            with self.assertRaises(ValueError):
                replay(seq + (op,), cold_boot_done=True)

    def test_usb_join_fifo_and_inflight_duplicates(self):
        replay = self.hal().replay_usb_handoff
        seq = (('live', 5, b'a'), ('cold', 5, b'a'), ('live', 8, b'b'), 'join',
               ('live', 7, b'c'), ('snapshot', 6), 'pop', ('live', 8, b'b'), 'pop',
               ('finish', 7), ('live', 7, b'c'))
        row = replay(seq)
        self.assertEqual((row['started'], row['in_flight'], row['duplicates']), ((8, 7), (8,), 3))
        self.assertFalse(row['resync'])
        self.assertTrue(replay(seq + (('live', 8, b'x'),))['resync'])
        self.assertTrue(replay(seq[:4] + (('snapshot', 4),))['resync'])
        for invalid in (seq[:4] + ('pop',), seq + (('finish', 7),), seq + (('cold', 9, b'x'),)):
            with self.assertRaises(ValueError):
                replay(invalid)

    def test_dual_devres_does_not_drain_subscribers_or_global_readers(self):
        replay = self.hal().replay_gauge_cache
        seq = ('subscribe_common', 'subscribe_vooc', 'register_topic', 'reader_enter',
               'external_clear', 'remove', 'devres')
        row = replay(seq)
        self.assertEqual((row['topic_registered'], row['subscribers'], row['readers']),
                         (False, ('common', 'vooc'), 1))
        row = replay(seq + ('reader_leave', 'drain_common', 'drain_vooc'))
        self.assertEqual((row['readers_at_remove'], row['readers'], row['subscribers']), (1, 0, ()))
        for op in ('reader_enter', 'register_topic', 'subscribe_common'):
            with self.assertRaises(ValueError):
                replay(seq + (op,))

    def test_slot_callback_clears_republished_value_only_at_same_index(self):
        replay = self.hal().replay_slot_callback
        self.assertIsNone(replay(2, 2)['retained'])
        self.assertFalse(replay(2, 63)['replaced_table'])
        row = replay(2, 63, length=4)
        self.assertTrue(row['replaced_table'])
        self.assertEqual((row['cleared'], row['retained']), (2, 63))
        self.assertEqual(replay(2, 63, length=4, allocation=False)['status'], 2)
        with self.assertRaises(ValueError):
            replay(2, 64)

    def test_receiver_publication_does_not_recover_failed_copy(self):
        replay = self.hal().replay_receiver_restart
        row = replay((-1, 0))
        self.assertEqual((row['start_flag'], row['second_attempt']), (1, False))
        row = replay((-1, 0), registered_again=True)
        self.assertTrue(row['second_callback'])
        self.assertFalse(row['first_callback'] or row['redelivery_verified'])
        self.assertFalse(replay((0, -1))['second_callback'])

    def test_rx_state_and_matching_reply_cache_are_independent(self):
        replay = self.hal().replay_rx_feedback
        for command, response, payload, expected in ((0xae, 0xfe, 60, True), (0xae, 0xfe, 61, False),
                                                     (0xa5, 0xf5, 1, False), (0xa6, 0xf6, 0, True)):
            row = replay(7, 7, 7, cached=False, valid=False, command=command, response=response, payload=payload)
            self.assertEqual((row['action'], row['mms_quiet'], row['valid'], row['cached']),
                             ('handle', True, True, expected))
        for middle, action in ((1, 'exit'), (7, 'enter'), (12, 'invalid')):
            row = replay(1, middle, 7, cached=True, valid=True, command=0xac, response=0xfe, payload=99)
            self.assertEqual((row['action'], row['updated'], row['cached']), (action, False, True))
            self.assertFalse(row['mms_quiet'] or row['hardware_verified'])

    def test_group_callback_precedes_unpublish_and_zero_skips_group(self):
        replay = self.hal().replay_group_retirement
        steps = ('table_callback', 'clear_table', 'clear_secondary')
        self.assertEqual(replay(128)['steps'], steps)
        self.assertEqual(replay(129)['steps'], steps + ('clear_group_low', 'clear_group_high'))

    def test_equal_counts_signal_pid_once_without_endpoint_confirmation(self):
        replay = self.hal().replay_equal_cleanup
        args = dict(total=1, alternate_count=0, stored_handle=5, linked=True, permitted=True,
                    state=1, primary=True, counts=(3, 2), auxiliary=False, pid=91)
        for mapped, route in ((None, 'lookup_error'), (-1, 'abort'), (3, 'special'), (7, 'dispatch')):
            row = replay(5, marked=False, mapped=mapped, **args)
            self.assertEqual((row['notice'], row['route']), ((4, 91), route))
            self.assertFalse(row['endpoint_verified'] or row['release_allowed'])
        self.assertIsNone(replay(5, marked=True, mapped=7, **args)['notice'])
        args['counts'] = (4, 2)
        self.assertIsNone(replay(5, marked=False, mapped=7, **args)['notice'])

    def test_cold_workers_and_live_sequence_merge(self):
        replay = self.hal().replay_usb_batch
        cold = ((1, b'a'), (2, b'b'), (3, b'c'))
        live = ((5, b'e'), (2, b'b'), (4, b'd'), (5, b'e'))
        exits = ((1, 0), (0, 0))
        row = replay(cold, live, workers=2, exits=exits, snapshot=3)
        self.assertEqual((row['worker_indices'], row['duplicates'], row['accepted']), ((1, 0, 2), 2, (4, 5)))
        for status, extra, floor in ((exits[:1], (), 3), (((1, 1), (0, 0)), (), 3),
                                     (exits, ((2, b'z'),), 3), (exits, (), 2)):
            row = replay(cold, live + extra, workers=2, exits=status, snapshot=floor)
            self.assertTrue(row['resync'])
            self.assertEqual(row['accepted'], ())
        self.assertTrue(replay(cold, live, workers=0, exits=exits, snapshot=3)['resync'])
        with self.assertRaises(ValueError):
            replay(cold, live, workers=2, exits=exits + exits, snapshot=3)

    def test_cold_batch_handoff_rejects_previous_listener_generation(self):
        hal = self.hal()
        row = hal.replay_usb_batch(((3, b'add'),), ((3, b'add'), (5, b'bind'), (4, b'change')),
                                   workers=1, exits=((0, 0),), snapshot=3)
        trace = ('coldboot', ('add_write', 1, 4), ('packet', 1, b'SEQNUM=3\0'), ('snapshot', 1, 3))
        packets = tuple(('packet', 1, b'SEQNUM=%d\0' % n) for n in row['accepted'])
        self.assertEqual(hal.replay_usb_stream(trace + packets * 2)['accepted'], ((1, 4), (1, 5)))
        rebuilt = hal.replay_usb_stream(trace + ('rebuild', ('snapshot', 2, 3)) + packets)
        self.assertEqual((rebuilt['accepted'], rebuilt['discarded']), ((), 2))

    def test_global_retirement_needs_separate_clear_and_reference_return(self):
        replay = self.hal().replay_gauge_cache
        trace = (('miss_get', 7), ('publish', 7), 'unregister', 'remove', 'devres')
        row = replay(trace)
        self.assertTrue(row['global_exposed'] and row['resources_released'])
        self.assertEqual(row['outstanding'], (7,))
        row = replay(trace + ('external_clear', ('put', 7)))
        self.assertFalse(row['global_exposed'] or row['global_clear_verified'])
        self.assertEqual(row['outstanding'], ())
        with self.assertRaises(ValueError):
            replay(('unregister', 'devres'))

    def test_wait_hash_collision_requires_full_address(self):
        replay = self.hal().replay_wait_buckets
        # Equal buckets for different addresses, then same address in a different bucket.
        trace = (('wait', 0x1000, 0), ('wait', 0x1800, 0), ('wake', 0x2000, 0),
                 ('wake', 0x1000, 256), ('wake', 0x1800, 0), ('wake', 0x1000, 0))
        row = replay(trace)
        self.assertEqual(row['wakes'], (False, False, True, True))
        self.assertEqual(row['pending'], 0)
        self.assertFalse(row['startup_write_verified'])
        with self.assertRaises(ValueError):
            replay((('wait', 1, 0),))

    def test_glink_receiver_does_not_automatically_retry_retained_record(self):
        replay = self.hal().replay_glink_receiver
        failed = replay(copy_status=-1, context_present=True, callback_present=True)
        self.assertTrue(failed['queued'] and failed['error_path'])
        self.assertFalse(failed['retry_verified'] or failed['callback'] or failed['teardown_entered'])
        for present in (True, False):
            row = replay(copy_status=0, context_present=True, callback_present=present)
            self.assertEqual(row['callback'], present)
            self.assertTrue(row['teardown_entered'] and row['copied'])
            self.assertFalse(row['consumer_ack_verified'])
        missing = replay(copy_status=0, context_present=False, callback_present=True)
        self.assertTrue(missing['error_path'] and missing['recycled'])

    def test_quiet_update_targets_rx_and_cannot_retry_boot_withdrawal(self):
        replay = self.hal().replay_quiet_update
        for mode in range(7):
            row = replay(result=0, active=1, mode=mode, current=1, flags=1)
            self.assertEqual(row['queue_rx'], mode in (1, 2, 5, 6))
            self.assertFalse(row['boot_retry'] or row['hardware_verified'])
        for active, flags, expected in ((1, 1, False), (1, 0, True), (0, 0, False)):
            row = replay(result=1, active=active, mode=1, current=1, flags=flags)
            self.assertEqual(row['cancel_rx'], expected)

    def test_proxy_slot_guards_reject_retired_or_unpublished_tables(self):
        replay = self.hal().replay_proxy_table
        samples = ((7, 0x510000), (7, 0x510000))
        row = replay(0x100ff, published=True, retired=False, slots=samples)
        self.assertEqual(row['close']['removed'], 7)
        for handle, published, retired in ((256, True, False), (4, False, False), (4, True, True)):
            with self.assertRaises(ValueError):
                replay(handle, published=published, retired=retired, slots=samples)

    def test_operation4_link_checks_and_special_state_skip_count_update(self):
        def apply(state, **overrides):
            args = dict(total=1, alternate_count=0, stored_handle=5, linked=True, permitted=True,
                        state=state, primary=True, counts=(3, 2), auxiliary=False)
            return self.hal().replay_cleanup_target(5, **{**args, **overrides})
        for field in ('linked', 'permitted'):
            row = apply(1, **{field: False})
            self.assertEqual((row['status'], row['counts']), (12, (3, 2)))
        for state in (4, 5):
            self.assertEqual(apply(state)['counts'], (3, 2))
        self.assertTrue(apply(1)['equality_hook'])
        row = apply(1, auxiliary=True)
        self.assertEqual(row['counts'], (2, 1))
        self.assertFalse(row['cleanup_verified'] or row['equality_hook'])

    def test_usb_callback_selection_and_poll_after_short_write(self):
        replay = self.hal().replay_usb_scan
        packet = b'DEVNAME=port0\0DEVPATH=/devices/usb\0SEQNUM=9\0'
        for site, callback, target, poll in ((0xda634, 0xdaf88, b'port0', 0xda6a8),
                                             (0xd9b24, 0xda9e0, b'/devices/usb', 0xd9bb0)):
            trace = (('write', 0, 2), ('poll', 0, None), ('packet', 0, packet))
            row = replay(site, target, trace)
            self.assertEqual((row['callback'], row['poll_site']), (callback, poll))
            self.assertTrue(row['matched'] and row['needs_rescan'])
            late = replay(site, target, trace + ('rescan', ('packet', 1, packet)))
            self.assertTrue(late['needs_rescan'])
            retry = trace + ('rescan', ('packet', 0, packet), ('write', 1, 4), ('packet', 1, packet))
            row = replay(site, target, retry)
            self.assertEqual(row['stale'], 1)
            self.assertFalse(row['needs_rescan'] or row['sequence_verified'] or row['release_allowed'])
        self.assertFalse(replay(0xda634, b'port', (('packet', 0, packet),))['matched'])
        self.assertFalse(replay(0xd9b24, b'port0', (('packet', 0, packet),))['matched'])

    def test_remove_blocks_late_publication_without_balancing_gets(self):
        replay = self.hal().replay_gauge_cache
        events = (('miss_get', 1), ('miss_get', 2), ('publish', 1), 'remove')
        row = replay(events)
        self.assertEqual((row['stranded'], row['pending'], row['outstanding']), (1, (2,), (1, 2)))
        with self.assertRaises(ValueError):
            replay(events + (('publish', 2),))
        row = replay(events + (('put', 2), ('put', 1)))
        self.assertEqual(row['outstanding'], ())
        self.assertFalse(row['indirect_put_verified'] or row['release_allowed'])

    def test_contended_lock_unwinds_one_waiter_without_resetting_flag(self):
        replay = self.hal().replay_spmi_contention
        for status in (0, 47):
            row = replay(flag=9, waiters=2, attempts=((0, 10, False), (status, 254, False),
                                                      (None, 254, True)))
            self.assertEqual((row['calls'], row['flag'], row['waiters']), (2, 9, 1))
            self.assertEqual(row['acquired'], status == 0)
            self.assertFalse(row['flag_writer_verified'])
        with self.assertRaises(ValueError):
            replay(flag=0, waiters=1, attempts=((0, 254, False), (0, 254, True)))

    def test_state1_copy_failure_retains_event_during_normal_delivery(self):
        replay = self.hal().replay_state1_delivery
        self.assertTrue(replay(owner=True, closing=False, copies=(-1,))['queued'])
        row = replay(owner=True, closing=False, copies=(-1, 0))
        self.assertTrue(row['copied'] and row['recycled'])
        self.assertIsNone(row['endpoint_pointer'])
        for owner, closing in ((False, False), (True, True)):
            row = replay(owner=owner, closing=closing, copies=())
            self.assertTrue(row['recycled'])
            self.assertFalse(row['copied'] or row['consumer_ack_verified'])
            with self.assertRaises(ValueError):
                replay(owner=owner, closing=closing, copies=(0,))

    def test_boot_quiet_no_local_retry_on_rejection_or_error(self):
        replay = self.hal().replay_wls_teardown
        row = replay(('stop', 'drain_init'), queued=False)
        self.assertFalse(row['local_retry'] or row['withdrawal_attempted'] or row['host_quiescent'])
        row = replay(('quiet_callback',), withdrawal=-5)
        self.assertTrue(row['withdrawal_attempted'])
        self.assertFalse(row['local_retry'])
        with self.assertRaises(ValueError):
            replay(('quiet_callback', 'quiet_callback'), withdrawal=-5)

    def test_method81_reloads_replaced_object_before_put(self):
        replay = self.hal().replay_object_close81
        first = (17, 0x510000)
        second = (19, 0x510001)
        row = replay(0x10009, slots=(first, second, (19, 0x510000)))
        self.assertEqual((row['slot'], row['removed'], row['put']['release_slot']), (9, 19, 8))
        self.assertTrue(row['identity_changed'])
        self.assertFalse(row['remote_release_verified'])
        self.assertEqual(replay(9, slots=(first, None))['status'], -1)
        self.assertIsNone(replay(9, slots=(first, second))['removed'])
        with self.assertRaises(ValueError):
            replay(9, slots=(first, first, second))

    def test_cleanup4_requires_full_handle_and_selected_bank(self):
        replay = self.hal().replay_cleanup4
        for handle, stored in ((4, 4), (6, 1030), (7, 7), (0x8000005, 0x8000005),
                               (0x10000006, 0x10000006)):
            row = replay(handle, total=3, alternate_count=1, stored_handle=stored)
            self.assertEqual(row['status'], 12)
        for handle, offset in ((6, 384), (0x10000005, 0)):
            row = replay(handle, total=3, alternate_count=1, stored_handle=handle)
            self.assertEqual(row['record_offset'], offset)
            self.assertIsNone(row['status'])
            self.assertFalse(row['cleanup_verified'])

    def test_short_coldboot_write_invalidates_whole_walk(self):
        replay = self.hal().replay_usb_stream
        for rc in (-4, 0, 1, 2, 3):
            failed = ('coldboot', ('packet', 1, b'SEQNUM=10\0'), ('add_write', 1, rc),
                      ('packet', 1, b'SEQNUM=99\0'))
            row = replay(failed)
            self.assertEqual((row['failed_writes'], row['provisional']), (1, None))
            with self.assertRaises(ValueError):
                replay(failed + (('snapshot', 2, 11),))
            with self.assertRaises(ValueError):
                replay(failed + ('coldboot', ('packet', 3, b'SEQNUM=20\0'), ('snapshot', 3, 21)))
            row = replay(failed + ('coldboot', ('add_write', 3, 4), ('packet', 3, b'SEQNUM=20\0'),
                                   ('snapshot', 3, 21), ('packet', 3, b'SEQNUM=22\0')))
            self.assertEqual(row['accepted'], ((3, 22),))

    def test_gauge_cache_replacement_does_not_put_displaced_reference(self):
        replay = self.hal().replay_gauge_cache
        race = (('miss_get', 1), ('miss_get', 2), ('publish', 1), ('publish', 2))
        with self.assertRaises(ValueError):
            replay(race + (('put', 2),))
        retired = race + (('unlink', 2), ('put', 2))
        self.assertEqual(replay(retired)['outstanding'], (1,))
        self.assertFalse(replay(retired + (('put', 1),))['indirect_put_verified'])
        with self.assertRaises(ValueError):
            replay(retired + (('put', 2),))

    def test_revision_provider_leaves_startup_alias_intact(self):
        row = self.hal().replay_startup_revision(bytes([1]) * 28, revision=0x12345678, cold=False)
        self.assertEqual(row['image'][16:], bytes([1]) * 4 + bytes.fromhex('0400000078563412'))
        self.assertFalse(row['scan_cleared'] or row['flag_writer_verified'])

    def test_associated_wakes_do_not_complete_endpoint_close(self):
        replay = self.hal().replay_channel_completion
        trace = (('close', 0), 'reuse', ('close', 1), ('wake24', 1), ('wake104', 1), ('state1', 0))
        row = replay(trace)
        self.assertEqual((row['wakes'], row['ignored'], row['state_reported']), (1, 2, False))
        row = replay(trace + (('state1', 1),))
        self.assertTrue(row['state_reported'])
        self.assertFalse(row['dedicated_signal_verified'] or row['release_allowed'])

    def test_boot_vote_callback_ignores_negative_return(self):
        replay = self.hal().replay_wls_teardown
        for result in (None, -12, -5):
            row = replay(('quiet_callback', 'stop', 'drain_init'), withdrawal=result)
            self.assertIsNone(row['boot_vote'])
            self.assertTrue(row['host_quiescent'])
            self.assertFalse(row['withdrawal_checked'] or row['hardware_verified'])
        with self.assertRaises(ValueError):
            replay(('stop', 'drain_quiet'), withdrawal=0)

    def test_context_cleanup_result_and_second_route_are_independent(self):
        replay = self.hal().replay_context_close
        for site in (0x78678, 0x75b38):
            for rc in (0, 12, None):
                row = replay(7, limit=7, site=site, operation2=1, operation4=rc, default_limit=-1)
                self.assertEqual((row['close_route'], row['default_route']), ('table_lookup', 'trap2'))
                self.assertEqual(row['cleanup_result'], rc)
                self.assertFalse(row['cleanup_checked'] or row['remote_release_verified'])
        with self.assertRaises(ValueError):
            replay(7, limit=7, site=0x78678, operation2=0, operation4=12)

    def test_coldboot_events_need_snapshot_and_live_callback(self):
        replay = self.hal().replay_usb_stream
        packet = ('packet', 1, b'ACTION=add\0SEQNUM=51\0')
        trace = ('coldboot', packet, packet, ('callback_stop', 0, None))
        self.assertEqual(replay(trace)['provisional'], 51)
        with self.assertRaises(ValueError):
            replay(trace + (('snapshot', 1, 50),))
        row = replay(trace + (('snapshot', 1, 51), packet, ('packet', 1, b'SEQNUM=52\0')))
        self.assertEqual(row['accepted'], ((1, 52),))
        for stop in (('callback_stop', 1, None), ('packet', 1, bytes(8192)),
                     ('packet', 1, b'ACTION=add\0'), 'rebuild'):
            row = replay(trace + (stop, packet))
            self.assertTrue(row['needs_snapshot'])
            self.assertIsNone(row['provisional'])
            self.assertFalse(row['accepted'] or row['release_allowed'])

    def test_mms_final_put_is_separate_from_borrowed_reader(self):
        replay = self.hal().replay_mms_unregister
        steps = ('get_by_name', 'get_by_name', 'item', 'unsubscribe', 'unregister', 'drain')
        row = replay(steps + ('put_device',))
        self.assertEqual(row['external'], 1)
        self.assertFalse(row['known_holds_gone'])
        row = replay(steps + ('put_device', 'put_device'))
        self.assertTrue(row['nonzero_after_decrement'] and row['borrow_exposed'])
        self.assertFalse(row['host_quiescent'] or row['release_allowed'])
        self.assertTrue(replay(('get_by_name', 'put_device', 'unsubscribe', 'unregister', 'drain'))['host_quiescent'])
        with self.assertRaises(ValueError):
            replay(('put_device',))

    def test_local_startup_stores_preserve_flag_and_scan(self):
        replay = self.hal().replay_startup_words
        args = dict(mode4=0xaabbccdd, mode1=0x01020304)
        old = bytes(range(28))
        row = replay(old, cold=False, **args)
        self.assertEqual(row['image'][:8], (254).to_bytes(8, 'little'))
        self.assertEqual(row['image'][8:12], old[8:12])
        self.assertEqual(row['image'][12:16], bytes(4))
        self.assertEqual(row['flag'], 0x13121110)
        self.assertEqual(row['image'][20:], bytes.fromhex('04030201ddccbbaa'))
        self.assertFalse(row['scan_cleared'] or row['flag_writer_verified'] or row['release_allowed'])
        self.assertEqual(replay(old, cold=True, **args)['flag'], 0)

    def test_reaper_only_registered_thread_receives_pid(self):
        replay = self.hal().replay_reaper
        for current, priority in ((9, False), (8, True)):
            row = replay((12, 91), registered=8, current=current, priority_pending=priority)
            self.assertIsNone(row['exit_pid'])
            self.assertEqual(row['remaining'], (12, 91))
        row = replay((12, 91), registered=8, current=8)
        self.assertEqual((row['exit_pid'], row['trap28_op'], row['remaining']), (12, 14, (91,)))
        self.assertFalse(row['endpoint_verified'] or row['callback_drain_verified'] or row['release_allowed'])

    def test_quiet_clients_are_independent(self):
        replay = self.hal().replay_wls_teardown
        other = ('reset_quiet_mode', 'clear_audio_mode')
        self.assertTrue(replay(other)['boot_vote'])
        drained = replay(other + ('stop', 'drain_init', 'drain_quiet'))
        self.assertTrue(drained['boot_vote'] and drained['host_quiescent'])
        self.assertIs(replay(other + ('quiet_callback',), withdrawal=0)['boot_vote'], False)

    def test_close_route_does_not_acknowledge_operation_two(self):
        replay = self.hal().replay_context_close
        for site in (0x75b38, 0x78678, 0x7c518, 0x800a0):
            checked = site in (0x75b38, 0x78678)
            row = replay(6, limit=5, site=site, operation2=-1)
            self.assertEqual(row['cleanup4'], checked)
            self.assertEqual(row['close_route'], 'trap2')
            self.assertFalse(row['remote_release_verified'] or row['publication_candidate'] or row['release_allowed'])
            row = replay(6, limit=6, site=site, operation2=0)
            self.assertEqual(row['publication_candidate'], checked)
            self.assertEqual(row['close_route'], 'table_lookup')
            self.assertEqual((row['close_method'], row['default_method']), (3, 81))

    def test_usb_parser_and_explicit_resync(self):
        replay = self.hal().replay_usb_stream
        def packet(epoch, value):
            return ('packet', epoch, b'ACTION=bind\0SEQNUM=' + value + b'\0')
        row = replay((('snapshot', 0, 9), packet(0, b'11'), packet(0, b'11'), 'rebuild',
                      packet(1, b'15'), ('snapshot', 1, 16), packet(0, b'99'), packet(1, b'20'),
                      ('packet', 1, bytes(8192)), packet(2, b'21'), ('snapshot', 2, 23), packet(2, b'24')))
        self.assertEqual(row['accepted'], ((0, 11), (1, 20), (2, 24)))
        self.assertEqual(row['discarded'], 5)
        self.assertFalse(row['needs_snapshot'] or row['generation_verified'] or row['release_allowed'])
        bad = (b'', b'-1', b'+1', b'4x', b'4\0SEQNUM=5', b'9223372036854775808')
        self.assertEqual(replay((('snapshot', 0, 0),) + tuple(packet(0, x) for x in bad))['discarded'], len(bad))
        with self.assertRaises(ValueError):
            replay(('overflow', ('snapshot', 0, 123)))

    def test_mms_grace_period_does_not_end_item_or_override_borrows(self):
        replay = self.hal().replay_mms_unregister
        prefix = ('override', 'item', 'unsubscribe', 'unregister', 'drain')
        for remaining, tail in enumerate((('put_item', 'put_override'), ('put_override',), ())):
            row = replay(prefix + tail)
            self.assertEqual(row['readers'], remaining)
            self.assertEqual(row['host_quiescent'], remaining == 0)
            self.assertFalse(row['release_allowed'] or row['lifetime_verified'])
        warned = replay(('unregister', 'unsubscribe', 'drain'))
        self.assertTrue(warned['nonzero_after_decrement'])
        self.assertFalse(warned['host_quiescent'])
        with self.assertRaises(ValueError):
            replay(('unregister', 'item'))

    def test_spmi_only_full_cold_entry_clears_partial_scan(self):
        replay = self.hal().replay_startup_scans
        failed = ('enter', 'fail')
        self.assertTrue(replay(failed + ('enter',))['residual_possible'])
        cold = replay(failed + ('cold_start', 'enter', 'ready'))
        self.assertEqual((cold['cold_resets'], cold['scans']), (1, 2))
        self.assertFalse(cold['residual_possible'] or cold['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('enter', 'cold_start'))

    def test_retirement_notice_preserves_fifo_and_does_not_prove_drain(self):
        replay = self.hal().replay_retirement_notice
        for priority, waiter in ((True, True), (False, False), (False, True)):
            row = replay((7, 135), priority_pending=priority, waiter=waiter)
            pop = waiter and not priority
            self.assertEqual(row['notice'], (4, 7) if pop else None)
            self.assertEqual(row['remaining'], (135,) if pop else (7, 135))
            self.assertFalse(row['callback_drain_verified'] or row['release_allowed'])
        self.assertIsNone(replay((), priority_pending=False, waiter=True)['notice'])

    def test_shutdown_trx_does_not_cancel_probe_timers(self):
        replay = self.hal().replay_wls_teardown
        row = replay(('stop', 'shutdown_trx', 'destroy_private', 'drain_init'))
        self.assertTrue(row['vote_exposed'])
        self.assertFalse(row['host_quiescent'] or row['cancellation_verified'])

    def test_context_close_handle_survives_saved_word_replacement(self):
        replay = self.hal().replay_context_replacement
        args = dict(limit=-1, replacement=8, limits=(7, 8))
        row = replay(method80=21, trap_status=0, **args)
        self.assertEqual((row['method80_route'], row['close_handle'], row['stored_word']), ('trap2', 21, 8))
        self.assertEqual(row['candidate_routes'], ((44, 'trap2'), (83, 'table_lookup')))
        self.assertFalse(row['replacement_verified'] or row['release_allowed'])
        self.assertIsNone(replay(method80=-1, trap_status=0, **args)['stored_word'])
        failed = replay(method80=0, trap_status=1, **args)
        self.assertEqual(failed['close_handle'], 0)
        self.assertFalse(failed['candidate_routes'])
        with self.assertRaises(ValueError):
            replay(method80=True, trap_status=0, **args)

    def test_global_sequence_is_not_a_device_generation(self):
        replay = self.hal().replay_usb_rebuild
        steps = ('queue', 'notify', 'receive', 'access', 'apply')
        args = dict(packet_size=64, capacity=64)
        for old, new in ((8, 8), (9, 8), (2**64 - 1, 0)):
            self.assertFalse(replay(steps, bind_seq=old, message_seq=new, **args)['host_candidate'])
        self.assertTrue(replay(steps, bind_seq=7, message_seq=19, **args)['host_candidate'])
        for gap in (('remove', 'rebind'), ('close', 'defer_rcu'), ('close', 'defer_rcu', 'rcu_callback')):
            row = replay(steps[:3] + gap + steps[3:], bind_seq=7, message_seq=19, **args)
            self.assertTrue(row['newer'])
            self.assertFalse(row['host_candidate'] or row['generation_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(steps, bind_seq=-1, message_seq=0, **args)

    def test_register_lease_checks_both_lifetimes(self):
        def read(*events, selected=458):
            return self.hal().replay_register_lease(bytes(512), removed_id=458, published_id=selected,
                                                   payload=b'debug', events=events)
        self.assertTrue(read('copy', 'unlink', 'consume')['host_diagnostic'])
        self.assertFalse(read('unlink', 'copy', 'consume')['copied'])
        self.assertFalse(read('copy', 'consume', selected=460)['copied'])
        for event in ('detach', 'reuse'):
            row = read('copy', event, 'consume')
            self.assertTrue(row['copied'])
            self.assertFalse(row['host_diagnostic'] or row['candidate_bytes'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            read('consume')

    def test_context_slot_is_a_pointer_not_the_saved_word(self):
        record = bytearray(64)
        record[44:48] = (0x12340000).to_bytes(4, 'little')
        def replay(src, dst, same=False, ok=True):
            return self.hal().replay_context_slot(src, dst, same_object=same,
                                                  record=bytes(record), copy_ok=ok)
        for src, allowed in enumerate((range(7), range(1, 7), (), (), (5, 6), (), ())):
            for dst in range(7):
                row = replay(src, dst)
                self.assertEqual(row['profile_gate'], dst in allowed)
                self.assertEqual(row['pointer'], 0x12340000 if dst in allowed else None)
                self.assertFalse(row['saved_word_verified'] or row['release_allowed'])
        self.assertTrue(replay(4, 4, same=True)['profile_gate'])
        self.assertFalse(replay(4, 4)['profile_gate'])
        self.assertIsNone(replay(4, 6, ok=False)['pointer'])
        with self.assertRaises(ValueError):
            replay(0, 1, same=True)

    def test_initial_context_requires_both_store_and_publication(self):
        hal = self.hal()
        for status, copied in ((-1, True), (0, False), (0, True)):
            row = hal.replay_initial_context(init_status=status, copy_ok=copied, limits=(2, 3))
            self.assertEqual(row['pointer'], 0xf0009550 if copied else None)
            self.assertFalse(row['saved_word_verified'] or row['dispatch_verified'] or row['release_allowed'])
            if status == 0 and copied:
                self.assertEqual(row['candidate_handle'], 3)
                self.assertEqual(row['candidate_routes'], ((44, 'trap2'), (83, 'table_lookup')))
            else:
                self.assertIsNone(row['candidate_handle'])
                self.assertFalse(row['candidate_routes'])
        for flags in (-1, 0, 4, 8):
            slot = hal.replay_context_slot(1, 5, same_object=False, record=bytes(44) + bytes([1]) + bytes(19),
                                           copy_ok=True, flags=flags)
            self.assertEqual(slot['pointer'], 1 if flags & 4 else None)

    def test_startup_host_reentry_and_partial_scan(self):
        replay = self.hal().replay_startup_scans
        row = replay(('enter', 'enter', 'fail', 'enter', 'ready', 'enter'))
        self.assertEqual((row['scans'], row['host_blocked']), (2, 2))
        self.assertTrue(row['residual_possible'])
        self.assertFalse(row['retry_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('enter', 'ready', 'fail'))

    def test_producer_may_hold_old_object_after_stop(self):
        replay = self.hal().replay_callback_retirement
        steps = ('retain', 'stop', 'bitmap', 'retire', 'post')
        row = replay(steps)
        self.assertEqual((row['producers'], row['rejected']), (1, 2))
        self.assertFalse(row['host_retired'])
        self.assertTrue(replay(steps + ('drop', 'retire'))['host_retired'])
        with self.assertRaises(ValueError):
            replay(('drop',))

    def test_private_queue_does_not_drain_quiet_vote(self):
        replay = self.hal().replay_wls_teardown
        steps = ('stop', 'destroy_private', 'drain_init')
        self.assertTrue(replay(steps)['vote_exposed'])
        row = replay(steps + ('drain_quiet',))
        self.assertTrue(row['host_quiescent'])
        self.assertFalse(row['release_allowed'] or row['cancellation_verified'])
        with self.assertRaises(ValueError):
            replay(('drain_quiet',))

    def test_rcu_delays_purge_across_rebind(self):
        replay = self.hal().replay_usb_receive
        args = dict(packet_size=32, capacity=32)
        steps = ('queue', 'notify', 'close', 'defer_rcu', 'remove', 'rebind')
        self.assertTrue(replay(steps, **args)['queued'])
        row = replay(steps + ('rcu_callback',), **args)
        self.assertFalse(row['queued'] or row['deferred'] or row['host_candidate'])
        with self.assertRaises(ValueError):
            replay(steps + ('purge_rx',), **args)

    def test_register_tracking_separates_nonempty_and_fresh(self):
        replay = self.hal().replay_register_item
        old = b'old' + bytes(509)
        for status in (-524, -22, 0):
            row = replay(old, result=(status, b''))
            self.assertTrue(row['tracking_nonempty'] and row['stale_possible'])
            self.assertEqual(row['callback_result'], 0 if status == -524 else status)
            self.assertFalse(row['candidate_bytes'] or row['release_allowed'])
        self.assertEqual(replay(old, result=(3, b'new'))['candidate_bytes'], 3)
        self.assertFalse(replay(old, result=(3, b'err'), diagnostic=True)['candidate_bytes'])
        row = replay(old, override=b'x'*600)
        self.assertTrue(row['terminated'] and row['override'])
        self.assertEqual((row['callback_result'], row['candidate_bytes']), (512, 0))
        self.assertFalse(replay(old, result=(4, b'x'))['candidate_bytes'])
        with self.assertRaises(ValueError):
            replay(old, override=b'x', result=(1, b'x'))

    def test_retry_count_clear_does_not_scrub_rows(self):
        replay = self.hal().replay_scan_retry
        fail = (1, (8,), b'')
        def read(step):
            return (1, (1,), bytes((1, 2, 3, 4, 5, 32, step)))
        first = (fail, read(1)) + (fail,) * 12
        second = (read(2),) + (fail,) * 12
        self.assertFalse(replay(first, second, reset='none')['count_matches'])
        count = replay(first, second, reset='count')
        self.assertTrue(count['count_matches'])
        self.assertEqual(count['residual_matches'], (1,))
        cold = replay(first, second, reset='cold')
        self.assertFalse(cold['residual_matches'] or cold['retry_verified'] or cold['release_allowed'])

    def test_callback_retirement_requires_stop_and_drain(self):
        replay = self.hal().replay_callback_retirement
        events = ('post', 'post', 'start', 'bitmap', 'retire', 'stop', 'finish', 'retire')
        self.assertFalse(replay(events)['host_retired'])
        row = replay(events + ('start', 'retire', 'finish', 'retire', 'post'))
        self.assertTrue(row['host_retired'])
        self.assertEqual(row['rejected'], 4)
        self.assertFalse(row['callback_drain_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('finish',))

    def test_reprobe_success_can_be_overwritten_by_old_retry(self):
        replay = self.hal().replay_wls_reprobe
        row = replay(3, drained=False)
        self.assertTrue(row['stale_store'] and row['old_pending'])
        self.assertEqual(row['remaining'], 2)
        self.assertFalse(row['host_accept_old'] or row['overlap_verified'] or row['release_allowed'])
        self.assertEqual(replay(3, drained=True)['remaining'], 0)

    def test_saved_word_and_shared_profile_are_distinct(self):
        replay = self.hal().replay_saved_dispatch
        row = replay(8, (7, 8), selected=5, updated=5, selector=2)
        self.assertEqual(row['routes'], ((44, 'trap2'), (83, 'table_lookup')))
        self.assertEqual((row['copied'], row['next_copy']), (1, 2))
        self.assertEqual(replay(8, (7, 8), selected=5, updated=6, selector=2)['next_copy'], 1)
        self.assertFalse(row['release_allowed'] or row['handle_origin_verified'])
        with self.assertRaises(ValueError):
            replay(8, (7, 8), selected=7, updated=6, selector=2)

    def test_rx_purge_is_distinct_from_recreation_and_consumption(self):
        def replay(*events):
            return self.hal().replay_usb_receive(('queue', 'notify') + events, packet_size=64, capacity=64)
        self.assertTrue(replay('remove', 'rollback', 'rebind')['queued'])
        self.assertTrue(replay('close', 'purge_other')['queued'])
        self.assertFalse(replay('close', 'purge_rx')['queued'])
        row = replay('receive', 'access', 'remove', 'rollback', 'rebind', 'close', 'purge_rx', 'apply')
        self.assertTrue(row['received'])
        self.assertFalse(row['queued'] or row['host_candidate'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay('close', 'purge_rx', 'receive')

    def test_gauge_child_capabilities_and_lengths(self):
        replay = self.hal().replay_gauge_output
        for i in (3, 7, 11, 15, 19, 23):
            board = f'board{i}.dtbo'
            self.assertFalse(replay(board, 472, 16)['supported'])
            enabled = i not in (3, 15)
            row = replay(board, 499, 16, length=5 if enabled else None)
            self.assertEqual((row['called'], row['candidate_bytes']), (enabled, 5 if enabled else 0))
            self.assertFalse(replay(board, 458, 0)['called'])
            self.assertTrue(replay(board, 458, 16, length=17)['exceeds_capacity'])
            self.assertEqual(replay(board, 458, 16, length=16)['candidate_bytes'], 0)
            self.assertEqual(replay(board, 458, 16, length=15)['candidate_bytes'], 15)
            self.assertEqual(replay(board, 458, 16, length=-524)['reported'], 0)
            row = replay(board, 458, 16, length=-22, formatted=16)
            self.assertTrue(row['diagnostic'] and row['truncated'])
            self.assertFalse(row['candidate_bytes'] or row['binding_verified'] or row['release_allowed'])
        for board in (None, 'board0.dtbo', 'board3.dtbo'):
            with self.assertRaises(ValueError):
                replay(board, 499, 1, length=1)

    def test_scan_reuse_skips_residual_row_but_match_sees_it(self):
        replay = self.hal().replay_scan_reuse
        old = bytearray(113)
        old[0] = 1
        old[9:17] = bytes((89, 1, 2, 3, 4, 1, 1, 0))
        old = bytes(old)
        self.assertEqual(replay(old, (), initialized=True)['records'], old)
        start = (1, (1,), bytes((1, 2, 3, 4, 5, 32, 2)))
        fail = (1, (8,), b'')
        row = replay(old, (start,) + (fail,) * 12, initialized=False)
        self.assertEqual(row['records'][9:17], old[9:17])
        self.assertEqual((row['rewritten'], row['matches'], row['residual_matches']), ((0,), (0, 1), (1,)))
        self.assertEqual(row['records'][0], 2)
        self.assertFalse(row['count_matches'] or row['fresh_verified'] or row['release_allowed'])
        empty = replay(bytes(113), (fail,) * 14, initialized=False)
        self.assertEqual(empty['matches'], ())
        for reads, initialized in (((start,), False), ((fail,), True), ((fail,) * 15, False)):
            with self.assertRaises(ValueError):
                replay(old, reads, initialized=initialized)

    def test_reference_drop_and_separate_retirement(self):
        replay = self.hal().replay_object_drop
        args = dict(owner_flags=4, active=1, handle=0x7fffffff, secondary_flag=False, retire=False)
        row = replay(2, 1, **args)
        self.assertTrue(row['equal'])
        self.assertFalse(row['zero'] or row['recycled'])
        self.assertFalse(replay(1, 0, **args)['recycled'])
        for flags, active in ((0, 1), (4, 0), (4, 2), (4, 1)):
            row = replay(1, 1, **dict(args, secondary_flag=True, retire=True, owner_flags=flags, active=active))
            self.assertEqual(row['next_handle'], 127 if flags == 4 and active == 1 else args['handle'])
            self.assertFalse(row['callback_drain_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(1, 0, **dict(args, secondary_flag=True))

    def test_profile_request_requires_reattachment(self):
        replay = self.hal().replay_profile_request
        args = dict(handle=9, stored=9, last_index=8, active=True, owner=7, old_parent=7, new_parent=7)
        for flags, expected in ((0, (5, 1)), (128, (6, 2))):
            row = replay(0, flags, **args)
            self.assertEqual((row['requested_profile'], row['inherited']), expected)
            self.assertFalse(row['replacement_verified'] or row['release_allowed'])
            self.assertEqual(replay(0, flags, **dict(args, active=False))['inherited'], 0)

    def test_nested_method_dispatch_snapshots(self):
        replay = self.hal().replay_method61_routes
        self.assertEqual(replay(3, (-1, 3)), ((44, 'trap2'), (83, 'table_lookup')))
        self.assertEqual(replay(9, (9, 8)), ((44, 'table_lookup'), (83, 'trap2')))
        with self.assertRaises(ValueError):
            replay(3, (3, True))

    def test_usb_notification_outlives_group(self):
        replay = self.hal().replay_usb_receive
        stages = ('queue', 'notify', 'receive', 'access', 'apply')
        args = dict(packet_size=256, capacity=256)
        self.assertTrue(replay(stages, **args)['host_candidate'])
        truncated = replay(stages, packet_size=257, capacity=256)
        self.assertTrue(truncated['truncated'])
        self.assertFalse(truncated['host_candidate'])
        for pos in range(1, len(stages)):
            for gap in (('remove',), ('remove', 'rebind')):
                row = replay(stages[:pos] + gap + stages[pos:], **args)
                self.assertTrue(row['received'])
                self.assertFalse(row['host_candidate'] or row['delivery_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('queue', 'access'), **args)

    def test_spmi_record_validity_and_residue(self):
        replay = self.hal().replay_spmi_identification
        prior = bytes(range(10, 18))
        for before, polls in ((0, ()), (1, (8,))):
            row = replay(7, prior, before, polls, b'')
            self.assertEqual((row['record'], row['copies']), (bytes([92]) + prior[1:], ()))
            self.assertFalse(row['counted'])
        for raw, stored in ((32, 32), (89, 89), (90, 89), (91, 89), (0, 92), (40, 92)):
            row = replay(7, prior, 1, (1,), bytes((1, 2, 3, 4, 5, raw, 1)))
            self.assertEqual(row['copies'], (4, 3))
            expected = bytes((stored, 1, 2, 3, 4, 1, 7, 17)) if stored != 92 else bytes([92]) + prior[1:]
            self.assertEqual(row['record'], expected)
            self.assertEqual(row['counted'], stored != 92)
            self.assertTrue(row['poll']['unchanged_done'])
            self.assertFalse(row['fresh_verified'] or row['release_allowed'])
        for count, step, bounded in ((0, 2, True), (2, 2, True), (3, 3, False), (255, 255, False)):
            row = replay(7, prior, 1, (0, 1), bytes((0, 0, 0, 0, 0, 32, count)))
            self.assertEqual((row['record'][5:], row['next_sid'], row['bounded']),
                             (bytes((step, 7, 8)), (7 + step) & 255, bounded))
        with self.assertRaises(ValueError):
            replay(7, prior, 1, (1,), bytes(6))

    def test_wireless_lost_decrement_and_late_store(self):
        replay = self.hal().replay_wls_interleaving
        for first, second in (('a', 'b'), ('b', 'a')):
            both = ((first, 'read'), (second, 'read'), (first, 'commit'), (second, 'commit'))
            row = replay(both, remaining=1)
            self.assertEqual((row['remaining'], row['queued'], row['stale_store']), (0, (first, second), True))
            serial = replay((both[0], both[2], both[1], both[3]), remaining=1)
            self.assertEqual(serial['queued'], (first,))
            late = replay((both[0], (second, 'success'), both[2]), remaining=3)
            self.assertEqual((late['remaining'], late['stale_store']), (2, True))
            self.assertFalse(late['serialized_verified'] or late['release_allowed'])
        with self.assertRaises(ValueError):
            replay((('a', 'commit'),), remaining=1)

    def test_profile_replacement_recopies_vector(self):
        replay = self.hal().replay_profile_replace
        args = dict(handle=4, stored=4, last_index=3, active=True, owner=9, old_parent=9, new_parent=9)
        for profile, selector in enumerate((0, 0, 2, 2, 0, 1, 2)):
            row = replay(1, profile, **args)
            self.assertEqual(row['inherited'], selector)
            self.assertEqual(row['reference_order'], ('drop_old', 'publish', 'copy_selector', 'retain_new'))
            self.assertFalse(row['old_reclaimed_verified'] or row['release_allowed'])
        old = replay(2, 4, **args)
        changed = replay(old['inherited'], 4, source_override=1, **dict(args, stored=132))
        self.assertEqual((changed['reference_order'], changed['inherited']), ((), 0))
        self.assertEqual(replay(0, 4, source_override=1, **args)['inherited'], 1)
        with self.assertRaises(ValueError):
            replay(0, 7, **args)

    def test_method61_copy_result_does_not_validate_source(self):
        replay = self.hal().replay_method61
        for word in (None, 0, 0x12345678):
            for status in (-1, 0, 1):
                row = replay(method44_word=word, method83_status=status)
                self.assertEqual(row['copy_source'], 0xffffffff if word is None else word)
                self.assertEqual((row['copy_size'], row['status'], row['retry']), (4, status >> 31, status < 0))
                self.assertFalse(row['delivery_verified'] or row['dispatch_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(method44_word=1, method83_status=True)

    def test_usb_broadcast_suppression_and_group_rollback(self):
        replay = self.hal().replay_usb_broadcast
        path = '/devices/platform/soc/a600000.ssusb'
        for error in (-3, -105, -12, 0):
            row = replay('mode', devpath=path, outcome='group_error', broadcast=(error,))
            self.assertEqual(row['returned'], (-12,) if error == -12 else (0,))
            self.assertTrue(row['cleanup_requested'])
            self.assertEqual(row['modes_if_received'], (None,))
        row = replay('mode', devpath=path, outcome='bound', broadcast=(-3, -105))
        self.assertEqual((row['returned'], row['suppressed']), ((0, 0), (True, True)))
        self.assertFalse(row['delivery_verified'] or row['access_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay('mode', devpath=path, outcome='group_error', broadcast=(0, 0))

    def test_dal_open_precedes_scan(self):
        replay = self.hal().replay_spmi_start
        for attach, opened in ((False, None), (True, False)):
            row = replay(attach_ok=attach, open_ok=opened, initialized=False)
            self.assertEqual((row['setup_status'], row['scan']), (512, False))
        args = dict(attach_ok=True, open_ok=True, initialized=False)
        self.assertFalse(replay(**dict(args, initialized=True))['scan'])
        row = replay(**args, sample=bytes((1, 2, 3, 4, 5, 91, 89)))
        self.assertEqual((row['address'], row['raw_model']), (0x100, 91))
        self.assertFalse(row['binding_verified'] or row['release_allowed'])
        for change in (dict(initialized=True), dict(open_ok=False), dict(sample=bytes(6))):
            with self.assertRaises(ValueError):
                replay(**(dict(args, sample=bytes(7)) | change))

    def test_retry_exhaustion_is_not_drain(self):
        replay = self.hal().replay_wls_budget
        last = ('probe',) + ('failure',) * 3000
        row = replay(last)
        self.assertEqual((row['remaining'], row['pending']), (0, True))
        for events in (last + ('failure',), ('probe', 'success', 'probe', 'failure')):
            row = replay(events)
            self.assertFalse(row['pending'] or row['drain_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('failure',))

    def test_group_creation_and_late_delivery(self):
        replay = self.hal().replay_usb_probe
        path = '/devices/platform/soc/a600000.ssusb'
        for outcome, delayed, modes in (('probe_error', False, [None]), ('group_error', True, [None]),
                                        ('bound', False, [None, 0o220]), ('bound', True, [0o220, 0o220]),
                                        ('removed', True, [None, None])):
            rows = replay('dynamic_disable', devpath=path, outcome=outcome, delayed_add=delayed)
            self.assertEqual([row['mode'] for row in rows], modes)
            self.assertFalse(any(row['access_verified'] or row['release_allowed'] for row in rows))
        with self.assertRaises(ValueError):
            replay('mode', devpath=path, outcome='unknown')

    def test_parent_and_handle_guard_vector_copy(self):
        replay = self.hal().replay_thread_attach
        args = dict(handle=130, stored=130, last_index=1, active=True, owner=3,
                    old_parent=3, new_parent=3, previous_byte=1, source_byte=2)
        row = replay(**args)
        self.assertEqual((row['object_offset'], row['attached'], row['inherited']), (184, True, 2))
        self.assertFalse(row['trap_identity_verified'] or row['release_allowed'])
        for change in (dict(stored=2), dict(last_index=0), dict(active=False),
                       dict(old_parent=4), dict(new_parent=4)):
            row = replay(**dict(args, **change))
            self.assertEqual((row['attached'], row['inherited']), (False, 1))
        with self.assertRaises(ValueError):
            replay(**dict(args, source_byte=256))

    def test_vooc_precedes_config_reset(self):
        replay = self.hal().replay_lpm_startup
        args = dict(source_ready=True, statuses=(1, 2, 4, 8), pointers=(True,) * 4)
        failed = replay(1, **args)
        self.assertFalse(failed['reset'])
        self.assertIsNone(failed['config_status'])
        missing = replay(0, **dict(args, source_ready=False))
        self.assertEqual((missing['selectors'], missing['config_status']), ((), 512))
        row = replay(0, **args)
        self.assertEqual((row['selectors'], row['config_status']), ((0, 1, 2, 3), 15))
        self.assertFalse(row['reaches_success_branch'])
        for i in range(4):
            pointers = tuple(j != i for j in range(4))
            row = replay(0, **dict(args, pointers=pointers))
            self.assertEqual(row['config_status'], 512)
            self.assertEqual(row['selector3_available'], i < 2)
        ok = replay(0, **dict(args, statuses=(0,) * 4))
        self.assertTrue(ok['reaches_success_branch'])
        self.assertFalse(ok['binding_verified'] or ok['release_allowed'])
        with self.assertRaises(ValueError):
            replay(False, **args)

    def test_system_queue_survives_private_destroy(self):
        replay = self.hal().replay_wls_retry
        teardown = ('free_holder', 'destroy_private')
        queued = replay(('retry',) + teardown)
        self.assertEqual(queued['system_work'], 'queued')
        self.assertTrue(replay(('retry',) + teardown + ('dispatch',))['blocked'])
        self.assertTrue(replay(('retry', 'dispatch') + teardown + ('use_holder',))['blocked'])
        for start in (('retry', 'stop'), ('stop', 'retry')):
            row = replay(start + ('cancel_sync',) + teardown)
            self.assertEqual(row['system_work'], 'drained')
            self.assertFalse(row['drain_verified'] or row['release_allowed'])
        for order in (('cancel_sync',), ('destroy_private',), ('stop', 'cancel_sync', 'dispatch')):
            with self.assertRaises(ValueError):
                replay(order)

    def test_platform_add_before_attribute_creation(self):
        hal = self.hal()
        path = '/devices/platform/soc/a600000.ssusb'
        args = dict(devpath=path, present_at_add=False, bound=True, present_at_bind=True)
        before, after = hal.replay_usb_platform('mode', **args)
        self.assertTrue(before['matched'])
        self.assertEqual((before['mode'], after['mode']), (None, 0o660))
        self.assertFalse(after['access_verified'] or after['release_allowed'])
        self.assertEqual(hal.replay_usb_platform('mode', **dict(args, bound=False, present_at_bind=False)),
                         (before,))
        row = hal.replay_usb_uevent('mode', action='change', subsystem='usb', devpath=path+'/1-1:1.0',
                                    exists=True, chown_ok=True, chmod_ok=True)
        self.assertFalse(row['matched'])
        with self.assertRaises(ValueError):
            hal.replay_usb_platform('mode', **dict(args, bound=False))

    def test_trap_object_identity_and_inheritance(self):
        replay = self.hal().replay_trap_objects
        args = dict(primary=11, alternate=12, registration=11, tag=0xffff0100, target=42, cleared=12)
        for selector in (0, 1, 2, 3, 255):
            row = replay(ssr=0, vector_ssr=0, inherited=selector, **args)
            self.assertEqual(row['slot'], 42)
            self.assertEqual(row['initial_slot'], {0: 0xfe537a35, 1: 0xfe0013bc, 2: 0xfe0013bc}.get(selector))
            row = replay(ssr=1 << 19, vector_ssr=0, inherited=selector, **args)
            self.assertEqual(row['fallback_if_flag_set'], 3)
            row = replay(ssr=0, vector_ssr=1 << 19, inherited=selector, **args)
            self.assertEqual((row['slot'], row['initial_slot']), (42, 0xfe537a35))
            self.assertFalse(row['vector_verified'] or row['cleanup_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(ssr=0, vector_ssr=0, inherited=256, **args)

    def test_lpm_port_index_and_worker_reread(self):
        records = bytearray(113)
        records[0] = 2
        records[1:9] = bytes((32, 0, 0, 0, 1, 1, 0, 0))
        records[57:65] = bytes((89, 0, 0, 0, 2, 1, 7, 0))
        replay = self.hal().replay_lpm_scan
        self.assertEqual(replay(bytes(records), port=0, configured=7)['scan']['selected'][:2], (0, 32))
        for port in (1, 2, 3):
            row = replay(bytes(records), port=port, configured=7)
            self.assertEqual((row['launch_status'], row['scan']), (515, None))
        row = replay(bytes(records), port=0, configured=7, worker_ordinal=1)
        self.assertEqual(row['scan']['selected'][:2], (7, 89))
        self.assertTrue(row['argument_changed'])
        self.assertFalse(row['binding_verified'] or row['release_allowed'])

    def test_vooc_ready_flag_is_not_a_lock(self):
        replay = self.hal().replay_vooc_registration
        row = replay((('begin', 1), ('begin', 2), ('publish', 2), ('begin', 3)))
        self.assertEqual((row['overlap'], row['pending'], row['skipped']), (True, 1, 1))
        self.assertFalse(row['mutex_verified'] or row['release_allowed'])
        row = replay((('begin', 1), ('fail', 1), ('begin', 2), ('publish', 2)))
        self.assertTrue(row['ready'])
        self.assertFalse(row['overlap'])
        with self.assertRaises(ValueError):
            replay((('publish', 1),))

    def test_glink_trap39_does_not_confirm_cleanup(self):
        replay = self.hal().replay_glink_trap39
        results = (0, 0, 253, 0, 0, 0)
        for flag, target, context, index, reason in (
                (False, True, True, 0, 2), (True, False, True, 0, 3), (True, True, False, 0, 1),
                (True, True, True, 9, 4), (True, True, True, 8, None)):
            row = replay(results, (0,), flag=flag, target=target, context=context, index=index)
            self.assertEqual(row['trap']['fallback_reason'], reason)
            self.assertEqual((row['posted'], row['delivered']), ((1,), (0,)))
            self.assertFalse(row['channel_free_called'] or row['trap']['cleanup_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(results, (), flag=True, target=True, context=True, index=1)

    def test_trap2_group_and_slot_checks(self):
        replay = self.hal().replay_qdi_trap2
        for handle, expected in ((3, 'indirect_call'), (4, 'indirect_call'), (5, 'caller_group'),
                                 (0x10005, 'indirect_call'), (0x10006, 'slot_limit'),
                                 (0x20001, 'group_limit'), (0x1000003, 'caller_group')):
            row = replay(handle, enabled=True, registered=True, caller_group=1, group_limit=1,
                         slot_limit=5, occupied=True)
            self.assertEqual(row['stage'], expected)
            self.assertFalse(row['trap_provider_verified'] or row['release_allowed'])
        for enable, registered, stage in ((False, True, 'disabled'), (True, False, 'unknown_target'),
                                           (True, True, 'empty')):
            self.assertEqual(replay(3, enabled=enable, registered=registered, caller_group=0,
                                    group_limit=0, slot_limit=4, occupied=False)['stage'], stage)

    def test_usb_alias_and_partial_permission_changes(self):
        replay = self.hal().replay_usb_uevent
        path = '/devices/platform/soc/a600000.ssusb'
        args = dict(action='add', subsystem='platform', devpath=path, exists=True, chown_ok=True, chmod_ok=True)
        for action in ('add', 'bind', 'change', 'online'):
            row = replay('mode', **dict(args, action=action))
            self.assertEqual((row['path'], row['mode']), ('/sys' + path + '/mode', 0o660))
            self.assertFalse(row['access_verified'] or row['release_allowed'])
        for changes in (dict(action='remove'), dict(action='unbind'), dict(subsystem='usb'),
                        dict(devpath=path + '/dwc3')):
            self.assertFalse(replay('mode', **dict(args, **changes))['matched'])
        for exists, owner, mode in ((False, True, True), (True, False, True), (True, True, False)):
            row = replay('dynamic_disable', **dict(args, exists=exists, chown_ok=owner, chmod_ok=mode))
            self.assertEqual(row['ownership_changed'], exists and owner)
            self.assertEqual(row['mode'], 0o220 if exists and mode else None)
        with self.assertRaises(ValueError):
            replay('unbind', **args)

    def test_wireless_holder_freed_before_queue_destroy(self):
        replay = self.hal().replay_wls_cache
        steps = ('free_holder', 'clear_pointer', 'destroy_queue')
        self.assertTrue(replay(('load', 'invoke') + steps)['invoked'])
        for i in range(1, 4):
            row = replay(('load',) + steps[:i] + ('invoke',))
            self.assertTrue(row['blocked'])
            self.assertEqual(row['stale_field'], i == 1)
            self.assertFalse(row['invoked'] or row['drain_verified'] or row['release_allowed'])
        self.assertTrue(replay(('free_holder', 'load'))['blocked'])
        with self.assertRaises(ValueError):
            replay(('destroy_queue',))

    def test_pmic_ordinal_and_secondary_record(self):
        hal = self.hal()
        records = bytearray(113)
        records[0] = 2
        records[49:57] = bytes((50, 1, 2, 3, 4, 2, 6, 7))
        records[57:65] = bytes((89, 5, 6, 7, 8, 1, 7, 0))
        records[89:97] = bytes((71, 0, 0, 0, 0, 1, 11, 0))
        def replay(index, ok=True):
            return hal.replay_pmic_ordinal(bytes(records), index, configured=3, copy_ok=ok)
        self.assertEqual(replay(0)['selected'], (6, 50, 1, 2, 3, 4))
        self.assertTrue(replay(0)['plausible_base'])
        self.assertEqual(replay(1)['selected'], (7, 89, 5, 6, 7, 8))
        self.assertFalse(replay(1)['plausible_base'] or replay(1)['vooc_binding_verified'])
        self.assertIsNone(hal.replay_device7_record(bytes(records))['model'])
        self.assertEqual((replay(2)['status'], replay(0, False)['status']), (512, 515))
        for model in (32, 41, 50, 71, 76, 89):
            records[49] = model
            self.assertEqual(replay(0)['selected'][1], model)

    def test_vooc_republication_window(self):
        replay = self.hal().replay_vooc_publication
        for phase, visible, sid, partial in (('detached', False, 6, False), ('table', True, 6, True),
                                             ('selector', True, 7, True), ('active', True, 7, False)):
            row = replay(6, 7, phase=phase)
            self.assertEqual((row['table_visible'], row['selector'], row['partial']), (visible, sid, partial))
            self.assertFalse(row['synchronized'] or row['release_allowed'])
        self.assertTrue(replay(7, 7, phase='table')['partial'])

    def test_glink_partial_close_all_delivery_subsets(self):
        replay = self.hal().replay_glink_partial_close
        for count in range(7):
            results = tuple(253 if i == count else 0 for i in range(6))
            for mask in range(1 << count):
                delivered = tuple(i for i in range(count) if mask & (1 << i))
                row = replay(results, delivered)
                self.assertIsNone(row['failed_post_free'])
                self.assertEqual(row['delivered'], delivered)
                self.assertEqual(row['error_trap'], 39 if mask else None)
                self.assertEqual(row['free_calls'], () if mask else tuple(range(count)))
                self.assertEqual(row['channel_free_called'], not mask)
                self.assertFalse(row['drain_verified'] or row['release_allowed'])
            if count < 6:
                self.assertEqual(replay(results, (), submission_failed=True)['failed_post_free'], count)
        with self.assertRaises(ValueError):
            replay((0, 253, 0, 0, 0, 0), (1,))

    def test_ic_registry_release_windows(self):
        replay = self.hal().replay_ic_registry
        release = ('release_children', 'unlink', 'free')
        self.assertTrue(replay(('find', 'invoke') + release)['invoked'])
        for i in range(4):
            row = replay(release[:i] + ('find',) + release[i:] + (('invoke',) if i < 2 else ()))
            self.assertEqual(row['cached'], i < 2)
            self.assertTrue(row['blocked'])
            self.assertFalse(row['invoked'] or row['lifetime_verified'] or row['release_allowed'])
        self.assertTrue(replay(('release_children', 'find', 'invoke'))['blocked'])
        with self.assertRaises(ValueError):
            replay(('free',))

    def test_qdi_slot3_initial_method(self):
        replay = self.hal().replay_qdi_client3
        for populated, replaced, method in ((False, False, None), (True, False, 'b9_df5c'),
                                             (True, True, 'b15_5d0c')):
            row = replay(published=True, limit=4, populated=populated, replaced=replaced)
            self.assertEqual(row['method_entry'], method)
            self.assertFalse(row['trap_provider_verified'] or row['release_allowed'])

    def test_vooc_scan_rejects_secondary_sid(self):
        replay = self.hal().replay_vooc_scan7
        records = bytearray(113)
        records[0] = 1
        records[57:65] = bytes((89, 0, 0, 0, 1, 1, 7, 0))
        row = replay(bytes(records), 0, 0, shifted=False, prior_high=0)
        self.assertEqual([w[0] for w in row['writes']], [7, 7])
        self.assertFalse(row['binding_verified'])
        records[49:57] = bytes((50, 0, 0, 0, 1, 2, 6, 7))
        self.assertFalse(replay(bytes(records), 0, 0, shifted=False, prior_high=0)['called'])

    def test_vooc_selector_and_source_changes(self):
        replay = self.hal().replay_vooc_observation
        stable = ((7, 1, 42),)*15
        for i in range(15):
            for tag in ((6, 1, 42), (7, 2, 42), (7, 1, 41), stable[0]):
                sources = stable[:i] + (tag,) + stable[i+1:]
                row = replay(0, ((0, 0),)*13, sources=sources)
                self.assertTrue(row['matches'])
                self.assertEqual(row['same_source'], sources == stable)
                self.assertFalse(row['generation_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(0, ((0, 0),)*13, sources=stable[1:])

    def test_qdi_client3_publication_windows(self):
        replay = self.hal().replay_qdi_client3
        for published, limit, populated, replaced, stage in (
                (False, 0, False, False, 'trap2'), (True, 2, False, False, 'out_of_range'),
                (True, 4, False, False, 'empty'), (True, 4, True, False, 'initial_method'),
                (True, 4, True, True, 'b15_5d0c')):
            row = replay(published=published, limit=limit, populated=populated, replaced=replaced)
            self.assertEqual(row['stage'], stage)
            self.assertFalse(row['trap_provider_verified'] or row['thread_verified'])
        with self.assertRaises(ValueError):
            replay(published=True, limit=4, populated=False, replaced=True)

    def test_outer_ic_reloads_object_and_glink_retains_notification(self):
        hal = self.hal()
        for selector in (1, 129):
            row = hal.replay_p9415_lookup(('lookup', 'replace_owner'), selector=selector)
            self.assertTrue(row['blocked'])
            self.assertFalse(row['invoked'] or row['synchronization_verified'])
        for actions in ((), ('notify',)):
            row = hal.replay_glink_reuse(('allocate', 'capture') + actions + ('cleanup_return', 'free'))
            self.assertEqual(row['retired_pending'], not actions)

    def test_usb_controller_rules_do_not_grant_unbind(self):
        replay = self.hal().replay_usb_rule
        for attr, owner, mode in (('mode', 'system', 0o660), ('dynamic_disable', 'root', 0o220)):
            row = replay(attr, uid_name=owner, usb_group=False, applied=True)
            self.assertEqual((row['owner'], row['mode'], row['dac_write']), (owner, mode, True))
            self.assertFalse(row['access_verified'] or row['release_allowed'])
            self.assertTrue(replay(attr, uid_name='shell', usb_group=True, applied=True)['dac_write'])
            self.assertFalse(replay(attr, uid_name='shell', usb_group=False, applied=True)['dac_write'])
            self.assertIsNone(replay(attr, uid_name=owner, usb_group=True, applied=False)['dac_write'])
        self.assertIsNone(replay('unbind', uid_name='root', usb_group=True, applied=True)['dac_write'])

    def test_input_feedback_markers_force_review(self):
        from input_markers import check_input_markers
        check_input_markers(b'ibus\0shuntmicroohms', 'separate identifiers')
        for marker in (b'ibusshuntmicroohms', b'usb-in-ocp_readback', b'ibus-shunt-microohms', b'usbin_overcurrent_latched', b'vbus_efuse_readback', b'usb_in_trip_status',
                       b'ibus_shunt_resistance_uohm', b'vbus_sense_resistor_uohm', b'usb_input_gain_ppm',
                       b'usbin_ocp_feedback', b'ibus_trip_readback', b'usb_input_efuse_status',
                       b'usb_in_ocp_latched', b'usbin_rsense_microohms', b'vbus_trip_gpio_status',
                       b'usbin_ocp_irq_status', b'ibus_ocp_latch_count', b'vbus_shunt_resistance_uohm',
                       b'usb_in_ocp_irq_status', b'usbin_efuse_trip', b'vbus_sense_resistor_microohms',
                       b'usbin_efuse_irq', b'vbus_ocp_latch_count', b'usb_in_shunt_cal_uohm',
                       b'usbin_ocp_trip_count', b'usb_in_efuse_status', b'ibus_shunt_calibration_uohm',
                       b'vbus_ocp_irq_status', b'usb_in_ocp_count', b'usbin_shunt_resistance_uohm',
                       b'usb_input_ocp_irq', b'vbus_fault_latched', b'ibus_shunt_gain_ppm',
                       b'usbin_ocp_latch_status', b'ibus_fault_counter', b'usb_in_rsense_uohm',
                       b'ibus_trip_counter', b'vbus_ocp_event_count', b'usbin_shunt_calibration_ppm',
                       b'usbin_ocp_readback', b'ibus_sense_resistor_uohm', b'vbus_ocp_asserted',
                       b'ibus_gain_calibration_ppm', b'usbin_shunt_resistor_uohm', b'vbus_trip_readback',
                       b'usb_in_ocp_readback', b'vbus_efuse_fault_status', b'ibus_rsense_microohms',
                       b'vbus_shunt_uohms', b'ibus_sense_calibration', b'usb_in_rsense_microohm'):
            with self.assertRaises(ValueError):
                check_input_markers(marker, 'synthetic', monitor_block=True)

    def test_unbind_runtime_dac_classes(self):
        replay = self.hal().replay_unbind_path
        for owner, mode, group, invoked in ((1000, 0o020, True, False), (0, 0o020, True, True),
                                             (0, 0o002, True, False), (0, 0o002, False, True),
                                             (1000, 0o200, False, True), (1000, 0, False, False)):
            row = replay((), fsuid=1000, parent_search=(True,)*5, file_allow=True,
                         owner=owner, mode=mode, in_group=group)
            self.assertEqual(row['unbind_invoked'], invoked)
            self.assertFalse(row['access_verified'] or row['release_allowed'])

    def test_vooc_registered_slot_and_masked_status(self):
        replay = self.hal().replay_vooc_slot
        base = dict(shifted=False, device=7, sid=3, prior_high=0xa5)
        for model in (50, 71, 89):
            row = replay(255, 3, model=model, **base)
            self.assertEqual(row['writes'], ((3, 0x2991, 0xa7, 0), (3, 0x2992, 255, 0)))
            self.assertFalse(row['readback_verified'] or row['hardware_verified'])
        for model, detached in [(32, False), (41, False), (89, True), (0, False)]:
            row = replay(255, 3, model=model, detached=detached, **base)
            self.assertFalse(row['called'] or row['writes'])
        for read, high in [(8, 0), (0, 8)]:
            row = replay(0, 0, model=50, read_status=read, high_status=high, **base)
            self.assertEqual(len(row['writes']), 1 if read else 2)
            self.assertTrue(row['masked_failure'])
            self.assertEqual((row['first_status'], row['status'], row['wrapper_result']), (8, 0, 0))
        row = replay(0, 0, model=50, low_status=9, **base)
        self.assertEqual((row['status'], row['wrapper_result']), (9, 512))
        with self.assertRaises(ValueError):
            replay(0, 0, model=50, read_status=8, high_status=9, **base)

    def test_vooc_sequential_dump_cannot_confirm_write(self):
        replay = self.hal().replay_vooc_dump
        # A high byte from 0x201 and a low byte from 0x135 can mimic 0x235.
        reads = ((0, 0), (0, 0xfe), (0, 0x35)) + ((0, 0),) * 10
        row = replay(0x235, reads)
        self.assertTrue(row['matches'])
        self.assertFalse(row['generation_verified'] or row['atomic_snapshot'] or row['input_feedback'])
        self.assertFalse(replay(0x135, reads)['matches'])
        failed = replay(0x235, reads[:1] + ((1, 0xfe), (4, 0x35)) + reads[3:])
        self.assertEqual(failed['prefix_status'], 5)
        self.assertIsNone(failed['observed'])
        with self.assertRaises(ValueError):
            replay(1, reads[:-1])

    def test_glink_provision_stops_at_first_failure(self):
        replay = self.hal().replay_glink_provision
        for i in range(7):
            row = replay(tuple(253 if j == i else 0 for j in range(6)))
            self.assertEqual((row['queued'], row['attempted']), (i, min(i+1, 6)))
            self.assertTrue(row['flag_set'])
            self.assertEqual(row['complete'], i == 6)
            self.assertFalse(row['delivery_verified'] or row['release_allowed'])

    def test_glink_address_reuse_after_cleanup(self):
        replay = self.hal().replay_glink_reuse
        old = ('allocate', 'capture', 'cleanup_return', 'free')
        row = replay(old + ('allocate', 'notify'))
        self.assertEqual((row['generation'], row['rejected']), (2, 1))
        self.assertFalse(row['signaled'] or row['remote_generation_verified'])
        row = replay(('allocate', 'capture', 'reset', 'notify'))
        self.assertTrue(row['signaled'])
        self.assertFalse(replay(('allocate', 'capture', 'notify', 'reset'))['signaled'])
        with self.assertRaises(ValueError):
            replay(('allocate', 'free'))

    def test_qdi_handle_namespace_fallback(self):
        replay = self.hal().replay_qdi_handle
        for enabled, results, expected in [(True, (5, 6), 0x20005), (False, (5, 6), 6),
                                           (True, (-1, 6), 6), (True, (-1, -1), -1)]:
            row = replay(results, namespace=2, enabled=enabled)
            self.assertEqual(row['handle'], expected)
            self.assertEqual(row['published'], expected >= 0)
            self.assertFalse(row['thread_verified'])

    def test_p9415_lookup_before_exit_and_owner_expiry(self):
        replay = self.hal().replay_p9415_lookup
        self.assertTrue(replay(('exit', 'lookup'), selector=129)['blocked'])
        self.assertTrue(replay(('exit', 'lookup', 'invoke'), selector=1)['invoked'])
        row = replay(('lookup', 'exit', 'invoke'), selector=129)
        self.assertTrue(row['invoked'])
        row = replay(('lookup', 'exit', 'owner_free', 'invoke'), selector=129)
        self.assertTrue(row['blocked'])
        self.assertFalse(row['invoked'] or row['release_allowed'])

    def test_unbind_parent_search_and_initial_owner(self):
        replay = self.hal().replay_unbind_path
        for i in range(5):
            search = tuple(j != i for j in range(5))
            self.assertFalse(replay((), fsuid=0, parent_search=search, file_allow=True)['unbind_invoked'])
        for uid, override, allow, invoked in [(0, False, True, True), (0, False, False, False),
                                              (1000, False, True, False), (1000, True, True, True)]:
            row = replay((), fsuid=uid, parent_search=(True,)*5, file_allow=allow, dac_override=override)
            self.assertEqual(row['unbind_invoked'], invoked)
            self.assertFalse(row['access_verified'] or row['release_allowed'])

    def test_vooc_dispatch_missing_or_failed(self):
        replay = self.hal().replay_vooc_dispatch
        for index, result, status in [(11, 0, 514), (0, None, 513), (3, 19, 19)]:
            row = replay(255, 3, shifted=False, device=index, callback_result=result)
            self.assertEqual((row['status'], row['wrapper_result']), (status, 512))
            self.assertEqual(row['called'], index == 3)
        with self.assertRaises(ValueError):
            replay(256, 0, shifted=False, device=0, callback_result=0)

    def test_vooc_countdown_preserves_other_bits(self):
        replay = self.hal().replay_vooc_countdown
        for n in range(5, 0, -1):
            row = replay(n, 5, 0xa4)
            self.assertEqual((row['byte1'], row['byte2'], row['countdown']), (0xfd, 0xa7, n-1))
            self.assertFalse(row['transmitted'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(0, 0, 0)

    def test_glink_reset_preserves_separate_channel(self):
        replay = self.hal().replay_glink_reset
        for bit in (0, 1):
            row = replay(4096, 4376, before=3, after=bit, channel_bits=2)
            self.assertEqual((row['service_handle'], row['channel_handle']), (4208, 4408))
            self.assertEqual((row['service_bits'], row['channel_bits']), (bit, 2))
            self.assertEqual(row['recheck_possible'], bool(bit))
        with self.assertRaises(ValueError):
            replay(4096, 4176, before=1, after=0, channel_bits=0)

    def test_qdi_open_dispatch_bound_is_not_method_number(self):
        replay = self.hal().replay_qdi_open
        for client, limit, route in [(0, -1, 'trap2'), (3, 3, 'table_lookup'), (4, 3, 'trap2')]:
            row = replay(client, limit)
            self.assertEqual((row['method'], row['route']), (80, route))
            self.assertFalse(row['thread_verified'] or row['serialized_verified'])

    def test_p9415_non_irq_producers_after_record_destroy(self):
        replay = self.hal().replay_p9415_irqs
        start = ('register_event', 'register_connect', 'probe_publish', 'finish_connect',
                 'disable_connect', 'disable_event', 'destroy_record')
        for source, pending in [('ic_init', ('connect', 'event')), ('connect_check', ('connect',))]:
            row = replay(start + (source, 'release_remaining', 'owner_free'))
            self.assertTrue(row['record_destroyed'])
            self.assertEqual(row['pending_at_free'], pending)
            self.assertEqual(row['late_producers'], (source,))
            self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(start + ('destroy_record',))

    def test_vooc_remote_mirror_and_cache(self):
        hal = self.hal()
        for selector, expected in [(0, 49), (1, 768)]:
            tx = hal.replay_adsp_cool_down(1, 2500, selector, 'complete')
            self.assertEqual(tx['opcode'], expected)
            args = (expected, tx['property_id'], tx['packed_value'])
            row = hal.replay_vooc_setter(*args, present=False, cached=None)
            self.assertEqual(row['property_mirror'], args[2] if expected == 49 else None)
            self.assertIsNone(row['cached'])
            row = hal.replay_vooc_setter(*args, present=True, cached=0)
            self.assertEqual(row['changed'], expected == 49)
            self.assertFalse(row['hardware_verified'] or row['release_allowed'])
            self.assertFalse(hal.replay_vooc_setter(*args, present=True, cached=args[2])['changed'])
        with self.assertRaises(ValueError):
            hal.replay_vooc_setter(49, 74, 1, present=False, cached=None)

    def test_vooc_level_split_and_bounds(self):
        replay = self.hal().replay_vooc_level
        for level, result in [(0, 7), (1, 15), (2, 15), (11, 60), (12, 63), (13, 65), (25, 125), (26, 7)]:
            row = replay(level, level, lower=1, upper=25, fallback=7)
            self.assertEqual(row['candidate'], result)
        row = replay(1, (2599 << 16) | 12, lower=1, upper=25, fallback=7)
        self.assertTrue(row['changed_between_reads'])
        self.assertEqual(row['candidate'], 25)
        self.assertFalse(row['current_verified'])

    def test_vooc_soc_is_not_input_feedback(self):
        replay = self.hal().replay_vooc_soc
        for source, value in [('uninitialized', None), ('cache', 50), ('sample', 50)]:
            row = replay(source, value)
            self.assertEqual(row['scaled_soc'], 5000)
            self.assertEqual(row['fresh'], source == 'sample')
            self.assertEqual(row['read_error'], source == 'cache')
            self.assertFalse(row['input_feedback'] or row['release_allowed'])
        self.assertEqual(replay('sample', 101)['scaled_soc'], 10000)

    def test_wait_trap_retries_and_exception(self):
        replay = self.hal().replay_wait_trap
        self.assertTrue(replay(2, 0, mask=1, trap=42)['retry'])
        self.assertEqual(replay(2, 1, mask=1, trap=43)['bits'], 3)
        row = replay(0, 0, mask=1, trap=42, status=47)
        self.assertTrue(row['empty_result'])
        self.assertEqual(row['waiter_mask'], 0)
        self.assertFalse(row['release_allowed'])

    def test_qdi_per_handle_serialization(self):
        replay = self.hal().replay_diag_opens
        for serial, calls in [(True, 1), (False, 2)]:
            self.assertEqual(replay((4, 5), global_serialization=serial)['signal_calls'], calls)
        with self.assertRaises(ValueError):
            replay((4, 4), global_serialization=False)

    def test_busy_ldo_keeps_existing_work(self):
        trace = ('register_event', 'register_connect', 'queue_connect', 'connect_cancel_ldo',
                 'pending_ldo', 'connect_rearm_busy', 'disable_connect', 'disable_event',
                 'release_remaining', 'owner_free')
        self.assertEqual(self.hal().replay_p9415_irqs(trace)['pending_at_free'], ('ldo',))

    def test_adsp_packed_request_and_transport(self):
        replay = self.hal().replay_adsp_cool_down
        for selector, prop, offset in [(0, 28, 624), (1, 74, 272), (2, 28, 624)]:
            for outcome, rc in [('offline', 0), ('timeout', -110), ('write_error', None),
                                ('remote_error', -61), ('complete', 0)]:
                row = replay(0x1ff, 0x12345, selector, outcome)
                self.assertEqual((row['property_id'], row['opcode_offset']), (prop, offset))
                self.assertEqual(row['packed_value'], 0x234500ff)
                self.assertEqual(row['attempted'], outcome != 'offline')
                self.assertEqual(row['transport_result'], rc)
                self.assertEqual(row['wrapper_result'], 0)
                self.assertFalse(row['hardware_feedback'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(1, 2, True, 'complete')

    def test_diag_outer_serialization_only_constrains_producers(self):
        replay = self.hal().replay_diag_server
        with self.assertRaises(ValueError):
            replay(('sample', 'sample'), serialized=True)
        row = replay(('sample', 'publish', 'clear_signal', 'op265', 'reset_latch'), serialized=True)
        self.assertEqual(row['coalesced'], 1)

    def test_retained_close_signal_and_explicit_clear(self):
        replay = self.hal().replay_close_window
        self.assertTrue(replay(1, 1, owner_match=True)['rechecked'])
        self.assertFalse(replay(2, 1, owner_match=True, intervening_clear=True)['missed_wake_candidate'])
        with self.assertRaises(ValueError):
            replay(1, 0, owner_match=True, intervening_clear=True)

    def test_connect_sync_cancel_does_not_drain_rearm(self):
        replay = self.hal().replay_p9415_irqs
        prefix = ('register_event', 'register_connect', 'pending_ldo', 'queue_connect',
                  'connect_cancel_ldo', 'disable_connect', 'disable_event', 'release_remaining')
        self.assertEqual(replay(prefix + ('owner_free',))['pending_at_free'], ('connect_resuming',))
        row = replay(prefix + ('connect_rearm_ldo', 'owner_free'))
        self.assertEqual(row['pending_at_free'], ('ldo',))
        self.assertEqual(row['post_free_work'], ('connect',))
        with self.assertRaises(ValueError):
            replay(prefix + ('connect_cancel_ldo',))

    def test_peer_read_cursor_published_at_batch_end(self):
        replay = self.hal().replay_smem_peer
        partial = replay(48, 40, 8, 16, 8)
        self.assertEqual((partial['local_cursor'], partial['published_cursor'], partial['tx_available']),
                         (0, 40, 8))
        done = replay(48, 40, 8, 16, 16)
        self.assertEqual((done['published_cursor'], done['tx_available']), (8, 24))
        self.assertFalse(done['delivery_verified'] or done['release_allowed'])
        for args in [(48, 40, 8, 16, 24), (48, 40, 8, 32, 0), (48, 0, 4, 8, 0)]:
            with self.assertRaises(ValueError):
                replay(*args)

    def test_close_notification_before_wait(self):
        replay = self.hal().replay_close_window
        self.assertTrue(replay(1, 1, owner_match=True, intervening_clear=True)['missed_wake_candidate'])
        done = replay(2, 1, owner_match=True, intervening_clear=False, before_clear=1)
        self.assertTrue(done['rechecked'])
        self.assertEqual(done['remaining'], 0)
        self.assertFalse(done['missed_wake_candidate'] or done['release_allowed'])
        self.assertTrue(replay(1, 1, owner_match=False, intervening_clear=False)['owner_fault'])
        with self.assertRaises(ValueError):
            replay(2, 1, owner_match=True, intervening_clear=True, before_clear=1)

    def test_diag_concurrent_bit7(self):
        replay = self.hal().replay_diag_server
        row = replay(('sample', 'sample', 'publish', 'publish', 'bit7_clear', 'process'))
        self.assertEqual((row['signal_calls'], row['handled']), (2, 1))
        row = replay(('op265', 'clear_signal', 'op265', 'reset_latch', 'process'))
        self.assertEqual(row['coalesced'], 1)
        self.assertFalse(row['signal_pending'] or row['join_verified'])
        row = replay(('sample', 'op265', 'clear_signal', 'publish', 'reset_latch', 'process'))
        self.assertTrue(row['signal_pending'] and not row['latched'])
        again = replay(('sample', 'op265', 'clear_signal', 'publish', 'reset_latch', 'process',
                        'clear_signal', 'op265'))
        self.assertEqual(again['signal_calls'], 3)
        with self.assertRaises(ValueError):
            replay(('publish',))

    def test_unbind_access_conditions(self):
        for owner, override, policy, expected in [(False, False, True, False), (False, True, True, True),
                                                  (True, False, False, False), (True, True, False, False)]:
            row = self.hal().replay_platform_unbind((), attribute_created=True, driver_match=True,
                                                    owner_match=owner, dac_override=override,
                                                    policy_allows=policy)
            self.assertEqual(row['unbind_invoked'], expected)
            self.assertFalse(row['access_verified'] or row['release_allowed'])

    def test_p9415_work_at_owner_release(self):
        replay = self.hal().replay_p9415_irqs
        start = ('register_event', 'register_connect', 'queue_connect', 'pending_check',
                 'disable_connect', 'disable_event', 'release_remaining', 'connect_queue_ldo')
        self.assertFalse(replay(start)['owner_freed'])
        row = replay(start + ('owner_free',))
        self.assertEqual(row['pending_at_free'], ('check', 'ldo'))
        self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(start + ('owner_free', 'finish_ldo'))
        self.assertEqual(replay(start + ('finish_check', 'finish_ldo', 'owner_free'))['pending_at_free'], ())

    def test_close_batch_wake_rechecks_count(self):
        replay = self.hal().replay_close_batch
        trace = (('open', 1), ('open', 2), ('stop', 0), ('move', 1), ('move', 2),
                 ('wait', 0), ('state_1', 2), ('wake', 0))
        self.assertEqual(replay(trace)['close_count'], 1)
        with self.assertRaises(ValueError):
            replay(trace + (('drain', 0),))
        with self.assertRaises(ValueError):
            replay(trace + (('state_1', 2),))
        done = replay(trace + (('wait', 0), ('state_1', 1), ('wake', 0), ('drain', 0)))
        self.assertEqual(done['wake_count'], 2)
        self.assertTrue(done['notification_walk'])
        self.assertFalse(done['release_allowed'])

    def test_close_missing_owner_preserves_unresolved_count(self):
        replay = self.hal().replay_close_batch
        trace = (('open', 1), ('stop', 0), ('move', 1), ('missing_owner', 1))
        self.assertTrue(replay(trace)['owner_error'])
        self.assertEqual(replay(trace)['close_count'], 1)
        with self.assertRaises(ValueError):
            replay(trace + (('state_1', 1),))
        self.assertTrue(replay((('stop', 0), ('drain', 0)))['notification_walk'])

    def test_smem_publication_survives_mailbox_failure(self):
        replay = self.hal().replay_smem_ack
        for status in (-105, 0, 19):
            row = replay(64, 56, status, client_completion=True)
            self.assertEqual(row['published_cursor'], 0)
            self.assertEqual(row['mailbox_accepted'], status >= 0)
            self.assertEqual(row['local_status'], 0)
            self.assertTrue(row['client_slot_clear'])
            self.assertFalse(row['peer_receipt_verified'])
        self.assertFalse(replay(64, 8, 3, client_completion=False)['client_slot_clear'])
        for cursor in (-1, 7, 64):
            with self.assertRaises(ValueError):
                replay(64, cursor, 0, client_completion=True)

    def test_diag_latch_clears_before_processing(self):
        hal = self.hal()
        self.assertEqual(hal.replay_diag_commit(8, 8, 16)['operation'], 265)
        trace = ('op265', 'op265', 'bit7_clear', 'op265', 'process')
        row = hal.replay_diag_server(trace)
        self.assertEqual((row['signal_calls'], row['coalesced'], row['handled']), (2, 1, 1))
        self.assertTrue(row['latched'])
        self.assertFalse(row['join_verified'])
        self.assertEqual(hal.replay_diag_server(trace + ('bit7_clear', 'process'))['handled'], 2)
        with self.assertRaises(ValueError):
            hal.replay_diag_server(('op265', 'process'))

    def test_p9415_post_irq_work_can_schedule_more_work(self):
        replay = self.hal().replay_p9415_irqs
        trace = ('register_event', 'register_connect', 'pending_check', 'queue_connect',
                 'disable_connect', 'disable_event', 'release_remaining',
                 'connect_queue_ldo', 'check_requeue')
        row = replay(trace)
        self.assertEqual(row['outstanding_work'], ('check', 'ldo'))
        self.assertEqual(row['post_free_work'], ('connect', 'check'))
        self.assertFalse(row['object_lifetime_verified'])
        self.assertFalse(replay(trace + ('finish_ldo', 'finish_check'))['outstanding_work'])
        with self.assertRaises(ValueError):
            replay(trace + ('connect_queue_ldo',))

    def test_platform_unbind_requires_attribute_and_driver_match(self):
        replay = self.hal().replay_platform_unbind
        for created, match in ((False, True), (True, False), (False, False)):
            self.assertFalse(replay((), owner_match=True, policy_allows=True, attribute_created=created, driver_match=match)['unbind_invoked'])
        row = replay(('enter',), owner_match=True, policy_allows=True, attribute_created=True, driver_match=True)
        self.assertTrue(row['producer_exposed'] and row['active'])
        self.assertFalse(row['access_verified'] or row['release_allowed'])
        cleared = replay(('rpmsg_remove', 'destroy_begin', 'clear_slot'),
                         owner_match=True, policy_allows=True, attribute_created=True, driver_match=True)
        self.assertFalse(cleared['producer_exposed'])

    def test_glink_duplicate_close_after_mailbox_error(self):
        replay = self.hal().replay_endpoint_close
        row = replay(['close_mailbox_error', 'close'])
        self.assertTrue(row['mailbox_error_unchecked'] and row['duplicate_warning'])
        self.assertEqual(row['ack_attempts'], 1)
        self.assertFalse(row['peer_receipt_verified'] or row['remote_mapped'])
        self.assertFalse(replay(['close', 'close_mailbox_error'])['mailbox_error_unchecked'])

    def test_glink_event_drain_distinguishes_pending_and_recycled(self):
        replay = self.hal().replay_glink_redelivery
        first = (('receive', 1), ('notify', 1))
        stop = (('stop', 0), ('cleanup', 0), ('drain_events', 0))
        self.assertEqual(replay(first + stop)['shutdown_frees'], (1,))
        consumed = replay(first + (('consume', 1),) + stop)
        self.assertEqual(consumed['shutdown_frees'], ())
        suppressed = replay((('receive', 1), ('stop', 0), ('notify', 1)) + stop[1:])
        self.assertEqual(suppressed['recycled'], (1,))
        self.assertFalse(suppressed['shutdown_frees'] or suppressed['pending_events'])
        with self.assertRaises(ValueError):
            replay(first + (('stop', 0), ('drain_events', 0)))

    def test_p9415_irq_release_order_and_residual_work(self):
        replay = self.hal().replay_p9415_irqs
        probe = ('register_event', 'register_connect')
        trace = probe + ('queue_connect', 'disable_connect', 'queue_event',
                         'disable_event', 'release_remaining')
        row = replay(trace)
        self.assertEqual(row['free_irq_calls'], ('connect', 'event'))
        self.assertEqual(row['outstanding_work'], ('connect', 'event'))
        self.assertEqual(replay(trace + ('finish_connect',))['outstanding_work'], ('event',))
        self.assertEqual(replay(('register_event', 'release_remaining'))['free_irq_calls'], ('event',))
        for bad in (('disable_event',), ('disable_connect', 'queue_connect'),
                    ('disable_connect', 'release_remaining')):
            with self.assertRaises(ValueError):
                replay(probe + bad)

    def test_tcpci_diag_threshold_cannot_join(self):
        replay = self.hal().replay_diag_commit
        self.assertEqual(replay(15, 16, 32)['counter'], 31)
        self.assertEqual(replay(16, 16, 32)['operation'], 265)
        self.assertEqual(replay(17, 16, 32)['counter'], 0)
        row = replay(0xfffffff8, 16, 32)
        self.assertTrue(row['wrapped'])
        self.assertIsNone(row['operation'])
        self.assertFalse(row['join_verified'])
        with self.assertRaises(ValueError):
            replay(0, 65536, 0)

    def test_native_callback_blocks_slot_clear_until_return(self):
        replay = self.hal().replay_usb_producer
        trace = ('enter', 'rpmsg_remove', 'destroy_begin')
        self.assertTrue(replay(trace)['lock_contended'])
        with self.assertRaises(ValueError):
            replay(trace + ('clear_slot',))
        for done in ('return', 'error_return'):
            row = replay(trace + (done, 'clear_slot', 'unregister_return', 'module_platform_remove'))
            self.assertTrue(row['slot_cleared'])
            self.assertFalse(row['producer_exposed'] or row['queued_frames_drained'])
        with self.assertRaises(ValueError):
            replay(('rpmsg_remove', 'module_platform_remove'))
        self.assertTrue(replay(('rpmsg_remove', 'enter', 'direct_platform_remove'))['producer_exposed'])

    def test_sc8547_block_short_read_and_error_aliases(self):
        replay = self.hal().replay_sc8547_block
        for result, data, value in ((-5, b'', 255), (9, bytes([8])*9, 0), (0, b'', 0)):
            row = replay(result, data)
            full = replay(10, bytes(9) + bytes([value]))
            self.assertEqual(row['cached'], full['cached'])
            self.assertTrue(full['complete'])
            self.assertFalse(row['complete'] or full['input_protection_verified'])
        with self.assertRaises(ValueError):
            replay(9, bytes(10))

    def test_sc8547_failed_read_hides_flag_in_shadow(self):
        replay = self.hal().replay_sc8547_flag
        self.assertTrue(replay(0x88)['mask_set'])
        failed = replay(-5)
        self.assertEqual(failed['cached'], replay(0)['cached'])
        self.assertFalse(failed['read_ok'] or failed['input_protection_verified'])
        self.assertFalse(replay(8)['release_allowed'])
        with self.assertRaises(ValueError):
            replay(256)

    def test_glink_shutdown_recycles_event_without_delivery(self):
        replay = self.hal().replay_glink_redelivery
        trace = (('receive', 1), ('stop', 0), ('notify', 1))
        row = replay(trace)
        self.assertEqual(row['phase'], 'suppressed')
        self.assertEqual(row['recycled'], (1,))
        self.assertEqual(row['queued'], ())
        self.assertEqual(replay(trace + (('cleanup', 0),))['phase'], 'cleanup_return_attempted')
        with self.assertRaises(ValueError):
            replay(trace + (('reuse', 1),))

    def test_glink_late_return_after_pointer_redelivery(self):
        replay = self.hal().replay_glink_redelivery
        trace = (('receive', 1), ('notify', 1), ('reuse', 1), ('receive', 2), ('notify', 2))
        self.assertFalse(replay(trace + (('reuse', 2),))['displaced'])
        row = replay(trace + (('reuse', 1),))
        self.assertEqual(row['displaced'], ((1, 2),))
        self.assertFalse(row['release_allowed'])

    def test_p9415_explicit_destroy_excludes_record_from_release_walk(self):
        replay = self.hal().replay_p9415_release
        self.assertTrue(replay(('release_remaining',))['release_callback'])
        for site in ('probe_error_match', 'remove_match'):
            row = replay((site, 'release_remaining'))
            self.assertFalse(row['registered'] or row['release_callback'] or row['work_drain_verified'])
            with self.assertRaises(ValueError):
                replay((site, 'release_remaining', site))

    def test_tcpci_record_handle_is_not_a_join(self):
        replay = self.hal().replay_tcpci_creation
        row = replay(0, record_allocated=True)
        self.assertEqual((row['status'], row['record_offset'], row['record_handle']), (0, 20, 0))
        self.assertFalse(row['join_target_verified'])
        self.assertIsNone(replay(41, record_allocated=False)['record_handle'])
        failed = replay(-7, record_allocated=True)
        self.assertEqual(failed['status'], -1)
        self.assertIsNone(failed['record_handle'])

    def test_usb_drain_gate_and_pending_shortcut(self):
        replay = self.hal().replay_usb_rx_queue
        trace = (('link', 1), ('drain_begin', 0))
        self.assertEqual(replay(trace + (('kick', 1),))['drain_rejection'], 1)
        trace += (('chained_kick', 1), ('enqueue', 2))
        row = replay(trace)
        self.assertEqual(row['coalesced'], 1)
        self.assertIsNone(row['drain_rejection'])
        with self.assertRaises(ValueError):
            replay(trace + (('drain_end', 0),))

    def test_usb_linked_frame_crosses_destroy(self):
        replay = self.hal().replay_usb_rx_queue
        trace = (('link', 7), ('drain_begin', 0), ('drain_end', 0))
        for suffix in ((), (('destroy_return', 0),)):
            row = replay(trace + suffix + (('kick', 7),))
            self.assertEqual(row['late_submission'], 7)
            self.assertEqual(row['linked'], (7,))
            self.assertFalse(row['pending'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay((('enqueue', 1), ('dispatch', 1), ('drain_begin', 0), ('drain_end', 0)))

    def test_glink_id_wrap_skips_live_and_can_alias_old_ack(self):
        replay = self.hal().replay_glink_ids
        prefix = (('open', 10), ('open', 20), ('close', 20), ('ack', 20), ('open', 30))
        row = replay(3, prefix)
        self.assertEqual(row['assignments'], ((10, 1), (20, 2), (30, 2)))
        self.assertEqual(replay(3, prefix[:-1] + (('ack', 20),))['ignored'], (20,))
        self.assertEqual(replay(3, prefix + (('ack', 20),))['state_errors'], ((20, 30),))
        with self.assertRaises(ValueError):
            replay(3, prefix + (('ack', 20), ('close', 30)))
        row = replay(3, prefix + (('close', 30), ('ack', 20)))
        self.assertEqual(row['aliases'], ((20, 30),))
        self.assertEqual(row['live'], ((1, 10),))
        self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(3, prefix + (('open', 40),))

    def test_glink_same_pointer_retry_cannot_restore_missing_link(self):
        replay = self.hal().replay_dc_server
        trace = (('post', 1), ('receive', 1), ('reuse_lower_miss', 1), ('retry_return', 1))
        for close in ('close', 'service_cleanup'):
            row = replay(trace + ((close, 0), ('state_1', 0)))
            self.assertEqual(row['retry_misses'], (1,))
            self.assertEqual(row['return_calls'], (1,))
            self.assertEqual(row['unresolved_returns'], (1,))
            self.assertFalse(row['free_calls'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(trace[:2] + (('retry_return', 1),))

    def test_wireless_remove_does_not_imply_system_work_drain(self):
        replay = self.hal().replay_rx_work
        trace = (('queue', 'event'), ('start', 'event'), ('queue', 'ldo'),
                 ('disable_irqs', 'receiver'), ('devres_destroy_ok', 'receiver'),
                 ('unsubscribe_rcu', 'wireless'), ('destroy_done', 'state'))
        row = replay(trace)
        self.assertTrue(row['devres_removed'] and row['subscriber_grace_period'])
        self.assertEqual(row['running'], ('event',))
        self.assertEqual(row['pending'], ('ldo',))
        self.assertFalse(row['work_drain_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay((trace[4],))

    def test_thread_wait_paths_do_not_confirm_tcpci_exit(self):
        wait = self.hal().replay_thread_wait
        self.assertFalse(wait('type4', -1, 0)['attempted'])
        for path in ('type4', 'list_state2'):
            row = wait(path, 9, 30)
            self.assertTrue(row['attempted'] and row['cleanup_continues'])
            self.assertFalse(row['output_stored'] or row['tcpci_join_verified'])
        self.assertEqual(wait('wrapper', 9, 30)['wrapper_status'], 0)
        self.assertFalse(wait('wrapper', 9, 30)['output_stored'])
        self.assertTrue(wait('global', 9, 0)['output_stored'])
        self.assertFalse(wait('global', 9, 0)['tcpci_join_verified'])

    def test_usb_kick_after_tail_and_merged_notifications(self):
        replay = self.hal().replay_usb_rx_queue
        trace = (('enqueue', 1), ('dispatch', 1), ('link', 2), ('finish', 1))
        self.assertEqual(replay(trace)['awaiting_kick'], (2,))
        with self.assertRaises(ValueError):
            replay(trace + (('dispatch', 2),))
        trace += (('kick', 2), ('enqueue', 3), ('dispatch', 2), ('finish', 2),
                  ('dispatch', 3), ('finish', 3))
        row = replay(trace)
        self.assertEqual(row['callbacks'], ((1, 1), (2, 2), (2, 3)))
        self.assertEqual(row['coalesced'], 1)
        self.assertFalse(row['pending'])

    def test_usb_requeue_can_run_empty_after_same_pass_consumption(self):
        replay = self.hal().replay_usb_rx_queue
        trace = (('enqueue', 1), ('enqueue', 2), ('dispatch', 1), ('link', 3),
                 ('finish', 1), ('dispatch', 2), ('finish', 2), ('dispatch', 3), ('finish', 3))
        row = replay(trace + (('kick', 3), ('empty_pass', 0)))
        self.assertEqual(row['callbacks'], ((1, 1), (1, 2), (1, 3)))
        self.assertEqual(row['empty_passes'], 1)
        self.assertFalse(row['pending'] or row['generation_verified'])
        with self.assertRaises(ValueError):
            replay(trace + (('empty_pass', 0),))

    def test_qbg_partial_binding_keeps_prior_scale_untrusted(self):
        replay = self.hal().replay_qbg_binding
        for model in (76, 89):
            self.assertIsNone(replay((model,))['scale_word'])
            row = replay((50, None, model))
            self.assertEqual((row['scale_word'], row['written_by']), (41522, 50))
            self.assertFalse(row['scale_initialized'] or row['input_shunt_verified'])
        self.assertEqual(replay((50, None, 71))['scale_word'], 34601)
        with self.assertRaises(ValueError):
            replay((True,))

    def test_glink_peer_command_requires_channel_and_current_state(self):
        ack = self.hal().replay_glink_ack
        word = (7 << 16) | 11
        self.assertTrue(ack(word, 7, 4)['abort_candidate'])
        for args in ((word, 8, 4), (word, 7, 1), (word - 8, 7, 4)):
            self.assertFalse(ack(*args)['abort_candidate'])
        self.assertFalse(ack(word, 7, 4)['drain_verified'])
        with self.assertRaises(ValueError):
            ack(word + (1 << 32), 7, 4)

    def test_glink_lower_miss_and_equal_length_rollback(self):
        hal = self.hal()
        posts = (('post', 1), ('post', 2))
        server = hal.replay_dc_server(posts + (('receive', 1), ('reuse_lower_miss', 1)))
        client = hal.replay_glink_client(posts + (('event_1', 1), ('reuse_begin', 1),
                                                  ('reuse_failed', 1)))
        self.assertEqual(server['linked'], ())
        self.assertEqual(server['unresolved_returns'], client['posted'])
        self.assertEqual(server['posted_unaccounted'], client['free_calls'])
        self.assertEqual(client['rollbacks'], ((1, 2),))
        self.assertFalse(server['release_allowed'] or client['release_allowed'])

    def test_wireless_private_destroy_leaves_system_work(self):
        replay = self.hal().replay_rx_work
        trace = (('queue', 'state'), ('queue', 'update'), ('start', 'update'),
                 ('queue', 'update'), ('queue', 'ldo'), ('sync_done', 'ldo'),
                 ('queue', 'ldo'), ('sync_done', 'state'), ('destroy_done', 'state'))
        row = replay(trace)
        self.assertEqual(row['pending'], ('ldo', 'update'))
        self.assertEqual(row['running'], ('update',))
        self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(trace + (('queue', 'state'),))

    def test_wireless_nonblocking_cancel_preserves_running_callback(self):
        replay = self.hal().replay_rx_work
        trace = (('queue', 'flag_clear'), ('start', 'flag_clear'), ('cancel', 'flag_clear'),
                 ('queue', 'flag_clear'))
        self.assertEqual(replay(trace)['running'], ('flag_clear',))
        self.assertEqual(replay(trace + (('finish', 'flag_clear'),))['pending'], ('flag_clear',))

    def test_usb_tail_snapshot_and_late_fifo_reply(self):
        hal = self.hal()
        replay = hal.replay_usb_rx_queue
        trace = (('enqueue', 1), ('enqueue', 2), ('dispatch', 1))
        with self.assertRaises(ValueError):
            replay(trace + (('dispatch', 2),))
        trace += (('finish', 1), ('dispatch', 2), ('enqueue', 3))
        self.assertEqual(replay(trace)['linked'], (2, 3))
        row = replay(trace + (('finish', 2), ('dispatch', 3), ('finish', 3)))
        self.assertEqual(row['callbacks'], ((1, 1), (1, 2), (2, 3)))
        self.assertFalse(row['generation_verified'])
        packet = struct.pack('<6I', 32778, 1, 50, 27, 42, 0)
        source = row['callbacks'][0][1]
        waits = hal.replay_usb_debug_waits((0,) * 76, ('send', 'timeout', 'send', (source, packet)))
        self.assertEqual(waits['wakes'], ((2, 1, 42, False),))

    def test_tcpci_exit_trap_is_not_join(self):
        replay = self.hal().replay_tcpci_worker
        trace = ('publish', 'init_ok', 'positive_poll', 'exit_signal', 'exit_call')
        with self.assertRaises(ValueError):
            replay(trace + ('exit_trap',))
        trace += ('thread_service', 'exit_trap')
        self.assertEqual(replay(trace + ('reset',))['reset_phase'], 'exit_trap')
        row = replay(trace + ('exit_returned', 'reset'))
        self.assertEqual(row['reset_phase'], 'self_loop')
        self.assertFalse(row['joined_verified'] or row['flag'] or row['release_allowed'])

    def test_usb_late_reply_crosses_completion_reset(self):
        replay = self.hal().replay_usb_debug_waits
        cache = (0,) * 76
        packet = struct.pack('<6I', 32778, 1, 50, 27, 42, 0)
        trace = ('send', 'timeout')
        early = replay(cache, trace + ((1, packet), 'send'))
        self.assertTrue(early['pending'])
        self.assertEqual(early['cache'][27], 42)
        late = replay(cache, trace + ('send', (1, packet)))
        self.assertEqual(late['wakes'], ((2, 1, 42, False),))
        self.assertEqual(late['late_updates'], (1,))
        current = replay(cache, trace + ('send', (2, packet)))
        self.assertEqual(current['cache'], late['cache'])
        self.assertFalse(current['fresh_verified'] or late['release_allowed'])
        ack = struct.pack('<6I', 32778, 1, 51, 27, 99, 0)
        self.assertEqual(replay(cache, ('send', (0, ack)))['wakes'], ((1, 0, 0, False),))
        for invalid in (('send', 'send'), ('send', (2, packet)), ('timeout',)):
            with self.assertRaises(ValueError):
                replay(cache, invalid)

    def test_tcpci_flag_is_not_worker_exit(self):
        replay = self.hal().replay_tcpci_worker
        row = replay(('init_failed', 'publish'))
        self.assertEqual((row['flag'], row['phase']), (True, 'returned'))
        prefix = ('publish', 'init_ok', 'positive_poll')
        for events, phase in [(('reset', 'exit_signal', 'exit_call'), 'waiting'),
                              (('exit_signal', 'reset', 'exit_call'), 'cleanup'),
                              (('exit_signal', 'exit_call', 'reset'), 'exit_called')]:
            row = replay(prefix + events)
            self.assertEqual(row['reset_phase'], phase)
            self.assertFalse(row['flag'] or row['joined_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(('init_failed', 'exit_signal'))

    def test_rx_entry_slots_are_distinct_from_handle_and_exit(self):
        dispatch = self.hal().replay_rx_dispatch
        for index, name in enumerate(('epp', 'epp_plus', 'fast'), 2):
            row = dispatch(True, 1, index, 5)
            self.assertEqual(row['current_reader'], name)
            self.assertFalse(row['lifetime_verified'] or row['release_allowed'])
            self.assertEqual(dispatch(True, index, index, 5)['slot'], index * 24 + 16)
            self.assertEqual(dispatch(True, index, 1, index)['slot'], index * 24 + 8)
            self.assertIsNone(dispatch(False, 1, index, 5)['slot'])
        with self.assertRaises(ValueError):
            dispatch(True, 1, 12, 3)

    def test_tcpci_posts_on_both_sides_of_reset(self):
        replay = self.hal().replay_tcpci_cleanup
        trace = ('acquire', 'cleanup', 'poll', 'post', 'poll')
        self.assertTrue(replay(trace)['reset_pending'])
        before = replay(trace + ('post', 'reset'))
        after = replay(trace + ('reset', 'post'))
        self.assertEqual((before['tokens'], after['tokens']), (1, 2))
        self.assertFalse(after['release_allowed'] or after['consumption_verified'])
        with self.assertRaises(ValueError):
            replay(trace + ('reset', 'reset'))

    def test_glink_close_routes(self):
        close = self.hal().replay_glink_close
        for local in range(6):
            for peer in range(5):
                for transport in (1, 2):
                    row = close(local, peer, transport)
                    if local not in (2, 3):
                        self.assertIsNone(row['dispatch'])
                    elif peer != 3 and transport == 2:
                        self.assertEqual(row['dispatch'], 'transport_20')
                    else:
                        self.assertEqual(row['dispatch'], 'callback_24')
                    self.assertFalse(row['abort_verified'] or row['release_allowed'])

    def test_glink_client_ownership_on_disconnect(self):
        replay = self.hal().replay_glink_client
        trace = tuple(('post', i) for i in range(6)) + (('event_8', 3),)
        row = replay(trace + (('disconnect', 0),))
        self.assertEqual(row['free_calls'], (3, 0, 1, 2, 4, 5))
        self.assertTrue(row['channel_free_called'])
        row = replay(trace + (('event_1', 2), ('disconnect', 0)))
        self.assertEqual((row['free_calls'], row['delivered']), ((3,), (2,)))
        self.assertTrue(row['error_path'])
        self.assertFalse(row['channel_free_called'] or row['release_allowed'])
        for tail in ((('event_8', 3),), (('event_1', 2), ('event_8', 2)),
                     (('disconnect', 0), ('event_8', 4))):
            with self.assertRaises(ValueError):
                replay(trace + tail)

    def test_usb_debug_cache_shared_completion(self):
        replay = self.hal().replay_usb_debug_reply
        cache = tuple(range(76))

        def reply(opcode, index, status=0):
            return b''.join(word.to_bytes(4, 'little')
                            for word in (32778, 1, opcode, index, 99, status))

        for index in range(76):
            row = replay(cache, reply(50, index))
            self.assertEqual(row['formatted_word'], 99 if index == 27 else 27)
            self.assertTrue(row['completed'])
            self.assertFalse(row['fresh_verified'] or row['release_allowed'])
        ack = replay(cache, reply(51, 27))
        self.assertTrue(ack['completed'])
        self.assertIsNone(ack['updated'])
        self.assertEqual(ack['cache'], cache)
        failed = replay(cache, reply(50, 27, 1))
        self.assertTrue(failed['error'] and failed['completed'])
        self.assertEqual(failed['cache'], cache)
        for packet in (reply(50, 76), reply(50, 27)[:-1], reply(51, 27) + bytes(4)):
            self.assertFalse(replay(cache, packet)['completed'])
            self.assertTrue(replay(cache, packet, prior_error=True)['completed'])
        with self.assertRaises(ValueError):
            replay(cache, reply(52, 27))

    def test_rx_first_stale_access(self):
        replay = self.hal().replay_rx_override
        prefix = ('publish', 'lookup', 'unlock')
        gap = ('remove', 'grace_free', 'publish')
        self.assertEqual(replay(prefix + gap + ('validate', 'consume'))['first_stale'], 'validate')
        self.assertEqual(replay(prefix + ('validate',) + gap + ('consume',))['first_stale'], 'consume')

    def test_rx_override_replacement_after_validation(self):
        replay = self.hal().replay_rx_override
        trace = ('publish', 'lookup', 'unlock', 'validate', 'remove')
        self.assertFalse(replay(trace + ('consume', 'grace_free'))['stale_reader'])
        row = replay(trace + ('grace_free', 'publish', 'consume'))
        self.assertTrue(row['stale_reader'])
        self.assertFalse(row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(trace + ('validate',))

    def test_glink_state_four_releases_records_before_envelopes(self):
        replay = self.hal().replay_dc_server
        trace = (('post', 4), ('post', 5), ('post', 6), ('receive', 6),
                 ('close', 0), ('detach_state_4', 0))
        self.assertEqual(replay(trace)['detached'], (4, 5))
        for event in (('abort_release', 4), ('state_1', 0), ('receive', 4), ('event_8', 6)):
            with self.assertRaises(ValueError):
                replay(trace + (event,))
        trace += (('event_8', 4),)
        row = replay(trace)
        self.assertEqual(row['free_calls'], (4,))
        self.assertEqual(row['detached'], (4, 5))
        with self.assertRaises(ValueError):
            replay(trace + (('event_8', 5),))
        trace += (('abort_release', 4), ('event_8', 5), ('abort_release', 5), ('state_1', 0))
        row = replay(trace)
        self.assertEqual(row['abort_releases'], (4, 5))
        self.assertEqual(row['free_calls'], (4, 5, 6))
        self.assertEqual(row['posted_unaccounted'], ())
        self.assertFalse(row['client_buffers_verified'] or row['release_allowed'])

    def test_debug_byte_cannot_confirm_trip_clear(self):
        replay = self.hal().replay_debug_read
        self.assertEqual(replay(0, 0)['returned'], replay(512, None)['returned'])
        row = replay(512, 255)
        self.assertEqual(row['returned'], 255)
        self.assertFalse(row['status_forwarded'] or row['hardware_trip_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(0, 256)

    def test_tcpci_signal_snapshot(self):
        hal = self.hal()
        for status in (0, 47):
            row = hal.replay_tcpci_writer(0x125760, 1500, wait_status=status)
            self.assertEqual((row['wait_status'], row['signal_status']), (status, 0))
            self.assertFalse(row['consumed_verified'])
        row = hal.replay_tcpci_wake(6, 3)
        self.assertEqual((row['dispatch'], row['pending']), ('request', 5))
        self.assertTrue(row['coalesced'])
        self.assertFalse(row['token_post_verified'])
        self.assertEqual(hal.replay_tcpci_wake(3)['dispatch'], 'exit')
        self.assertEqual(hal.replay_tcpci_wake(2, 2)['pending'], 0)
        for invalid in (True, 0, -1, 32768):
            with self.assertRaises(ValueError):
                hal.replay_tcpci_wake(invalid)

    def test_rx_override_grace_and_replacement(self):
        replay = self.hal().replay_rx_override
        trace = ('publish', 'lookup', 'remove')
        with self.assertRaises(ValueError):
            replay(trace + ('grace_free',))
        self.assertFalse(replay(trace + ('unlock', 'consume', 'grace_free'))['stale_reader'])
        trace += ('unlock', 'grace_free')
        self.assertIsNone(replay(trace + ('validation_failed',))['active'])
        row = replay(trace + ('publish', 'consume'))
        self.assertEqual(row['active'], 2)
        self.assertTrue(row['stale_reader'])
        self.assertFalse(row['release_allowed'])

    def test_transport_drain_needs_separate_record_evidence(self):
        replay = self.hal().replay_dc_server
        trace = (('post', 1), ('post', 2), ('receive', 2), ('close', 0),
                 ('state_1', 0), ('transport_drain', 0))
        row = replay(trace)
        self.assertEqual(row['drained_envelopes'], (1,))
        self.assertEqual(row['posted_unaccounted'], (1,))
        self.assertEqual(row['free_calls'], (2,))
        trace += (('event_8', 1),)
        self.assertEqual(replay(trace)['free_calls'], (2, 1))
        for event in (('event_8', 1), ('transport_drain', 0), ('receive', 1)):
            with self.assertRaises(ValueError):
                replay(trace + (event,))

    def test_tcpci_writer_quantization_and_signal_error(self):
        hal = self.hal()
        for value in (0, 49, 50, 1500, 6350, 6399, 6400, 65535):
            row = hal.replay_tcpci_writer(0x125760, value, target='lost')
            self.assertEqual(row['packet'], bytes((133, 1, (value // 50) & 127)))
            self.assertEqual(row['wrapped'], value >= 6400)
            self.assertEqual((row['signal_status'], row['writer_status']), (521, 0))
            self.assertFalse(row['consumed_verified'] or row['release_allowed'])
        skipped = hal.replay_tcpci_writer(0x125760, 3000, target='absent')
        self.assertIsNone(skipped['packet'])
        self.assertEqual(skipped['writer_status'], 0)
        for value in (True, -1, 65536):
            with self.assertRaises(ValueError):
                hal.replay_tcpci_writer(0x125760, value)

    def test_tcpci_table_request_and_conditional_consumption(self):
        hal = self.hal()
        for field in range(1024):
            row = hal.replay_tcpci_writer(0x1426d8, 0xfffffc00 | field)
            self.assertEqual(row['request'], field * 10)
            offset, size, byte = row['packet']
            self.assertEqual((offset, size), (133, 1))
            result = hal.replay_tcpci_133(offset=offset, payload=bytes([byte]), prior=55,
                                          model=76, handler_status=0)
            self.assertEqual(result['handler']['request'], ((field // 5) % 128) * 50)
            self.assertFalse(result['handler']['hardware_trip_verified'])

    def test_rx_override_precedence_and_invalid_fallback(self):
        replay = self.hal().replay_rx106
        for online in (False, True):
            row = replay(online=online, virtual_override=0, chip_override=200)
            self.assertEqual((row['source'], row['fallback']['value']), ('virtual_override', 0))
            self.assertIsNone(row['raw'])
        offline = replay(online=False, virtual_override='invalid', chip_override=200)
        self.assertEqual(offline['status'], -524)
        self.assertTrue(offline['fallback']['initialized_only'])
        chip = replay(online=True, virtual_override='invalid', chip_override=-3)
        self.assertEqual((chip['source'], chip['fallback']['value']), ('chip_override', -3))
        self.assertFalse(chip['fallback']['fresh'] or chip['runtime_binding_verified'])
        bus = replay(online=True, chip_override='invalid', transfer=(2, 2, bytes((1, 2))))
        self.assertEqual((bus['source'], bus['raw']), ('i2c', 513))
        for args in (dict(online=True), dict(online=False, transfer=(1,)),
                     dict(online=True, chip_override=10, transfer=(1,)), dict(online=True, chip_override=True)):
            with self.assertRaises(ValueError):
                replay(**args)

    def test_qdi_rx_channel_close_and_callback_order(self):
        replay = self.hal().replay_dc_server
        pending = (('post', 3), ('post', 1), ('receive', 3), ('close', 0))
        for result in (0, 249):
            before = replay(pending + (('close_return', result),))
            self.assertEqual((before['closing_count'], before['linked']), (1, (3,)))
            self.assertFalse(before['channel_released'])
            for order in ((('state_1', 0), ('close_return', result)),
                          (('close_return', result), ('state_1', 0))):
                row = replay(pending + order)
                self.assertEqual(row['closing_count'], 0)
                self.assertEqual(row['posted_unaccounted'], (1,))
                self.assertEqual(row['free_calls'], (3,))
                self.assertEqual(row['return_calls'], ())
                self.assertFalse(row['client_buffers_verified'] or row['release_allowed'])

    def test_qdi_final_cleanup_and_reuse(self):
        replay = self.hal().replay_dc_server
        trace = (('post_failed', 9), ('post', 2), ('receive', 2), ('reuse', 2),
                 ('post', 3), ('receive', 3), ('delivery_failed', 3),
                 ('receive', 2), ('post', 1), ('receive', 1), ('service_cleanup', 0))
        row = replay(trace)
        self.assertEqual(row['return_calls'], (2, 3, 2, 1))
        self.assertEqual(row['free_calls'], (9, 3, 2, 1))
        self.assertTrue(row['awaiting_close_return'])
        self.assertFalse(row['channel_released'] or row['client_buffers_verified'])
        for event in (('done', 3), ('post', 4), ('close', 0), ('receive', 2)):
            with self.assertRaises(ValueError):
                replay(trace + (event,))

    def test_tcpci_writable_window_projects_byte_133(self):
        replay = self.hal().replay_tcpci_133
        for offset in range(256):
            for size in (0, 1, 2, 31, 32):
                data = bytes(range(size))
                row = replay(offset=offset, payload=data, prior=255, model=71, handler_status=0)
                valid = 0 < size < 32 and offset + size <= 256
                hit = valid and offset <= 133 < offset + size
                self.assertEqual(row['bounds_error'], 0 if valid else 515)
                self.assertEqual(row['sets_bit_11'], hit)
                self.assertEqual(row['cached'], 133-offset if hit else 255)
                if hit:
                    self.assertEqual(row['handler']['request'], (133-offset)*50)
                else:
                    self.assertIsNone(row['handler'])
                self.assertFalse(row['generation_verified'] or row['release_allowed'])

    def test_computed_pmic_reader_never_targets_ocp_for_known_bindings(self):
        read = self.hal().replay_pmic_bit_reader
        for model in (32, 41, 46, 50, 71, 76, 89):
            for byte in (0, 1, 254, 255):
                row = read(model, status=0, byte=byte)
                self.assertEqual(row['address'], 0x1550 if model < 50 else 0x2b50)
                self.assertNotEqual(row['address'], 0x2753)
                self.assertEqual(row['bit'], byte & 1)
                self.assertFalse(row['hardware_trip_verified'] or row['release_allowed'])
            self.assertIsNone(read(model, status=512, byte=None)['bit'])
        with self.assertRaises(ValueError):
            read(0, status=0, byte=0)

    def test_ocp_read_precedes_masked_write_without_feedback(self):
        replay = self.hal().replay_ocp_rmw
        fail = replay(encoded=255, read_status=512, before=None, write_status=None)
        self.assertIsNone(fail['attempted_byte'])
        self.assertEqual(fail['status'], 512)
        for rc, status in ((0, 0), (0x100, 0), (1, 512), (0xffffffff, 512)):
            for old, encoded, merged in ((255, 0, 0x88), (0, 255, 0x77), (0x80, 0x43, 0xc3)):
                row = replay(encoded=encoded, read_status=0, before=old, write_status=rc)
                self.assertEqual((row['attempted_byte'], row['status']), (merged, status))
                self.assertFalse(row['post_write_verified'] or row['hardware_trip_verified']
                                 or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(encoded=0, read_status=512, before=None, write_status=0)

    def test_rx_106_requires_both_i2c_transfers(self):
        replay = self.hal().replay_p9415_iout
        for result in (-110, -1, 0, 1):
            for row in (replay(result), replay(2, result)):
                self.assertEqual(row['status'], result if result < 0 else -5)
                self.assertIsNone(row['raw'])
                self.assertTrue(row['fallback']['initialized_only'])
                self.assertFalse(row['fallback']['read_ok'] or row['release_allowed'])
        for raw in (0, 0x1234, 65535):
            row = replay(2, 2, raw.to_bytes(2, 'little'))
            self.assertEqual(row['fallback']['value'], raw)
            self.assertTrue(row['fallback']['read_ok'])
            self.assertFalse(row['runtime_binding_verified'] or row['fallback']['fresh'])
        for args in ((True,), (1, 2), (2, 2, b'a'), (2, 1, b'ab')):
            with self.assertRaises(ValueError):
                replay(*args)

    def test_failed_glink_open_does_not_start_or_drain_a_worker(self):
        replay = self.hal().replay_dc_worker
        events = (('start', 1), ('enqueue', 10), ('enqueue', 11), ('take', 1), ('open_failed', 2))
        row = replay(events)
        self.assertEqual(row['reset_without_free'], (11,))
        self.assertEqual(row['processing'], {1: 10})
        self.assertEqual(row['listener_removal_attempts'], (2,))
        self.assertFalse(row['producer_drain_verified'] or row['host_joined'] or row['release_allowed'])
        for action in ('start', 'take', 'exit', 'join'):
            with self.assertRaises(ValueError):
                replay(events + (('enqueue', 12), (action, 2)))
        done = replay(events + (('finish', 1), ('exit', 1), ('join', 1)))
        self.assertTrue(done['host_joined'])
        self.assertEqual(done['free_calls'], (10,))
        self.assertFalse(done['queue_reclamation_verified'])

    def test_vbus_ocp_cached_request_is_not_a_trip_readback(self):
        replay = self.hal().replay_vbus_ocp
        for model in (32, 41, 46, 50):
            row = replay(model=model, copied=None, handler_status=0)
            self.assertEqual(row['request'], 0)
            self.assertIsNone(row['write_candidate'])
            self.assertTrue(row['pending_clear_candidate'])
            self.assertFalse(row['copy_observed'] or row['hardware_trip_verified'])
        for model, method in ((71, 0xe1250), (76, 0xe1ae0), (89, 0xe1c60)):
            for byte, request in ((None, 0), (0, 0), (0x9e, 1500), (255, 6350)):
                row = replay(model=model, copied=byte, handler_status=513)
                self.assertEqual((row['request'], row['method']), (request, method))
                self.assertEqual(row['copy_observed'], byte is not None)
                self.assertEqual(row['write_candidate'], (0x2753, 0x77))
                self.assertFalse(row['pending_clear_candidate'] or row['hardware_trip_verified']
                                 or row['independent_protection_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(model=76, copied=256, handler_status=0)

    def test_usb_cleanup_gate_does_not_imply_lock_ownership(self):
        replay = self.hal().replay_usb_cleanup
        for status in (0, 514):
            row = replay(sid=13, bound=True, status=status)
            self.assertEqual(row['write_candidate'], (13, 0x2516, 255, 4))
            self.assertEqual(row['gate_passed'], status == 0)
            self.assertFalse(row['lock_reset_verified'] or row['teardown_excluded']
                             or row['hardware_write_verified'] or row['release_allowed'])
        for sid, bound in ((14, True), (0, False)):
            self.assertIsNone(replay(sid=sid, bound=bound, status=514)['write_candidate'])
        with self.assertRaises(ValueError):
            replay(sid=True, bound=True, status=0)

    def test_dal_borrow_can_outlive_slot_removal(self):
        replay = self.hal().replay_dal_borrows
        close = ('close', 0)
        borrows = (('get', 1), ('get', 2))
        pending = replay(borrows + (close,))
        self.assertEqual((pending['word'], pending['active']), (0x510001, (1, 2)))
        self.assertIsNone(pending['released_by'])
        for tail in ((close, ('put', 2), ('put', 1)), (('put', 1), ('put', 2), close)):
            row = replay(borrows + tail)
            self.assertEqual((row['word'], row['released_by']), (0, tail[-1]))
            self.assertFalse(row['attached'] or row['callbacks_drained'] or row['release_allowed'])
        for tail in ((close, close), (close, ('get', 3)), (('put', 1), ('put', 1)), (('get', 1),)):
            with self.assertRaises(ValueError):
                replay(borrows + tail)

    def test_rx_iout_failure_can_replace_fallback_with_zero(self):
        hal = self.hal()
        for status, written in ((-5, None), (-5, 800), (0, 0), (0, 800)):
            update = hal.replay_rx_update(status=status, written=written)
            self.assertEqual(update['field'], 6508)
            self.assertEqual(update['initialized_only'], written is None)
            self.assertEqual(update['read_ok'], status == 0)
            row = hal.replay_wireless_input('quiet', status=-110, output=99, fallback=update['value'])
            self.assertEqual(row['value'], written or 0)
            self.assertFalse(row['used_input_result'] or row['fresh'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            hal.replay_rx_update(status=0, written=True)

    def test_dc_restart_distinguishes_full_queue_and_unfreed_copies(self):
        events = (('start', 1),) + tuple(('enqueue', i) for i in range(33))
        events += (('take', 1), ('finish', 1), ('stop_branch', 1), ('exit_request', 1),
                   ('exit', 1), ('join', 1), ('start', 2))
        row = self.hal().replay_dc_worker(events)
        self.assertEqual(row['full_before_alloc'], (32,))
        self.assertEqual(row['free_calls'], (0,))
        self.assertEqual(row['reset_without_free'], tuple(range(1, 32)))
        self.assertFalse(row['queued'] or row['queue_reclamation_verified'] or row['release_allowed'])

    def test_qdi81_slot_removal_precedes_last_reference(self):
        replay = self.hal().replay_dal_close81
        args = dict(group_limit=2, slot_limit=7)
        for handle in (0x30000, 0x20008, 0x20007):
            row = replay(handle, word=None, **args)
            self.assertFalse(row['removed'] or row['calls_release'])
            self.assertEqual(row['status'], -1)
        for word, result, release in ((0x510000, 0, True), (0x510001, 0, False),
                                      (0x51ffff, 0, False), (0x51fffe, -1, False)):
            row = replay(0xab020007, word=word, **args)
            self.assertEqual((row['group'], row['slot']), (2, 7))
            self.assertTrue(row['removed'])
            self.assertEqual((row['status'], row['calls_release']), (result, release))
            self.assertFalse(row['remote_release_verified'] or row['release_allowed'])
        lost = replay(0x20007, word=0x510000, replacement=0x510001, **args)
        self.assertFalse(lost['calls_release'])
        for invalid in (True, -1, 0x20008, 1 << 32):
            with self.assertRaises(ValueError):
                replay(invalid, word=0x510000, **args)

    def test_glink_stop_branch_is_not_a_join(self):
        replay = self.hal().replay_dc_worker
        pending = (('start', 1), ('enqueue', 42), ('stop_branch', 1))
        self.assertEqual(replay(pending)['stopping'], (1,))
        requested = pending + (('exit_request', 1),)
        self.assertEqual(replay(requested)['exit_requested'], (1,))
        self.assertFalse(replay(requested)['host_joined'])
        with self.assertRaises(ValueError):
            replay(requested + (('join', 1),))
        exited = requested + (('exit', 1),)
        self.assertEqual(replay(exited)['awaiting_join'], (1,))
        self.assertFalse(replay(exited)['host_joined'])
        joined = exited + (('join', 1),)
        row = replay(joined)
        self.assertTrue(row['host_joined'])
        self.assertEqual(row['queued'], (42,))
        self.assertFalse(row['firmware_join_verified'] or row['release_allowed'])
        self.assertFalse(replay(joined + (('start', 2),))['host_joined'])
        for trace in (pending + (('join', 1),), pending + (('take', 1),), joined + (('join', 1),)):
            with self.assertRaises(ValueError):
                replay(trace)

    def test_wireless_state_fallback_has_no_freshness(self):
        replay = self.hal().replay_wireless_input
        for state in ('epp', 'epp_plus', 'quiet'):
            for status, source, value in ((0, 'getter', 450), (-110, 'field_6508', 900)):
                row = replay(state, status=status, output=450, fallback=900)
                self.assertEqual((row['function'], row['opcode'], row['property']), (237, 52, 3))
                self.assertEqual((row['source'], row['value']), (source, value))
                self.assertFalse(row['fresh'] or row['independent_protection_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay('unknown', status=0, output=450, fallback=900)

    def test_dc_worker_clears_combined_stop_before_dispatch(self):
        replay = self.hal().replay_dc_wake
        for observed in (1, 4, 5, 16, 17, 20, 21):
            for later in (0, 1, 4, 16, 17):
                row = replay(observed, arrived=later)
                self.assertEqual(row['remaining'], later & ~observed)
                self.assertEqual(row['dispatch'], observed == 1)
                self.assertEqual(row['stop_branch'], observed == 16)
                self.assertEqual(row['stop_cleared_without_exit'], observed in (17, 20, 21))
                self.assertFalse(row['join_verified'] or row['release_allowed'])
        for value in (True, 0, 2, -1, 1 << 32):
            with self.assertRaises(ValueError):
                replay(value)

    def test_dal_last_put_distinguishes_initial_and_final_tags(self):
        replay = self.hal().replay_dal_put
        for tag, after, result in ((0x51fffe, 0x51fffe, -1), (0x51ffff, 0x51ffff, 0),
                                   (0x510001, 0x510000, 0), (0x510000, 0, 1)):
            row = replay(tag)
            self.assertEqual((row['after'], row['result']), (after, result))
            self.assertEqual(row['release_slot'], 8 if result == 1 else None)
            self.assertFalse(row['remote_release_verified'] or row['release_allowed'])
        self.assertIsNone(replay(0x510000, replacement=0x510001)['release_slot'])
        self.assertEqual(replay(0x510001, replacement=0x510000)['release_slot'], 8)
        for tag in (True, 0, 0x520000, -1):
            with self.assertRaises(ValueError):
                replay(tag)

    def test_usb_lock_helper_can_hide_primitive_status(self):
        replay = self.hal().replay_usb_outer_lock
        events = (('bind', bytes(5) + bytes((76, 2))), ('unbind',),
                  ('bind', bytes(5) + bytes((89, 2))))
        for caller, slot in ((0x67b98, 116), (0x79ef0, 36)):
            for status in (0, 47):
                row = replay(events, (0, 0, 2), caller=caller, lock_result=status)
                self.assertEqual((row['slot'], row['lock_offset'], row['helper_status']), (slot, 208, 0))
                self.assertEqual(row['masked_error'], status == 47)
                self.assertEqual(row['acquired'], status == 0)
                self.assertEqual(row['ownership_unconfirmed'], status != 0)
                self.assertFalse(row['same_binding'] or row['teardown_excluded'] or row['release_allowed'])
        self.assertIsNone(replay(events, (0, 0, 0), caller=0x67158)['lock_offset'])
        with self.assertRaises(ValueError):
            replay(events, (0, 0, 0), caller=0x67158, lock_result=0)

    def test_cleanup_retires_all_seven_cached_aicl_sources(self):
        replay = self.hal().replay_aicl_binding
        for site in (0x1a1a04, 0x1b1f64, 0x1b552c, 0x1b9e6c, 0x1c3370, 0x1c5ce4, 0x1c889c):
            args = dict(config=2, secondary=True, captured=(4096, 1), current=(4096, 1))
            self.assertTrue(replay(site, **args)['same_binding'])
            for cleanup in (0x35e94, 0x55470):
                row = replay(site, cleanup=cleanup, **args)
                self.assertTrue(row['retired'])
                self.assertEqual(row['adjacent_clear_gap'], (12, 8, 4, None, 8, 4, 12)[row['source']])
                self.assertFalse(row['cache_clear_verified'] or row['same_binding'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(site, cleanup=True, **args)

    def test_aicl_trigger_cell_is_not_an_allocation_generation(self):
        replay = self.hal().replay_aicl_binding
        args = dict(config=0xa2, secondary=True, captured=(4096, 1), current=(4096, 1))
        for site in (0x1b514c, 0x1b552c, 0x1b8148, 0x1b9e6c):
            row = replay(site, **args)
            self.assertEqual((row['selector'], row['slot']), (1, 0))
            self.assertTrue(row['same_binding'])
            self.assertFalse(row['freshness_verified'] or row['release_allowed'])
        for site in (0x1a1a04, 0x1a1f24, 0x1a33fc, 0x1a48b4, 0x1b1f64, 0x1c3370, 0x1c5ce4, 0x1c889c):
            self.assertEqual(replay(site, **args)['slot'], 1)
        args.update(secondary=False, current=(4096, 2))
        row = replay(0x1a48b4, **args)
        self.assertEqual(row['slot'], 0)
        self.assertFalse(row['same_binding'])
        args.update(secondary=True, config=3)
        self.assertTrue(replay(0x1a48b4, **args)['skipped'])
        self.assertFalse(replay(0x1b1f64, **args)['skipped'])
        with self.assertRaises(ValueError):
            replay(0x1b8434, **args)

    def test_aicl_local_count_advances_only_after_copy(self):
        replay = self.hal().replay_aicl_transfer
        args = dict(selector=1, control=2, statuses=(0, 1), buffer=bytes((2, 3, 4)))
        for before, samples, expected in ((0, (), 0), (1, (9,), 0), (1, (3,), 0),
                                          (1, (0, 1), 3), (1, (1,), 3)):
            row = replay(**args, before=before, samples=samples)
            self.assertEqual(row['copied_bytes'], expected)
            self.assertEqual(row['decoded_words'], (100, 150, 200) if expected else None)
            self.assertFalse(row['freshness_verified'] or row['release_allowed'])
        self.assertTrue(row['bus']['unchanged_done'])

    def test_dc_dequeue_does_not_serialize_two_workers(self):
        replay = self.hal().replay_dc_worker
        events = (('start', 1), ('enqueue', 10), ('enqueue', 11), ('take', 1))
        serial = replay(events + (('finish', 1), ('take', 1)))
        self.assertFalse(serial['overlapping_handlers'])
        self.assertEqual(serial['processing'], {1: 11})
        restart = replay(events + (('start', 2), ('enqueue', 12), ('take', 2)))
        self.assertEqual(restart['discarded'], (11,))
        self.assertEqual(restart['processing'], {1: 10, 2: 12})
        self.assertTrue(restart['overlapping_handlers'])
        self.assertFalse(restart['serialization_verified'] or restart['release_allowed'])
        full = replay((('start', 1),) + tuple(('enqueue', i) for i in range(33)))
        self.assertEqual(full['discarded'], (32,))
        for invalid in (('take', 1), ('exit', 1), ('start', 1)):
            with self.assertRaises(ValueError):
                replay(events + (invalid,))

    def test_dal_registration_and_remote_release_are_independent(self):
        replay = self.hal().replay_adc_service
        args = dict(events=(('attach', 1), ('dispatch', 2), ('detach', 1)),
                    registration=0, service=4, remote=6, close=0)
        row = replay(**args)
        self.assertEqual(row['registration_status'], 0)
        self.assertFalse(row['release_observed'])
        self.assertIsNone(row['server_status'])
        self.assertTrue(row['free_called'])
        for refs, shutdown in ((1, -4), (2, None)):
            seen = replay(**args, release=(refs, shutdown, -5))
            self.assertEqual(seen['server_status'], 0)
            self.assertEqual(seen['method_results'], (shutdown, -5))
            self.assertFalse(seen['remote_release_verified'] or seen['host_drained'] or seen['release_allowed'])
        for invalid in ((0, None, 0), (1, None, 0), (2, 0, 0), (1, 0, False)):
            with self.assertRaises(ValueError):
                replay(**args, release=invalid)
        args.update(registration=-8, service=-1, remote=None, close=None)
        self.assertEqual(replay(**args)['registration_status'], -1)
        with self.assertRaises(ValueError):
            replay(**args, release=(1, 0, 0))

    def test_adc_proxy_free_does_not_drain_notifications(self):
        replay = self.hal().replay_adc_fallback
        for service in (-1, 0, 1):
            row = replay((), service=service)
            self.assertEqual(row['attach_status'], -1)
            self.assertFalse(row['published'] or row['free_called'])
        args = dict(service=1, allocated=True)
        failure = replay((), **args, remote=-7)
        self.assertEqual(failure['attach_status'], -7)
        self.assertTrue(failure['free_called'])
        self.assertFalse(failure['published'])
        events = (('attach', 1), ('dispatch', 9), ('detach', 1), ('return', 9))
        self.assertTrue(replay(events, **args, remote=0)['proxy_live'])
        for close in (0, -5):
            row = replay(events, **args, remote=0, close=close)
            self.assertEqual((row['inner_close'], row['outer_close']), (close, 0))
            self.assertTrue(row['free_called'])
            self.assertEqual(row['awaiting_cleanup'], 1)
            self.assertFalse(row['host_drained'] or row['release_allowed'])
            cleaned = replay(events + (('cleanup', 9),), **args, remote=0, close=close)
            self.assertTrue(cleaned['host_drained'])
            self.assertFalse(cleaned['firmware_drain_verified'] or cleaned['remote_release_verified'])
        for remote in (None, False, -1):
            with self.assertRaises(ValueError):
                replay((), **args, remote=remote, close=0)

    def test_aicl_partial_result_never_decodes_buffer_tail(self):
        replay = self.hal().replay_aicl_sequence
        for count in range(3):
            row = replay(1, control=0, statuses=(0, 1), result=bytes((8, 2, 0)), observed_length=count)
            self.assertEqual(row['local_words'], (400, 100, 0))
            self.assertIsNone(row['decoded_words'])
        for invalid in (-1, True, 4):
            with self.assertRaises(ValueError):
                replay(1, control=0, statuses=(1,), result=bytes(3), observed_length=invalid)

    def test_aicl_retrigger_and_late_result(self):
        replay = self.hal().replay_aicl_generations
        row = replay((('result', 0), ('done', 0), ('trigger', 1), ('read', 1),
                      ('clear', 1), ('done', 1), ('read', 1), ('result', 1), ('read', 1),
                      ('trigger', 2), ('read', 1), ('done', 2), ('result', 1), ('read', 2)))
        self.assertEqual([r['same_generation'] for r in row['reads']], [False, False, True, False, False])
        self.assertEqual(row['reads'][1]['result'], 0)
        self.assertFalse(row['freshness_verified'] or row['release_allowed'])
        for event in (('trigger', 2), ('result', 1), ('read', 0), ('done', True)):
            with self.assertRaises(ValueError):
                replay((event,))

    def test_dc_ack_retains_word_without_becoming_a_read(self):
        replay = self.hal().replay_dc_buffer
        rows = replay(((51, 1, None), (52, 8, 900), (53, 8, None),
                       (50, 2, 0), (51, 2, None)))['rows']
        self.assertIsNone(rows[0]['word16'])
        self.assertTrue(rows[1]['dc_read'])
        self.assertEqual((rows[2]['word16'], rows[2]['written_by']), (900, 1))
        self.assertTrue(rows[2]['stale_word'])
        self.assertFalse(rows[2]['dc_read'])
        self.assertEqual(rows[4]['word16'], 0)
        for record in ((52, 8, None), (53, 8, 0), (0x10034, 8, 1), (50, -1, 1)):
            with self.assertRaises(ValueError):
                replay((record,))

    def test_usb_wrapper_reloads_across_binding_changes(self):
        replay = self.hal().replay_usb_dispatch
        events = (('bind', bytes(5) + bytes((76, 2))), ('unbind',),
                  ('bind', bytes(5) + bytes((89, 2))))
        self.assertTrue(replay(events, (0, 0, 0))['same_binding'])
        self.assertIsNone(replay(events, (0, 1, 2))['pointers'][1])
        row = replay(events, (0, 0, 2))
        self.assertEqual(len(set(row['pointers'])), 1)
        self.assertFalse(row['same_binding'] or row['release_allowed'])
        self.assertFalse(replay(events[:1] + (('sdam_failed',),), (0, 0, 1))['same_binding'])
        for loads in ((0, 2, 1), (0, 0, 3), (0, 1)):
            with self.assertRaises(ValueError):
                replay(events, loads)

    def test_aicl_selector_does_not_establish_a_new_result(self):
        replay = self.hal().replay_aicl_sequence
        for selector in range(3):
            args = dict(selector=selector, control=0xff, result=bytes((1, 100, 255)))
            early = replay(**args, statuses=(1,))
            self.assertEqual(early['control_word'], 0xf8 | (1 << selector))
            self.assertFalse(early['observed_rise'] or early['reset_verified'])
            self.assertEqual(early['decoded_words'], (50, 5000, 12750))
            edge = replay(**args, statuses=(3, 2, 3))
            self.assertTrue(edge['observed_rise'])
            self.assertFalse(edge['freshness_verified'] or edge['release_allowed'])
            failed = replay(**args, statuses=(0, None, 1), result_status=512)
            self.assertFalse(failed['observed_rise'])
            self.assertIsNone(failed['decoded_words'])
            self.assertEqual(failed['local_words'], early['local_words'])
        for change in (dict(control=True), dict(selector=3), dict(statuses=(False,)),
                       dict(result=bytes(2)), dict(result_status=-1)):
            with self.assertRaises(ValueError):
                replay(**{**args, 'statuses': (1,), **change})

    def test_adc_last_status_can_hide_a_missing_child(self):
        attach = self.hal().replay_adc_attach_pass
        good = (0, True, None)
        self.assertTrue(attach((good,)*5)['complete'])
        for child in range(5):
            rows = [good]*5
            rows[child] = (-83, False, None)
            row = attach(tuple(rows))
            self.assertEqual(row['failed'], (child,))
            self.assertNotIn(child, row['enabled'])
            self.assertEqual(row['ready_store'], child != 4)
            self.assertEqual(row['final_status'], -83 if child == 4 else 0)
            self.assertFalse(row['complete'] or row['release_allowed'])
        row = attach((good,)*4 + ((-1, True, None),))
        self.assertEqual(row['final_status'], 0)
        self.assertNotIn(4, row['enabled'])
        self.assertIn(4, row['retained'])
        for slot in (36, 44, 60):
            row = attach((good, (0, True, slot)) + (good,)*3)
            self.assertEqual(row['stopped'], (1, slot))
            self.assertEqual(row['retained'], (0, 1))
            self.assertFalse(row['ready_store'] or row['callback_drain_verified'])
        for bad in ((good,)*4, ((False, True, None),)*5, ((0, False, 36),)*5):
            with self.assertRaises(ValueError):
                attach(bad)

    def test_adc_dispatch_return_precedes_parent_cleanup(self):
        replay = self.hal().replay_adc_retirement
        start = (('attach', 1), ('dispatch', 7), ('dispatch', 8), ('detach', 1))
        returned = start + (('return', 7), ('attach', 2), ('return', 8))
        state = replay(returned)
        self.assertEqual((state['in_flight'], state['awaiting_cleanup']), (0, 2))
        self.assertFalse(state['host_drained'])
        partial = returned + (('cleanup', 8),)
        self.assertFalse(replay(partial)['host_drained'])
        drained = replay(partial + (('cleanup', 7),))
        self.assertTrue(drained['host_drained'])
        self.assertFalse(drained['firmware_drain_verified'] or drained['release_allowed'])
        for bad in (start + (('cleanup', 7),), partial + (('cleanup', 8),)):
            with self.assertRaises(ValueError):
                replay(bad)

    def test_iwls_poll_timeout_and_error_can_both_continue(self):
        replay = self.hal().replay_iwls_poll
        timeout = replay(((0, 2),)*20)
        self.assertTrue(timeout['timeout_path'] and timeout['continues'])
        self.assertEqual(timeout['combined_status'], 0)
        failed = replay(((0, 0), (512, 3)))
        self.assertTrue(failed['observed_bit'] and failed['continues'])
        self.assertFalse(failed['clean_observation'])
        clean = replay(((0, 0),)*19 + ((0, 1),))
        self.assertTrue(clean['clean_observation'])
        for row in (timeout, failed, clean, replay(((0, 1),), trigger_status=1)):
            self.assertFalse(row['freshness_verified'] or row['release_allowed'])
        for bad in (((0, 0),), ((0, 1), (0, 0)), ((0, 0),)*21, ((False, 1),), ((0, 256),)):
            with self.assertRaises(ValueError):
                replay(bad)

    def test_iwls_direct_setter_and_equal_vote_use_different_state(self):
        replay = self.hal().replay_iwls_startup
        args = dict(published=800, node1=500, write_status=0, trigger_status=0,
                    read_status=0, raw=20, node1_after=750)
        row = replay(**args)
        self.assertEqual((row['write_argument'], row['trigger_argument'], row['result_argument']),
                         (0x2a52, 0x2c50, 0x2707))
        self.assertEqual((row['result_ma'], row['clamped_local'], row['node4_argument']),
                         (1000, 500, 750))
        self.assertEqual(row['repeated_vote']['published'], 800)
        self.assertEqual(row['repeated_vote']['callbacks'], 0)
        self.assertFalse(row['freshness_verified'] or row['independent_protection_verified']
                         or row['release_allowed'])
        for value in (0, 100):
            sample = replay(**{**args, 'raw': value})
            self.assertEqual(sample['result_ma'], value * 50)

    def test_iwls_failed_read_retains_log_zero_but_not_sample(self):
        replay = self.hal().replay_iwls_startup
        args = dict(published=100, node1=1500, write_status=1, trigger_status=2, node1_after=500)
        for status, raw, expected in ((512, None, 512), (0, 101, 514)):
            row = replay(**args, read_status=status, raw=raw)
            self.assertEqual(row['result_status'], expected)
            self.assertIsNone(row['result_ma'])
            self.assertEqual((row['log_value'], row['combined_status'], row['return_status']),
                             (0, expected | 3, 0))
        for status, raw in ((0, None), (1, 0), (False, 1), (0, True), (0, 256)):
            with self.assertRaises(ValueError):
                replay(**args, read_status=status, raw=raw)

    def test_child_directory_and_return_lock_are_independent(self):
        replay = self.hal().replay_adc_return
        events = (('attach', 1), ('dispatch', 9), ('detach', 1))
        for child in range(5):
            for notification, pc, action in (('request', 0x1b20c, 'recycle_request'),
                                             ('listener', 0x1b39c, 'continue_listeners')):
                for lock in ('held', 'live', 'removed', 'replaced'):
                    row = replay(events, child=child, notification=notification, list_state=lock)
                    self.assertEqual(row['table'], 0x259ae8 if child == 4 else 0x259a9c)
                    self.assertEqual(row['driver_callback'], 0x6001d09c if child == 4 else 0x6001c574)
                    self.assertEqual(row['reacquire_site'], pc)
                    self.assertEqual(row['after_lock'], action if lock == 'live' else None)
                    self.assertEqual(row['waiting'], lock == 'held')
                    self.assertEqual(row['stale_list'], lock in ('removed', 'replaced'))
                    self.assertFalse(row['safe_to_destroy'] or row['firmware_drain_verified']
                                     or row['release_allowed'] or row['live_binding_verified'])
        early = replay(events, child=1, notification='listener', list_state='live',
                       storage_live=False)
        self.assertFalse(early['stale_list'] or early['safe_to_destroy'])
        self.assertIsNone(early['after_lock'])
        for child, lock in ((True, 'live'), (-1, 'held'), (5, 'live'), (2, 'unknown')):
            with self.assertRaises(ValueError):
                replay(events, child=child, notification='request', list_state=lock)

    def test_iwls_masked_error_and_equal_vote_skip(self):
        vote = self.hal().replay_iwls_vote
        failed = vote(100, 750, write_status=512)
        self.assertEqual((failed['descriptor_argument'], failed['code']), (0x2a52, 15))
        self.assertEqual((failed['setter_status'], failed['callback_status']), (512, 0))
        self.assertEqual(failed['callbacks'], 1)
        repeated = vote(failed['published'], 750)
        self.assertEqual(repeated['callbacks'], 0)
        self.assertIsNone(repeated['code'])
        missing = vote(100, 750, bound=False)
        self.assertEqual((missing['setter_status'], missing['callback_status']), (514, 0))
        for row in (failed, repeated, missing):
            self.assertFalse(row['feedback_verified'] or row['independent_protection_verified']
                             or row['release_allowed'])

    def test_iwls_conversion_truncates_before_clamping(self):
        vote = self.hal().replay_iwls_vote
        for value, code in ((49, 0), (50, 1), (5500, 100), (12800, 0),
                            (0xffffffff, 0), (0xffffffce, 100)):
            row = vote(0, value, write_status=0)
            self.assertEqual(row['code'], code)
            self.assertFalse(row['feedback_verified'])
        for value, status in ((0, 0), (1, None), (True, 0), (1, True), (-1, 0)):
            with self.assertRaises(ValueError):
                vote(0, value, write_status=status)

    def test_boost_class_reads_unscaled_cell_and_rejects_late_limit(self):
        reply = self.hal().replay_dc_reply
        for index, expected in ((6, 1), (8, None)):
            row = reply((0,)*16, requested=6, generation=2, reply_generation=2,
                        packet=struct.pack('<6I', 32778, 1, 52, index, 1, 0))
            self.assertEqual(row['candidate'], expected)
            self.assertEqual(row['getter_value'], int(index == 6))
            self.assertTrue(row['completed'])
            self.assertFalse(row['release_allowed'])

    def test_second_adc_child_drop_does_not_wait_for_return(self):
        detach = self.hal().replay_physical_adc_detach
        args = dict(events=(('attach', 1), ('dispatch', 9), ('detach', 1)),
                    client_refs=1, device_refs=1, driver_active=True)
        row = detach(**args, driver_refs=1, table=0x259ae8)
        self.assertEqual(row['remaining_refs'], (0, 0, 0))
        self.assertEqual(row['driver_callback'], 0x6001d09c)
        self.assertEqual(row['in_flight'], 1)
        self.assertFalse(row['firmware_drain_verified'] or row['release_allowed'])
        self.assertIsNone(detach(**args, driver_refs=2, table=0x259ae8)['driver_callback'])
        with self.assertRaises(ValueError):
            detach(**args, driver_refs=1, table=0x259a4c)

    def test_wireless_getter_success_preserves_output_without_request(self):
        replay = self.hal().replay_wireless_icl
        for prior in (0, 1234, 0xffffffff):
            row = replay(236, argument=prior)
            self.assertEqual((row['output'], row['status']), (prior, 0))
            self.assertIsNone(row['opcode'])
            self.assertFalse(row['fresh'] or row['release_allowed'])
        for mode, expected in ((0, (53, 8)), (1, (768, 115)), (2, (53, 8))):
            row = replay(235, argument=500, mode=mode)
            self.assertEqual((row['opcode'], row['property']), expected)
            self.assertEqual(row['payload'], 500000)
            self.assertFalse(row['release_allowed'])
        for key, value in ((234, 0), (235, True), (236, -1)):
            with self.assertRaises(ValueError):
                replay(key, argument=value)

    def test_adc_rollback_slot_recompute_does_not_drain_dispatch(self):
        replay = self.hal().replay_adc_rollback
        events = (('attach', 1), ('dispatch', 8), ('detach', 1))
        for slots, slot, action in (((None, 4, 9), 1, 'retire'),
                                    ((3, None, 9), 1, 'claim_then_retire'),
                                    ((3, 5, 9), None, 'full')):
            row = replay(slots=slots, client=4, events=events, init_error=-1)
            self.assertEqual((row['slot'], row['slot_action']), (slot, action))
            self.assertEqual(row['remaining_refs'], (1, 1))
            self.assertEqual(row['callback']['in_flight'], 1)
            self.assertFalse(row['release_allowed'])
        row = replay(slots=(4, None, None), client=4, events=events+(('return', 8),),
                     init_error=-1, init_ref_released=True)
        self.assertEqual(row['methods'], [12, 4])
        self.assertIsNone(row['remaining_refs'])
        self.assertEqual(row['callback']['outcomes'][-1], 'discarded')
        self.assertFalse(row['callback']['firmware_drain_verified'])
        for invalid in ((), events[:-1]):
            with self.assertRaises(ValueError):
                replay(slots=(None,)*3, client=4, events=invalid, init_error=-1)

    def test_dc_shared_completion_can_return_another_property(self):
        hal = self.hal()
        cache = tuple(1000*i+999 for i in range(16))
        dc8 = hal.replay_dc8(platform=3, gate=0, stored=77, address=None, raw=0, status=0)
        packet = struct.pack('<6I', 32778, 1, 52, 8, dc8['reply_value'], dc8['reply_status'])
        for requested in (1, 3):
            row = hal.replay_dc_reply(cache, requested=requested, generation=2,
                                      packet=packet, reply_generation=1)
            self.assertTrue(row['completed'])
            self.assertEqual(row['cache'][8], 0)
            self.assertEqual(row['getter_value'], requested)
            self.assertIsNone(row['candidate'])
            self.assertFalse(row['freshness_verified'] or row['release_allowed'])

    def test_dc_reply_validation_and_late_completion(self):
        replay = self.hal().replay_dc_reply
        args = dict(cache=(7000,)*16, requested=3, generation=2)
        packet = struct.pack('<6I', 32778, 1, 52, 3, 12345, 0)
        for generation, expected in ((1, None), (2, 12)):
            row = replay(**args, packet=packet, reply_generation=generation)
            self.assertEqual(row['candidate'], expected)
            self.assertEqual(row['getter_value'], 12)
            self.assertFalse(row['freshness_verified'] or row['release_allowed'])
        offline = replay(**args, connected=False)
        self.assertEqual(offline['getter_value'], 7)
        self.assertIsNone(offline['candidate'])
        bad = struct.pack('<6I', 32778, 1, 52, 0x108, 5, 0)
        for data, status in ((packet[:-4], -110), (bad, -110), (bad[:-1]+b'X', -61)):
            row = replay(**args, packet=data, reply_generation=2)
            self.assertEqual(row['cache'], args['cache'])
            self.assertEqual(row['transport_status'], status)
            self.assertEqual(row['completed'], status == -61)
            self.assertIsNone(row['getter_value'])
        for change in (dict(requested=8), dict(cache=(0,)*15), dict(generation=True),
                       dict(packet=packet), dict(packet=bytes(24), reply_generation=1)):
            with self.assertRaises(ValueError):
                replay(**{**args, **change})

    def test_adc_init_failure_preserves_attach_error(self):
        close = self.hal().replay_adc_client_close
        row = close(device_refs=1, driver_refs=1, init_error=-7)
        self.assertEqual(row['methods'], [4])
        self.assertEqual(row['refs_at_close'], (2, 2))
        self.assertEqual(row['remaining_refs'], (1, 1))
        self.assertFalse(row['next_attach_would_init'] or row['callback_drain_verified'])
        balanced = close(device_refs=1, driver_refs=2, init_error=-7, init_ref_released=True)
        self.assertEqual(balanced['methods'], [12, 4])
        self.assertEqual(balanced['remaining_refs'], (0, 1))
        self.assertTrue(balanced['next_attach_would_init'])
        self.assertIsNone(balanced['removal'])
        self.assertFalse(balanced['callback_drain_verified'] or balanced['release_allowed'])
        self.assertTrue(row['nested_lock'])
        self.assertIsNone(row['removal'])
        self.assertEqual((row['close_status'], row['attach_error']), (0, -7))
        for args in (dict(device_refs=2, driver_refs=1), dict(device_refs=1, driver_refs=True),
                     dict(device_refs=2, driver_refs=2, init_error=-1),
                     dict(device_refs=1, driver_refs=1, init_error=-1, pending=1),
                     dict(device_refs=1, driver_refs=1, init_ref_released=True),
                     dict(device_refs=1, driver_refs=0xffffffff, init_error=-1)):
            with self.assertRaises(ValueError):
                close(**args)

    def test_slot28_dispatchers_use_other_pointer_cells(self):
        load = self.hal().replay_slot28_load
        for caller in (0xc4fcc, 0xd31cc, 0xd405c, 0xd6cf8):
            for device in range(11):
                row = load(caller, device)
                self.assertFalse(row['usb_cell'] or row['setter_verified'] or row['release_allowed'])
        self.assertEqual(load(0xc4fcc, 10)['cell'], 0x603d6cb0)
        with self.assertRaises(ValueError):
            load(0xc4fcc, 11)
        with self.assertRaises(ValueError):
            load(0xc980c, 7)

    def test_dc8_zero_reply_does_not_prove_fresh_configuration(self):
        trace = self.hal().replay_usb_lifetime((
            ('bind', bytes(5)+bytes([76, 2])), ('dc8', 3, 0, 10, 0),
            ('dc8', 3, 1, 0, 0), ('dc8', 3, 0, 0, 7),
            ('defaults',), ('dc8', 3, 1, 0, 0), ('dc8', 3, 0, 0, 0),
            ('dc8', 4, 0, 12, 0), ('unbind',), ('dc8', 3, 0, 0, 0)))
        rows = trace['history']
        self.assertEqual(rows[1]['fresh'][2692], 500000)
        self.assertEqual(rows[2]['dc8']['reply_value'], 500000)
        self.assertFalse(rows[2]['dc8']['attempted'])
        self.assertEqual(rows[3]['stored'][2692], 500000)
        for index, status in ((3, 7), (5, 0), (6, 0), (7, 514), (9, 513)):
            reply = rows[index]['dc8']
            self.assertEqual((reply['inner_status'], reply['reply_status'], reply['reply_value']),
                             (status, 0, 0))
            self.assertEqual(2692 in rows[index]['fresh'], index == 6)
            self.assertFalse(reply['independent_protection_verified'] or reply['release_allowed'])
        self.assertEqual(rows[6]['fresh'][2692], 0)
        with self.assertRaises(ValueError):
            self.hal().replay_usb_lifetime((('dc8', 3, True, 1, 0),))

    def test_adc_slot4_alone_does_not_dispatch_device_removal(self):
        replay = self.hal().replay_adc_driver_method
        args = dict(selector=3, driver_refs=1, init_latched=True)
        last = replay(4, **args)
        self.assertEqual((last['driver_refs'], last['target']), (0, 0x1ab40))
        self.assertFalse(last['remove_attempted'])
        self.assertIsNone(replay(4, selector=3, driver_refs=2, init_latched=True)['target'])
        remove = replay(12, **args)
        self.assertEqual(remove['target'], 0x1b41c)
        self.assertTrue(remove['remove_attempted'])
        self.assertFalse(remove['worker_destroy_verified'] or remove['release_allowed'])
        self.assertIsNone(replay(8, **args)['target'])
        self.assertEqual(replay(8, selector=3, driver_refs=1, init_latched=False)['target'], 0x1ab44)
        self.assertIsNone(replay(12, selector=2, driver_refs=1, init_latched=True)['target'])
        with self.assertRaises(ValueError):
            replay(4, selector=3, driver_refs=0, init_latched=True)

    def test_adc_rollback_before_and_after_worker_publication(self):
        replay = self.hal().replay_adc_ownership
        for stage, order in [('worker', []), ('sync', ['worker']),
                             ('stack', ['sync', 'worker']),
                             ('start', ['reset_signal', 'stack', 'sync', 'worker'])]:
            row = replay(failure=stage)
            self.assertEqual(row['cleanup'], order)
            self.assertEqual(row['remaining_at_return'], {})
            self.assertFalse(row['worker_published'] or row['release_allowed'])
        worker = {'worker': 56, 'sync': 32, 'stack': 8192}
        for stage, remaining in [('event', worker), ('bind', dict(worker, event=80))]:
            row = replay(failure=stage)
            self.assertEqual(row['remaining_at_return'], remaining)
            self.assertFalse(row['device_remove_called'] or row['worker_destroy_called'])
        with self.assertRaises(ValueError):
            replay(failure='bind', callback_return='after_event')

    def test_adc_event_removal_does_not_join_worker(self):
        row = self.hal().replay_adc_ownership(callback_return='after_queues')
        self.assertEqual(row['cleanup'], ['unlink', 'event', 'queues'])
        self.assertEqual(row['remaining_at_return'], {'worker': 56, 'sync': 32, 'stack': 8192})
        self.assertTrue(row['device_remove_called'] and row['callback_event_at_risk'])
        self.assertTrue(row['callback_queue_at_risk'])
        self.assertFalse(row['worker_destroy_called'] or row['callback_drain_verified']
                         or row['release_allowed'])

    def test_adc_return_after_event_free_precedes_queue_free(self):
        replay = self.hal().replay_adc_ownership
        for phase in ('before_unlink', 'after_unlink', 'after_event', 'after_queues'):
            row = replay(callback_return=phase)
            self.assertEqual(row['callback_event_at_risk'], phase in ('after_event', 'after_queues'))
            self.assertEqual(row['callback_queue_at_risk'], phase == 'after_queues')
            self.assertFalse(row['release_allowed'] or row['callback_drain_verified'])
        with self.assertRaises(ValueError):
            replay(callback_return='unknown')

    def test_usb_rebind_invalidates_samples_and_offset_provenance(self):
        replay = self.hal().replay_usb_lifetime
        result = replay((('bind', bytes(5)+bytes([41, 2])), ('read', 0x47868, 129, True),
                         ('read', 0x49324, 2, True), ('unbind',), ('read', 0x47868, 0, True),
                         ('bind', bytes(5)+bytes([76, 2])), ('read', 0x60184, 129, True),
                         ('read', 0x47868, 0, False), ('defaults',)))
        rows = result['history']
        self.assertEqual(rows[2]['fresh'], {2024: 50000, 2692: 100000})
        self.assertTrue(rows[2]['offset_known_for_binding'])
        for i in (3, 4, 5):
            self.assertFalse(rows[i]['fresh'] or rows[i]['offset_known_for_binding'])
            self.assertEqual(rows[i]['ram_offset'], 500)
            self.assertEqual(rows[i]['stored'], rows[2]['fresh'])
        self.assertIsNone(rows[3]['address'])
        self.assertEqual(rows[6]['fresh'], {2024: 6450000})
        self.assertFalse(rows[7]['fresh'])
        self.assertEqual(rows[7]['stored'][2024], 6450000)
        self.assertEqual(rows[8]['stored'], {2024: -1, 2692: 0})
        self.assertFalse(result['teardown_caller_verified'] or result['release_allowed'])

    def test_later_sdam_failure_quarantines_active_usb_table(self):
        replay = self.hal().replay_usb_lifetime
        bind = ('bind', bytes(5)+bytes([76, 2]))
        sample = ('read', 0x47868, 1, True)
        failure = ('sdam_failed',)
        rows = replay((bind, failure, sample, ('defaults',), sample, bind, sample))['history']
        for i in (2, 4):
            self.assertTrue(rows[i]['active'] and rows[i]['partial'])
            self.assertEqual(rows[i]['stored'][2024], 50000)
            self.assertEqual(rows[i]['fresh'], {})
        self.assertEqual(rows[6]['fresh'], {2024: 50000})
        reply = replay((bind, failure, ('dc8', 3, 0, 1, 0)))['history'][-1]
        self.assertEqual(reply['dc8']['reply_value'], 50000)
        self.assertIsNone(reply['dc8']['fresh_config'])
        self.assertFalse(reply['fresh'])
        for invalid in ((failure,), (bind, sample, failure),
                        (('bind', bytes(5)+bytes([41, 2])), failure)):
            with self.assertRaises(ValueError):
                replay(invalid)

    def test_usb_initial_unknown_offset_and_invalid_traces(self):
        replay = self.hal().replay_usb_lifetime
        row = replay((('bind', bytes(5)+bytes([90, 2])),))['history'][0]
        self.assertIsNone(row['ram_offset'])
        self.assertFalse(row['offset_known_for_binding'])
        for event in (('bind', bytes(7)), ('read', 0x49324, 0, 1),
                      ('read', 0x4a964, 0, True), ('unbind', 0), ('write',)):
            with self.assertRaises(ValueError):
                replay((event,))

    def test_device7_stale_config_is_not_feedback(self):
        replay = self.hal().replay_device7_cache
        records = bytes([1])+bytes(56)+bytes([41, 0, 0, 0, 1, 1, 7, 0])+bytes(48)
        for caller, offset in [(0x47868, 2024), (0x49324, 2692), (0x60184, 2024)]:
            sample = replay(records, caller=caller, raw=129, read_ok=True, previous=-1)
            self.assertEqual((sample['destination'], sample['fresh_config']), (offset, 50000))
            for data, ok in [(records, False), (bytes(113), True)]:
                row = replay(data, caller=caller, raw=0, read_ok=ok, previous=sample['stored'])
                self.assertEqual(row['stored'], 50000)
                self.assertIsNone(row['fresh_config'])
                self.assertIsNone(row['effective_limit_ma'])
                self.assertFalse(row['independent_protection_verified'] or row['release_allowed'])
        with self.assertRaises(ValueError):
            replay(records, caller=0x4a964, raw=0, read_ok=True, previous=0)

    def test_irq_bitmap_guard_ends_before_exchange(self):
        replay = self.hal().replay_irq_bitmap_check
        targets = dict(old_target=4, new_target=8)
        blocked = replay(bit_set=True, claim_after=None, **targets)
        self.assertEqual(blocked['removal_status'], 13)
        self.assertIsNone(blocked['reuse'])
        with self.assertRaises(ValueError):
            replay(bit_set=True, claim_after='exchange', **targets)
        row = replay(bit_set=False, claim_after='exchange', **targets)
        self.assertTrue(row['reuse']['overwritten'])
        self.assertFalse(row['outer_lock_verified'] or row['release_allowed'])

    def test_irq_retry_scope_and_dispatch(self):
        remove = self.hal().replay_irq_removal
        for selector in (0, 1, 2):
            row = remove(selector, ufcs_results=(1, 2, 3))
            self.assertEqual(row['handler'], None if selector == 2 else 0xfe537c30)
            self.assertTrue(row['ufcs_exhausted'])
            self.assertFalse(row['outer_lock_verified'] or row['spmi_retry_verified']
                             or row['release_allowed'])
        self.assertFalse(remove(0, ufcs_results=(1, 0))['ufcs_exhausted'])
        for trace in ((0, 1), (1, 1, 1, 0), (False,)):
            with self.assertRaises(ValueError):
                remove(0, ufcs_results=trace)

    def test_device7_limit_candidate_and_config(self):
        def replay(model, request, revision=(0, 0), scan_ok=True, read_ok=True, **kwargs):
            ident = bytes((0, 0, *revision, 0, model, 2))
            return self.hal().replay_device7_limit(ident, request, scan_ok=scan_ok,
                                                   raw=0x94, read_ok=read_ok, **kwargs)

        for model in (32, 41, 46, 50, 71, 76, 89):
            row = replay(model, 1500)
            self.assertEqual(row['address'], 0x1370 if model < 50 else 0x2952)
            self.assertEqual(row['code'], 30)
        row = replay(41, 1501)
        self.assertEqual(row['code'], 20)
        self.assertTrue(row['config_matches'])
        self.assertIsNone(row['effective_limit_ma'])
        self.assertFalse(row['release_allowed'] or row['independent_protection_verified'])
        self.assertEqual(replay(41, 1501, (2, 2))['code'], 30)
        self.assertIsNone(replay(41, 1501, read_ok=False)['config_matches'])
        self.assertEqual(replay(50, 5999)['code'], 119)
        self.assertEqual(replay(50, 6001)['code'], 120)
        self.assertIsNone(replay(76, 1550)['code'])
        self.assertEqual(replay(76, 1550, ram_offset=50)['code'], 30)
        self.assertTrue(replay(71, 1550, ram_offset=2000)['wrapped'])
        failed = replay(76, 1500, scan_ok=False)
        self.assertEqual(failed['model'], 92)
        self.assertIsNone(failed['address'])
        self.assertIsNone(replay(68, 1500)['config_value'])
        with self.assertRaises(ValueError):
            replay(32, True)

    def test_node9_forced_replay_can_arrive_after_new_vote(self):
        replay = self.hal().replay_node9
        trace = (('update', 600), ('enable', True), ('replay', None), ('update', 1200),
                 ('deliver', 'update'), ('deliver', 'replay'))
        state = replay(0, trace)
        self.assertEqual(state['delivered'], [1200, 600])
        self.assertTrue(state['last_differs'])
        self.assertFalse(state['cross_thread_exclusion_verified'] or state['release_allowed'])
        with self.assertRaises(ValueError):
            replay(0, trace, serialized=True)
        serial = replay(0, trace[:3]+trace[-1:]+trace[3:5], serialized=True)
        self.assertEqual(serial['delivered'], [600, 1200])
        self.assertFalse(serial['last_differs'])
        reset = replay(600, (('enable', True), ('update', 600), ('reset', None)))
        self.assertEqual((reset['current'], reset['pending']), (0, {}))

    def test_qbg_default_survives_read_error_without_proving_scale(self):
        replay = self.hal().replay_qbg_scale
        failed = replay(status=512, prior_status=1)
        self.assertEqual((failed['scale_tenths'], failed['merged_status']), (10, 513))
        self.assertFalse(failed['read_succeeded'] or failed['release_allowed'])
        for raw, scale in ((0, 10), (1, 20), (2, 25), (255, 10)):
            state = replay(status=0, raw=raw)
            self.assertTrue(state['read_succeeded'])
            self.assertEqual(state['scale_tenths'], scale)
            self.assertFalse(state['usb_shunt_verified'] or state['independent_protection_verified'])
        with self.assertRaises(ValueError):
            replay(status=1, raw=1)
        with self.assertRaises(ValueError):
            replay(status=0)

    def test_adc_unlocked_notification_requires_list_on_return(self):
        replay = self.hal().replay_adc_notify_detach
        events = (('attach', 1), ('dispatch', 7), ('detach', 1))
        for kind, released in [('request', 52), ('listener', 216)]:
            state = replay(events, notification=kind, client_refs=1, device_refs=1,
                           driver_refs=1, driver_active=True)
            self.assertEqual((state['released_offset'], state['resume_offset']), (released, 216))
            self.assertTrue(state['resume_requires_live_list'])
            self.assertFalse(state['safe_to_destroy'] or state['release_allowed'])
        with self.assertRaises(ValueError):
            replay(events[::2], notification='listener', client_refs=1, device_refs=1,
                   driver_refs=1, driver_active=True)

    def test_spmi_secondary_last_match_does_not_replace_primary(self):
        lookup = self.hal().replay_spmi_channels
        channels = ((0x1071200, 1), (0x71200, 2), (0x81200, 1), (0x71200, 1))
        second = (0x71200, 0x81200, 0x71300, 0x71200)
        state = lookup(channels, sid=7, peripheral=18, owner=1, reserved=3, secondary=second)
        self.assertEqual(state['secondary_hits'], {0: 3, 1: 3, 2: 1})
        self.assertEqual(state['channel'], 0)
        self.assertTrue(state['irq_enable_eligible'])
        other = lookup(channels, sid=7, peripheral=18, owner=2, secondary=(0,)*1024 + second)
        self.assertEqual(other['secondary_hits'][1], 3)
        self.assertFalse(other['irq_enable_eligible'])
        with self.assertRaises(ValueError):
            lookup(channels, sid=7, peripheral=18, owner=1, secondary=(True,))

    def test_spmi_irq_waits_only_for_original_low_byte(self):
        replay = self.hal().replay_spmi_irq
        args = dict(pending=0x103, clear_word=0x12ff, masks=(1, 4, 3, 0))
        wait = replay(**args, polls=(3, 2, 6))
        self.assertTrue(wait['waiting'])
        self.assertEqual(wait['callbacks'], [])
        state = replay(**args, polls=(3, 2, 0x104, 0))
        self.assertEqual((state['clear_request'], state['polls']), (0x1203, 3))
        self.assertEqual(state['callbacks'], [1, 3])
        self.assertFalse(state['completion_clear_verified'] or state['release_allowed'])
        with self.assertRaises(ValueError):
            replay(**args, polls=(-1,))

    def test_trap_registration_rejects_reused_handle_and_occupied_record(self):
        register = self.hal().replay_qrd_registration
        args = dict(handle=6, stored_handle=6, total=3, alternate_count=1, record_object=2,
                    occupied=False, flags=5, ssr=1 << 19, primary=1, alternate=2,
                    tag=0xffff0100, target=0x400)
        def run(**changes):
            return register(**{**args, **changes})
        result = run()
        self.assertEqual((result['record_offset'], result['slot']), (384, 0x400))
        self.assertFalse(result['binding_verified'] or result['release_allowed'])
        self.assertEqual(run(occupied=True)['registration_status'], 51)
        self.assertIsNone(run(occupied=True)['slot'])
        self.assertEqual(run(stored_handle=1030)['registration_status'], 4)
        for handle in (4, 7, (1 << 27) | 6, (1 << 28) | 6):
            self.assertEqual(run(handle=handle, stored_handle=handle)['registration_status'], 4)
        alt = (1 << 28) | 5
        self.assertEqual(run(handle=alt, stored_handle=alt)['record_offset'], 0)
        self.assertIsNone(run(flags=1)['slot'])
        self.assertIsNone(run(ssr=0)['slot'])
        self.assertEqual(run(cleared=2)['slot'], 0)
        with self.assertRaises(ValueError):
            run(total=0)

    def test_qrd_transfer_exclusion_ends_before_cache(self):
        replay = self.hal().replay_qrd_mode_overlap
        w0, w2 = ('write', 0, 0), ('write', 2, 0)
        c0, c2 = ('cache', 0, None), ('cache', 2, None)
        self.assertTrue(replay((w0, w2, c2, c0), exclusion='transfer')['cache_conflict'])
        with self.assertRaises(ValueError):
            replay((w0, w2, c2, c0), exclusion='through_cache')
        serial = replay((w0, c0, w2, c2), exclusion='through_cache')
        self.assertFalse(serial['cache_conflict'] or serial['hardware_state_verified'])
        error = replay((w0, c0, ('write', 2, 512), c2), exclusion='through_cache')
        self.assertIsNone(error['cache_conflict'])

    def test_spmi_repeated_completion_across_chunks(self):
        replay = self.hal().replay_spmi_chunks
        done = (1, (1,), None)
        blocked = (0, (), None)
        result = replay((done, done, blocked))
        self.assertEqual(result['copied'], 2)
        self.assertTrue(result['results'][1]['unchanged_done'])
        self.assertFalse(result['clear_verified'] or result['fresh_candidate'])
        with self.assertRaises(ValueError):
            replay((blocked, done))

    def test_trap39_gates_and_exception_return_are_distinct(self):
        replay = self.hal().replay_qrd_trap39
        for flag, target, context, index, reason in (
                (False, False, False, 9, 2), (True, False, False, 9, 3),
                (True, True, False, 9, 1), (True, True, True, 9, 4),
                (True, True, True, 8, None)):
            state = replay(flag=flag, target=target, context=context, index=index)
            self.assertEqual(state['fallback_reason'], reason)
            self.assertEqual(state['next_path'], 0xfe000874 if reason else 0xfe002088)
            self.assertFalse(state['normal_return_verified'] or state['cleanup_verified'])

    def test_qrd_high_vote_split_boundaries_and_cached_modes(self):
        replay = self.hal().replay_qrd_high_vote
        args = dict(model=89, adjustment=10, partner_eligible=True, partner_cached=False, primary_cached=False)
        for state, boundary in ((6, 1500), (7, 1500), (8, 1200)):
            before = replay(state, boundary-1, **dict(args, partner_cached=True))
            self.assertEqual(before['calls'], [('mode', 3), ('primary', boundary+9), ('mode', 0)])
            result = replay(state, boundary+1, **args)
            target = boundary//2 + 10
            self.assertEqual(result['calls'], [('partner', target), ('mode', 1),
                                               ('primary', target), ('mode', 0)])
            self.assertEqual(result['primary_descriptor'], (0x2369 if state == 6 else 0x2651, target//50))
            self.assertFalse(result['hardware_limit_verified'] or result['independent_protection_verified'])
        reduced = replay(7, 1500, **args, reduce_seven=True)
        self.assertEqual(reduced['calls'][0], ('partner', 685))
        with self.assertRaises(ValueError):
            replay(6, 999, **args)

    def test_qrd_primary_byte_narrows_before_clamping(self):
        replay = self.hal().replay_qrd_high_vote
        for value, expected in ((5050, 100), (12800, 0), (12850, 1)):
            result = replay(6, value, model=53, adjustment=0, partner_eligible=False,
                            primary_cached=True, partner_cached=False)
            self.assertEqual(result['calls'], [('primary', value)])
            self.assertEqual(result['primary_descriptor'], (0x2669, expected))

    def test_qrd_setting_is_not_mode_two_feedback(self):
        replay = self.hal().replay_qrd_setting
        for state, model, expected in ((6, 89, 0x2369), (6, 57, 0x2669), (7, 89, 0x2651), (8, 53, 0x2651)):
            result = replay(state, model, status=0, raw=100)
            self.assertEqual((result['address'], result['setting']), (expected, 5000))
            self.assertFalse(result['mode_two_verified'] or result['independent_protection_verified'])
        self.assertEqual(replay(6, 53, status=0, raw=101)['status'], 514)
        self.assertIsNone(replay(6, 53, status=512, raw=None)['setting'])
        with self.assertRaises(ValueError):
            replay(7, 84, status=0, raw=1)

    def test_adc_created_events_and_threshold_reentry(self):
        replay = self.hal().replay_adc_event
        worker = replay('worker')
        self.assertEqual(worker['flags'], 16)
        self.assertIsNone(worker['callback'])
        for flags, reentry in ((None, True), (16, False), (32, True), (48, True)):
            alert = replay('threshold', listener_flags=flags)
            self.assertEqual((alert['flags'], alert['callback'], alert['forwarded_bytes']),
                             (32, 0x1b280, 16))
            self.assertEqual(alert['listener_may_reenter'], reentry)
            self.assertFalse(alert['sample_verified'])
        with self.assertRaises(ValueError):
            replay('worker', listener_flags=32)

    def test_spmi_status_precedence_and_last_poll(self):
        replay = self.hal().replay_spmi_poll
        for status, code in ((1, 0), (3, 5), (5, 6), (7, 5), (15, 7), (8, 7)):
            result = replay((0,)*399 + (status,))
            self.assertEqual(result['status_code'], code)
            self.assertEqual(result['data_copy_path'], code == 0)
            self.assertFalse(result['fresh_candidate'] or result['exhausted'])
        for bit, code in ((True, 2), (False, 8)):
            self.assertEqual(replay((2,), fallback_bit=bit)['status_code'], code)
            result = replay((0,)*400, fallback_bit=bit)
            self.assertTrue(result['exhausted'])
            self.assertEqual(result['status_code'], code)
        for invalid in ((0,), (0,)*401, (1, 1), (True,), (2,)):
            with self.assertRaises(ValueError):
                replay(invalid)

    def test_qrd_error_callback_can_interrupt_cleanup(self):
        replay = self.hal().replay_qrd_error
        for operation, arg in (('read', 0), ('write', 1)):
            result = replay(operation, registered=True, callback_returned=False)
            self.assertEqual((result['callback_argument'], result['trap']), (arg, 39))
            self.assertIsNone(result['transfer_status'])
            self.assertFalse(result['normal_return_verified'])
            self.assertFalse(result['cleanup_path'] or result['merge_reached'])
            self.assertEqual(replay(operation, registered=False)['transfer_status'], 512)
        with self.assertRaises(ValueError):
            replay('read', registered=True)

    def test_vote_signal_coalesces_without_proving_execution(self):
        replay = self.hal().replay_usb_vote
        args = dict(external=False, copy_ok=True, pending=0x102, state=6, previous=50,
                    first_child=0xffffffff, hook=True)
        for state, handler in ((6, 0x1b3628), (7, 0x1b7464), (8, 0x1bbf8c)):
            result = replay(100, **dict(args, state=state))
            self.assertEqual((result['pending'], result['event_handler']), (0x102, handler))
            self.assertTrue(result['coalesced'] and result['hook_attempted'])
            self.assertFalse(result['hardware_limit_verified'] or result['shunt_verified'])
        self.assertFalse(replay(50, **args)['recompute_attempted'])
        self.assertFalse(replay(100, **dict(args, first_child=0))['recompute_attempted'])
        failed = replay(100, **dict(args, copy_ok=False, pending=0))
        self.assertEqual((failed['pending'], failed['callback_status']), (256, 0))
        self.assertIsNone(failed['recompute_attempted'])
        external = replay(100, **dict(args, external=True, pending=0))
        self.assertEqual(external['pending'], 0)
        self.assertIsNone(external['event_handler'])

    def test_vote_minimum_and_unchanged_parent_stop_propagation(self):
        replay = self.hal().replay_vote_parent
        children = ((False, 1, None), (True, 300, None), (True, 501, 50))
        result = replay(300, children, enabled=True, hook=True)
        self.assertEqual(result['minimum'], 250)
        self.assertTrue(result['hook_attempted'] and result['propagate'])
        unchanged = replay(250, children, enabled=True, hook=True)
        self.assertFalse(unchanged['hook_attempted'] or unchanged['propagate'])
        disabled = replay(0, ((True, -501, 50),), enabled=False, hook=True)
        self.assertEqual(disabled['minimum'], -250)
        self.assertTrue(disabled['hook_attempted'])
        self.assertFalse(disabled['propagate'] or disabled['hardware_limit_verified'])
        self.assertEqual(replay(0, ((False, 1, None),), enabled=True, hook=False)['minimum'], 0x7fffffff)

    def test_adc_inline_callback_keeps_slot_but_not_conversion_lock(self):
        replay = self.hal().replay_adc_queue
        prefix = (('enqueue', 1), ('start', 1), ('finish', 1), ('callback', 1))
        nested = prefix + (('enqueue', 2), ('direct', 3))
        state = replay(nested)
        self.assertEqual((state['active'], state['callback'], state['owner']), (1, 1, 3))
        self.assertEqual(state['waiting'], [2])
        state = replay(nested + (('finish', 3), ('notify', 1), ('start', 2)))
        self.assertEqual(state['owner'], 2)
        self.assertIsNone(state['callback'])
        for event in (('callback', 1), ('notify', 2), ('start', 2)):
            with self.assertRaises(ValueError):
                replay(prefix + (event,))

    def test_adc_timeout_quarantines_inline_reentry(self):
        replay = self.hal().replay_adc_queue
        state = replay((('enqueue', 1), ('start', 1), ('timeout', 1), ('callback', 1),
                        ('direct', 2), ('enqueue', 3), ('notify', 1)))
        self.assertEqual(state['trace'][-4:], ['callback_quarantined', 'quarantined',
                                              'quarantined', 'discarded'])
        self.assertFalse(state['release_allowed'])

    def test_adc_retry_bounds_and_late_success(self):
        replay = self.hal().replay_adc_register
        for enabled, limit in ((True, 2), (False, 1)):
            errors = (1,)*(limit*4)
            result = replay(errors, retry_enabled=enabled, prior_timeout=False)
            self.assertEqual(result['attempts'], [limit]*4)
            self.assertFalse(result['read_ok'])
            result = replay(errors[:-1] + (0x100,), retry_enabled=enabled, prior_timeout=True)
            self.assertTrue(result['read_ok'] and result['quarantine_required'])
            self.assertFalse(result['late_completion_excluded'] or result['fresh_candidate'])
            for invalid in (errors[:-1], errors + (0,), (0, 1), (False,), ()):
                with self.assertRaises(ValueError):
                    replay(invalid, retry_enabled=enabled, prior_timeout=False)

    def test_qrd_type_one_write_can_hide_read_error(self):
        replay = self.hal().replay_qrd_masks
        result = replay(1, False, ((None, 512, 0), (0x80, 0, 0), (None, 2, 0), (0xff, 0, 0)))
        self.assertEqual(result['attempts'], [(0x2c5d, 1), (0x2ccf, 130), (0x2ca9, 0), (0x2c60, 247)])
        self.assertEqual((result['status_bits'], result['read_error_bits']), (0, 514))
        self.assertFalse(result['hardware_state_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(1, True, ((None, 512, None),)*4)

    def test_gauge_cleanup_pointer_clear_and_ready_reset_are_distinct(self):
        replay = self.hal().replay_gauge_cleanup
        for pointer, requested in ((0x60332ed8, False), (0x60332ed9, True),
                                   (0x603d3ed7, True), (0x603d3ed8, False)):
            state = replay(pointer, ready=True, transport_status=512)
            self.assertEqual(state['free_requested'], requested)
            self.assertTrue(state['pointer_cleared'] and state['ready_after'])
            self.assertEqual(state['reset_calls'], 0)
        state = replay(0x60333000, ready=True, transport_status=0)
        self.assertEqual(state['reset_calls'], 2)
        self.assertFalse(state['ready_after'] or state['allocator_success_verified'])
        state = replay(0x60333000, ready=False, transport_status=None)
        self.assertFalse(state['free_requested'] or state['pointer_cleared'])
        with self.assertRaises(ValueError):
            replay(0x60333000, ready=False, transport_status=0)

    def test_adc_queue_lock_and_notification_are_separate(self):
        replay = self.hal().replay_adc_queue
        events = (('enqueue', 1), ('start', 1), ('direct', 2), ('enqueue', 3),
                  ('finish', 1), ('direct', 2), ('notify', 1), ('start', 3),
                  ('finish', 2), ('start', 3))
        result = replay(events)
        self.assertEqual(result['trace'].count('busy'), 2)
        self.assertEqual((result['owner'], result['active']), (3, 3))
        for tail in (('notify', 3), ('finish', 2), ('enqueue', 1)):
            with self.assertRaises(ValueError):
                replay(events + (tail,))

    def test_adc_request_pool_includes_completed_unnotified_slot(self):
        replay = self.hal().replay_adc_queue
        full = tuple(('enqueue', i) for i in range(10)) + (('start', 0), ('finish', 0))
        result = replay(full + (('enqueue', 10), ('notify', 0), ('enqueue', 10)))
        self.assertEqual(result['trace'][-3:], ['pool_full', 'notify', 'enqueue'])
        self.assertEqual(result['waiting'], list(range(2, 11)))

    def test_adc_timeout_dumps_do_not_restore_or_release(self):
        hal = self.hal()
        devices = ((False, 0, None), (True, 28, 14)) + ((False, 0, None),)*3
        for failure, passes in (('timeout', 2), ('completion', 1)):
            result = hal.replay_adc_conversion(46, devices, fail_at=failure)
            self.assertEqual(result['diagnostic_passes'], passes)
            self.assertEqual(len(result['writes']), 3)
            self.assertFalse(result['read_attempted'] or result['restoration_verified'])
        schedule = (('enqueue', 0), ('start', 0), ('enqueue', 1), ('timeout', 0),
                    ('notify', 0), ('start', 1), ('direct', 2))
        result = hal.replay_adc_queue(schedule)
        self.assertEqual(result['trace'][-3:], ['discarded', 'quarantined', 'quarantined'])
        self.assertTrue(result['quarantined'])
        self.assertIsNone(result['owner'])
        with self.assertRaises(ValueError):
            hal.replay_adc_queue(schedule + (('notify', 0),))

    def test_adc_dump_restarts_after_exhausted_register(self):
        replay = self.hal().replay_adc_timeout_dumps
        result = replay(((0, 4) + (0,)*22, (3,)*24))
        first, second = result['outer_reads']
        self.assertEqual(first, [0x45] + [0x46]*4)
        self.assertEqual(len(second), 96)
        self.assertEqual(second[:4], [0x45]*4)
        self.assertIn(0x5c, second)
        self.assertEqual(second[-1], 0xe5)
        self.assertFalse(result['fresh_candidate'] or result['idle_verified'])
        with self.assertRaises(ValueError):
            replay(((0,)*24, (5,)*24))

    def test_qrd_masks_preserve_other_bits_but_do_not_restore(self):
        replay = self.hal().replay_qrd_masks
        for transport in (0, 2):
            before = replay(transport, False, ((0xa0, 0, 0),) * 4)
            self.assertEqual(before['attempts'], [(0x2c5d, 161), (0x2ccf, 162),
                                                  (0x2ca9, 160), (0x2c60, 160)])
            after = replay(transport, True, ((None, 2, None), (0, 0, 4), (2, 0, 0), (0, 0, 0)))
            self.assertEqual(after['attempts'], [(0x2c5d, None), (0x2ccf, 2), (0x2ca9, 3), (0x2c60, 8)])
            self.assertEqual(after['status_bits'], 6)
            self.assertFalse(after['restoration_verified'] or after['release_allowed'])
        with self.assertRaises(ValueError):
            replay(3, False, ((0, 0, 0),) * 4)
        with self.assertRaises(ValueError):
            replay(0, False, ((0, 1, 0),) * 4)

    def test_gauge_extended_operands_reject_unexpected_segment(self):
        from ota_policy import check_gauge_extenders
        for pair in ('e24a030682c78049', '4d55000610c0423c'):
            with self.assertRaises(ValueError):
                check_gauge_extenders(18, bytes.fromhex(pair))
        with self.assertRaises(ValueError):
            check_gauge_extenders(17, b'')

    def test_adc_partial_configuration_never_proves_restoration(self):
        replay = self.hal().replay_adc_conversion
        absent = (False, 0, None)
        devices = (absent, (True, 28, 14), absent, absent, absent)
        sequence = [(0x4f, 3), (0x52, 5), (0xe5, 1), (0x4b, 1), (0x50, 1), (0xe5, 1)]
        for stage, count in (('ready', 0), ('setup', 1), ('channel', 2), ('trigger', 3),
                             ('completion', 3), ('read', 6)):
            result = replay(46, devices, fail_at=stage)
            self.assertEqual(result['writes'], sequence[:count])
            self.assertEqual(result['read_attempted'], stage == 'read')
            self.assertIsNone(result['candidate_ma'])
            self.assertFalse(result['release_allowed'] or result['read_only_verified']
                             or result['restoration_verified'])
        self.assertEqual(replay(55, devices, raw=10)['writes'], [])
        with self.assertRaises(ValueError):
            replay(46, devices, raw=1, fail_at='read')

    def test_adc_ignored_post_error_quarantines_read(self):
        replay = self.hal().replay_adc_conversion
        devices = ((False, 0, None), (True, 28, 14)) + ((False, 0, None),)*3
        for count, stage in enumerate(('post_ready', 'post_mask', 'post_zero', 'post_trigger'), 3):
            result = replay(46, devices, raw=14450, fail_at=stage)
            self.assertEqual(len(result['writes']), count)
            self.assertTrue(result['read_attempted'])
            self.assertEqual(result['outcome'], stage + '_failed')
            self.assertIsNone(result['candidate_ma'])
            self.assertFalse(result['restoration_verified'] or result['release_allowed'])

    def test_adc_reserved_code_and_signed_conversion(self):
        replay = self.hal().replay_adc_conversion
        devices = ((False, 0, None), (True, 28, 14)) + ((False, 0, None),)*3
        for raw, ma in ((None, None), (0x8000, None), (0x7fff, None), (0xffff, 0), (14450, 2931)):
            result = replay(46, devices, raw=raw)
            self.assertEqual(result['candidate_ma'], ma)
            self.assertFalse(result['calibrated'] or result['independent_protection_verified'])
        self.assertEqual(replay(46, devices, raw=0x8000)['outcome'], 'invalid_code')

    def test_adc_physical_result_translation(self):
        replay = self.hal().replay_adc_result
        for physical, expected in enumerate((1, 0, 0, 2, 3, 4, 0)):
            result = replay(physical, read_ok=True)
            self.assertEqual(result['result'], expected)
            self.assertEqual(result['fresh_candidate'], physical == 0)
            self.assertEqual(result['output_copied'], physical in (0, 5))
            self.assertFalse(replay(physical, read_ok=False)['output_copied'])

    def test_gauge_literal_scan_includes_unaligned_pointers(self):
        from ota_policy import check_gauge_literals
        for address in (0x6032b8b8, 0x6032b8bc, 0x60055350):
            raw = struct.pack('<I', address)
            check_gauge_literals(raw[:2])
            check_gauge_literals(raw[2:])
            with self.assertRaises(ValueError):
                check_gauge_literals(b'X' + raw + b'Y')

    def test_remote_platform_is_static_evidence_only(self):
        hal = self.hal()
        for key, bad in [('model', 'other'), ('platform_id', 8), ('ovp_fet_cfg', 0),
                         ('trace_resis_setting', 5), ('live_selection_verified', True)]:
            data = record('odm')
            data['remote_current']['adsp_platform'][key] = bad
            with self.assertRaisesRegex(ValueError, 'ADSP current'):
                hal.review_odm(data)

    def test_smb_selection_needs_runtime_inputs_and_final_success(self):
        replay = self.hal().replay_smb_selection
        for platform in (1, 8, 21, 34):
            ok = replay(platform, 0, 1, 0, 75, final_status=0)
            self.assertEqual(ok['candidate_family'], 'smb150x')
            self.assertTrue(ok['candidate_latch_reader'])
            self.assertFalse(ok['live_selection_verified'] or ok['release_allowed'])
        failed = replay(8, 0, 1, 0, 75, final_status=513)
        self.assertTrue(failed['ready_before_final'])
        self.assertFalse(failed['candidate_latch_reader'])
        self.assertEqual(replay(8, 0, 0, 0, 75, final_status=0)['candidate_family'], 'smb139x')
        for args in [(4, 0, 1, 0, 75), (8, 1, 1, 0, 75), (8, 0, 1, 1, 75), (8, 0, 1, 0, 74)]:
            self.assertFalse(replay(*args, final_status=0)['candidate_latch_reader'])

    def test_smb_ack_does_not_establish_latch_clear(self):
        replay = self.hal().replay_smb_irq
        for ack in (0, 513):
            for event in (0, 514):
                for sample, bit in [(None, None), (0, False), (4, True)]:
                    result = replay(ack, event, observed_after=sample)
                    self.assertEqual((result['ack_argument'], result['mask']), (0x3014, 4))
                    self.assertEqual((result['event_attempted'], result['callback_status']), (15, 0))
                    self.assertIs(result['subsequent_bit'], bit)
                    self.assertFalse(result['latch_clear_verified'] or result['input_cutoff_verified']
                                     or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(False, 0)

    def test_smb_query_side_effect_is_independent_of_latch_bit(self):
        replay = self.hal().replay_smb_query
        for raw in range(256):
            result = replay(raw)
            self.assertEqual(result['ocp_bit'], bool(raw & 4))
            self.assertEqual(result['auxiliary_writes_possible'], bool(raw & 2))
            self.assertFalse(result['latch_clear_verified'] or result['read_only_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(256)

    def test_aicl_encoding_clamps_and_rounds_down(self):
        hal = self.hal()
        values = [hal.replay_aicl_threshold(code, 0)['threshold_mv'] for code in range(64)]
        for mv in range(4000, 19301):
            code = hal.encode_aicl(mv)
            self.assertLessEqual(values[code], max(mv, 4100))
            if code < 63:
                self.assertGreater(values[code+1], mv)
        for code, mv in enumerate(values):
            self.assertEqual(hal.encode_aicl(mv), code)
        for invalid in (True, 1 << 31, -2147483649):
            with self.assertRaises(ValueError):
                hal.encode_aicl(invalid)

    def test_qc_order_limits_and_failed_updates(self):
        replay = self.hal().replay_qc_update
        for partner, cap, step in [(12, 35, 200), (11, 350, 20)]:
            for command, count in [(16, 0), (32, cap)]:
                failed = replay(partner, command, count)
                self.assertEqual((failed['status'], failed['operations']), (512, []))
            up = replay(partner, 32, 0)
            self.assertEqual(up['requested_mv'], 4400+step)
            self.assertEqual(up['operations'], ['command', 'threshold'])
            down = replay(partner, 16, 1)
            self.assertEqual(down['candidate_mv'], 4400)
            self.assertEqual(down['operations'], ['threshold', 'command'])
            for command in (16, 32):
                failed = replay(partner, command, 1, command_status=1, threshold_status=512)
                self.assertEqual((failed['status'], len(failed['operations'])), (513, 2))
                self.assertIsNone(failed['candidate_mv'])
                self.assertFalse(failed['hardware_feedback_verified'] or failed['release_allowed'])

    def test_failed_gauge_object_suppresses_retry_and_sample(self):
        replay = self.hal().replay_gauge_sampling
        failed = replay(['init_error', 'sample', 'deinit', 'init', 'sample'])
        self.assertEqual(failed['outcomes'], ['error_returned_zero', 'zero_without_read', 'cleanup_skipped',
                                              'already_allocated', 'zero_without_read'])
        self.assertTrue(failed['allocated'])
        self.assertFalse(failed['ready'] or failed['sample_verified'] or failed['release_allowed'])
        normal = replay(['init', 'sample', 'deinit', 'sample'])
        self.assertEqual(normal['outcomes'], ['initialized', 'attempt_read', 'released', 'zero_without_read'])
        self.assertFalse(normal['allocated'])
        with self.assertRaises(ValueError):
            replay(['init', 'init_error'])

    def test_glink_remove_does_not_drain_client_queue(self):
        replay = self.hal().replay_glink_reconnect
        for remove in (True, False):
            result = replay(3, 2, native_remove=remove)
            self.assertEqual(result['native_remaining'], 0 if remove else 3)
            self.assertEqual(result['client_quarantined'], 2)
            self.assertFalse(result['reuse_drain_verified'] or result['producer_quiescence_verified']
                             or result['release_allowed'])
        self.assertEqual(replay(0, 0, native_remove=True)['native_steps'],
                         ['disable_irq', 'cancel_work_sync', 'free_deferred', 'remove_children',
                          'destroy_idrs', 'flush_worker', 'stop_thread'])
        with self.assertRaises(ValueError):
            replay(-1, 0, native_remove=True)

    def test_aicl_voltage_segments_and_invalid_samples(self):
        replay = self.hal().replay_aicl_threshold
        expected = [*range(4100, 4800, 100), *range(4800, 12800, 200), *range(12800, 19600, 400)]
        for raw in range(256):
            result = replay(raw, 0)
            self.assertEqual(result['threshold_mv'], expected[raw] if raw < 64 else None)
            self.assertEqual(result['status'], 0 if raw < 64 else 514)
            self.assertIsNone(result['measured_mv'])
            self.assertIsNone(result['input_limit_ma'])
            self.assertFalse(result['release_allowed'] or result['input_cutoff_verified'])
            self.assertIsNone(replay(raw, 513)['threshold_mv'])
        for raw in (-1, 256, True):
            with self.assertRaises(ValueError):
                replay(raw, 0)

    def test_uv_write_failure_and_early_return(self):
        replay = self.hal().replay_usb_fault
        for nibble in range(16):
            for mode in (10, 11):
                result = replay(14, mode, 0xa0 | nibble)
                eligible = mode == 11 and nibble in (2, 4)
                expected = [(0x294c, 64 if nibble == 4 else 0), (0x2945, 1)] if eligible else []
                self.assertEqual(result['write_arguments'], expected)
                self.assertEqual(result['threshold_requested'], mode != 11 or eligible)
                self.assertEqual(result['overvoltage_checked'], mode != 11 or eligible)
                self.assertFalse(result['input_cutoff_verified'] or result['release_allowed'])
        self.assertEqual(replay(4, 11, 4, first_write_status=513)['write_arguments'][-1], (0x2945, 1))
        self.assertIsNone(replay(14, 11, 4, read_status=513)['write_arguments'])
        self.assertEqual(replay(10, 11, 2)['write_arguments'], [])
        with self.assertRaises(ValueError):
            replay(4, 11, 1, first_write_status=1)

    def test_smb_latch_needs_subtype_slot_and_all_reads(self):
        replay = self.hal().replay_smb_latch
        for raw in (0, 4, 8, 255):
            ok = replay(75, raw, (0,)*4, slot_present=True)
            self.assertEqual(ok['candidate_latch'], bool(raw & 4))
            self.assertFalse(any(ok[key] for key in ('release_allowed', 'independent_protection_verified',
                             'hardware_feedback_verified', 'shunt_verified', 'device_present_verified')))
        for i in range(4):
            errors = tuple(int(j == i) for j in range(4))
            self.assertIsNone(replay(75, 4, errors, slot_present=True)['candidate_latch'])
        for subtype, slot in [(74, True), (75, False)]:
            self.assertIsNone(replay(subtype, 4, (0,)*4, slot_present=slot)['candidate_latch'])

    def test_outer_success_does_not_confirm_gauge_initialization(self):
        replay = self.hal().replay_gauge_status
        for caller in ('property38', 'stub'):
            for gate, status in [(False, None), (True, 0), (True, 513)]:
                result = replay(caller, 0, status, gate=gate)
                self.assertEqual(result['outer_status'], 0)
                self.assertEqual(result['stub_status'], (status or 0) if caller == 'stub' else None)
                self.assertFalse(result['gauge_verified'] or result['release_allowed'] or result['outer_checked_init'])
            with self.assertRaises(ValueError):
                replay(caller, 0, 0, gate=False)

    def test_glink_identifier_wrap_and_peer_reuse(self):
        replay = self.hal().replay_glink_id_reuse
        first = replay(65535, set(), 9, old_local=1, old_remote=9)
        self.assertEqual(first['next_cursor'], 65536)
        self.assertFalse(first['late_ack_matches_new'])
        self.assertTrue(first['late_close_matches_new'])
        wrapped = replay(first['next_cursor'], {1}, 8, old_local=2, old_remote=9)
        self.assertEqual(wrapped['local_id'], 2)
        self.assertTrue(wrapped['late_ack_matches_new'])
        self.assertFalse(wrapped['late_close_matches_new'] or wrapped['generation_verified'] or wrapped['release_allowed'])
        busy = replay(3, set(), 9, old_local=1, old_remote=9, peer_busy=True)
        self.assertIsNone(busy['remote_id'])
        self.assertFalse(busy['late_close_matches_new'])
        full = replay(3, set(range(1, 65536)), 9, old_local=1, old_remote=2)
        self.assertIsNone(full['local_id'])
        self.assertEqual(full['next_cursor'], 3)
        with self.assertRaises(ValueError):
            replay(1, {0}, 9, old_local=1, old_remote=2)

    def test_pmic_identity_requires_both_static_nodes_and_no_live_claim(self):
        protection = self.trees['topology']['protection']
        protection['pmic_nodes'].reverse()
        with self.assertRaisesRegex(ValueError, 'PMIC identity'):
            self.hal()
        protection['pmic_nodes'].reverse()
        protection['remote_model_verified'] = True
        with self.assertRaisesRegex(ValueError, 'PMIC identity'):
            self.hal()

    def test_distinct_pmic_scan_indices(self):
        replay = self.hal().replay_pmic_scan
        sid0 = bytes(5)+bytes([74, 0])
        sid7 = bytes(5)+bytes([76, 1])
        result = replay({0: sid0, 7: sid7})
        self.assertEqual((result['scale_argument'], result['icl_argument']), (0x86bf, 0x2952))
        self.assertFalse(result['live_binding_verified'] or result['shunt_verified'] or result['release_allowed'])
        self.assertIsNone(replay({0: sid7})['icl_argument'])
        self.assertIsNone(replay({7: sid7})['scale_argument'])
        for bad in ({0: sid0, 1: sid7}, {7: bytes(7)}, {7: None}, {14: sid0}, {7: sid7[:6]+b'\xff'}):
            with self.assertRaises(ValueError):
                replay(bad)

    def test_collapse_callback_aliases_and_failed_setter(self):
        replay = self.hal().replay_collapse_cache
        for mask in (2, 4, 8):
            fault = [('irq', mask, False)]
            self.assertTrue(replay('qbg', fault)['cached'])
            for sentinel in (-1, 0):
                self.assertTrue(replay('qbg', fault+[('pd', sentinel, True)])['cached'])
            for path, arg in [('usb', 2500), ('pd', 2000)]:
                result = replay('qbg', fault+[(path, 2500, False)])
                self.assertEqual(result['icl_attempts'], [(arg, False)])
                self.assertFalse(result['cached'] or result['input_cutoff_verified'] or result['release_allowed'])
                self.assertIsNone(result['voltage_recovered'])
        with self.assertRaises(ValueError):
            replay('external', [('irq', 4, True)])
        self.assertTrue(replay('external', [('pd', 100, True), ('irq', 2, True)])['cached'])
        self.assertIsNone(replay('external', [])['cached'])

    def test_gauge_failure_and_unknown_id_fallback(self):
        replay = self.hal().replay_gauge_detection
        self.assertIsNone(replay(22825, 513, [])['table_register'])
        for attempts in ([None], [0], [123]*5, [123, None, None, None, None]):
            result = replay(22877, 0, attempts)
            self.assertEqual(result['saved_status'], 0)
            self.assertEqual(result['table_register'], 0x14)
            self.assertIsNone(result['candidate_register'])
            self.assertFalse(result['active_gauge_verified'] or result['release_allowed'])
        final = replay(22825, 0, [123]*4+[0xa5ff])
        self.assertEqual((final['retries'], final['candidate_register']), (4, 12))
        for invalid in ([0, 123], [123], [123]*6, [0x421, None], [], [True]):
            with self.assertRaises(ValueError):
                replay(22825, 0, invalid)

    def test_glink_close_ids_are_independent(self):
        replay = self.hal().replay_endpoint_close
        close = replay(['close_tx_error'])
        self.assertEqual(close['actions'], ['cancel_work_sync', 'unregister_rpmsg', 'ack_failed',
                                            'remove_remote', 'put_remote'])
        self.assertTrue(close['local_mapped'])
        self.assertFalse(close['remote_mapped'])
        self.assertEqual(replay(['close_ack'])['actions'],
                         ['wake', 'remove_local', 'clear_280', 'clear_393', 'put_local'])
        for order in (['close', 'close_ack'], ['close_ack', 'close']):
            done = replay(order*2, rpmsg_present=False)
            self.assertNotIn('unregister_rpmsg', done['actions'])
            self.assertEqual(done['actions'].count('put_local'), 1)
            self.assertEqual(done['actions'].count('put_remote'), 1)
            self.assertFalse(any(done[key] for key in ('remote_mapped', 'local_mapped',
                                                        'callbacks_drained', 'release_allowed')))
        with self.assertRaises(ValueError):
            replay(['reset'])

    def test_early_retirement_queues_before_reader_exit(self):
        replay = self.hal().replay_probe_retirement
        events = ['enable_retirement', 'rcu_callback']
        queued = replay('early', events)
        self.assertEqual(queued['array_state'], 'srcu')
        self.assertTrue(queued['srcu_reader_running'])
        with self.assertRaises(ValueError):
            replay('early', events+['srcu_callback'])
        done = replay('early', events+['reader_return', 'srcu_callback'])
        self.assertEqual(done['array_state'], 'freed')
        self.assertFalse(done['release_allowed'])
        for path in ('stub', 'replacement'):
            with self.assertRaises(ValueError):
                replay(path, ['enable_retirement'])

    def test_project_mapping_rejects_swapped_overlays(self):
        boards = self.trees['candidates']
        boards['board3.dtbo'], boards['board23.dtbo'] = boards['board23.dtbo'], boards['board3.dtbo']
        with self.assertRaisesRegex(ValueError, 'project mapping'):
            self.hal()

    def test_project_does_not_select_a_gauge_register_alone(self):
        replay = self.hal().replay_gauge_register
        for project in (22825, 22877):
            for identifier, expected in [(0x421, 16), (0x602, 20), (0xa5ff, 12), (0xffa5, 12), (0, None)]:
                result = replay(project, identifier)
                self.assertEqual(result['candidate_register'], expected)
                self.assertFalse(result['active_gauge_verified'] or result['release_allowed'])
        with self.assertRaises(ValueError):
            replay(22851, 0x421)

    def test_sdam_scan_index_and_model(self):
        replay = self.hal().replay_sdam_device
        for index, model, base, argument in [(0, 47, 0, None), (7, 74, 7, 0x86bf),
                (10, 76, 10, 0x86bf), (11, 76, None, None), (7, 71, None, None)]:
            result = replay(index, bytes(5)+bytes([model, 0]))
            self.assertEqual((result['base_slave'], result['scale_argument']), (base, argument))
            self.assertEqual(result['slave_count'], 2)
            self.assertFalse(result['physical_shunt_verified'] or result['input_verified'] or result['release_allowed'])
        self.assertEqual(replay(7, bytes(5)+bytes([76, 1]))['slave_count'], 1)
        for index, data in [(14, bytes(7)), (0, bytes(6)), (True, bytes(7))]:
            with self.assertRaises(ValueError):
                replay(index, data)

    def test_usb_and_sdam_share_only_one_candidate_model(self):
        replay = self.hal().replay_sdam_device
        shared = []
        for model in range(256):
            device = replay(7, bytes(5)+bytes([model, 1]))
            if device['icl_argument'] and device['scale_argument']:
                shared.append(model)
            if model in (60, 68):
                self.assertIsNone(device['icl_argument'])
        self.assertEqual(shared, [76])
        self.assertEqual(replay(7, bytes(5)+bytes([76, 2]))['icl_argument'], 0x2952)
        self.assertEqual(replay(7, bytes(5)+bytes([46, 2]))['icl_argument'], 0x1370)

    def test_config_read_and_cached_collapse_cannot_confirm_shutdown(self):
        replay = self.hal().replay_icl_config
        for address, expected in [(0x1370, 50), (0x2952, 6450)]:
            for ok in (True, False):
                for cached in (True, False):
                    result = replay(address, 129, read_ok=ok, collapse_cached=cached)
                    self.assertEqual(result['config_value'], expected if ok else None)
                    self.assertIsNone(result['effective_limit_ma'])
                    self.assertFalse(result['release_allowed'] or result['hardware_feedback_verified']
                                     or result['independent_protection_verified'])
        with self.assertRaises(ValueError):
            replay(0x86bf, 1, read_ok=True, collapse_cached=False)

    def test_late_completion_after_reset(self):
        replay = self.hal().replay_endpoint_reset
        for matched in (True, False):
            waits = [280] if matched else [280, 312]
            result = replay(matched=matched, notifications=[(280, 'old'), (280, 'new'), (312, 'new')], queued=True)
            self.assertEqual(result['cleared'], waits)
            self.assertEqual(result['stale_waits'], [280])
            self.assertTrue(result['callback_installed'])
            self.assertFalse(result['release_allowed'] or result['live_generation_verified'])
            self.assertFalse(replay(matched=matched, notifications=[(312, 'old')], queued=False)['callback_installed'])
        self.assertFalse(replay(matched=False, notifications=[(280, 'new')], queued=False)['callback_installed'])
        with self.assertRaises(ValueError):
            replay(matched=True, notifications=[(393, 'new')], queued=False)

    def test_probe_retirement_requires_both_callbacks(self):
        replay = self.hal().replay_probe_retirement
        for path, state in [('early', 'held'), ('stub', 'in_place'), ('replacement', 'rcu')]:
            result = replay(path, [])
            self.assertEqual(result['array_state'], state)
            self.assertTrue(result['srcu_reader_running'])
            self.assertFalse(result['release_allowed'] or result['all_callbacks_drained'])
        for path, events in [('stub', ['rcu_callback']), ('early', ['rcu_callback']),
                             ('replacement', ['reader_return', 'srcu_callback']),
                             ('replacement', ['rcu_callback', 'srcu_callback'])]:
            with self.assertRaises(ValueError):
                replay(path, events)
        done = replay('replacement', ['rcu_callback', 'reader_return', 'srcu_callback'])
        self.assertEqual(done['array_state'], 'freed')
        self.assertFalse(done['release_allowed'] or done['all_callbacks_drained'])

    def test_incomplete_remote_report_is_rejected(self):
        hal = self.hal()
        for key in record('odm')['remote_current']:
            evidence = record('odm')
            del evidence['remote_current'][key]
            with self.assertRaisesRegex(ValueError, 'incomplete ADSP current evidence'):
                hal.review_odm(evidence)
        del evidence['remote_current']
        with self.assertRaisesRegex(ValueError, 'incomplete ADSP current evidence'):
            hal.review_odm(evidence)

    def test_remote_logs_cannot_establish_input_protection(self):
        hal = self.hal()
        for key, value in [('usb_iin_adc_log_unit', 'uA'), ('battery_status_log_unit', 'mA'),
                           ('partition_sha256', ''), ('sha256', ''), ('bcc_unit_verified', True),
                           ('sample_source_verified', True), ('independent_protection_verified', True),
                           ('aicl_descriptor', [0x2962, 255]), ('smb_ocp_candidate', [75, 0x3010, 7]),
                           ('project_candidates', [22825]), ('gauge_registers', [12]),
                           ('sdam_address_offset', 5), ('icl_config_reads', [[0x1370, 255]]),
                           ('rsns_models', [47]), ('rsns_tenths', [1]), ('ocp_target', 'input'),
                           ('hardware_feedback_verified', True), ('bcc_current_multiplier', 1000),
                           ('shunt_verified', True)]:
            evidence = record('odm')
            evidence['remote_current'][key] = value
            with self.assertRaisesRegex(ValueError, 'ADSP current'):
                hal.review_odm(evidence)

    def test_duplicate_enable_after_nested_failure(self):
        replay = self.hal().replay_scheduler_retry
        for outer in ('enabled', 'disable', 'attach_error'):
            result = replay([1, 2], 'sched_wakeup_new', outer)
            self.assertEqual(result['remaining'], [1, 1])
            self.assertEqual(result['retry_attempts'], [] if outer == 'enabled' else
                             ['sched_wakeup', 'sched_wakeup_new', 'sched_switch'])
            self.assertFalse(result['registration_verified'] or result['release_allowed'])

    def test_cooling_sysfs_after_trip_unbind(self):
        replay = self.hal().replay_cooling_remove
        before = ['put_cell', 'unbind_trip']
        after = ['remove_groups', 'free_stats', 'put_device']
        result = replay(before+['begin_set', 'end_set']+after)
        self.assertEqual(result['phase'], 'released')
        self.assertTrue(result['overlap'])
        self.assertFalse(result['write_allowed'] or result['quiescence_verified'])
        for bad in (['remove_groups', 'begin_set'], ['free_stats'], ['remove_groups', 'put_device']):
            with self.assertRaises(ValueError):
                replay(before+bad)

    def test_glink_pending_coalescing_and_running_requeue(self):
        replay = self.hal().replay_rx_pending
        events = ['publish', 'publish', 'start', 'publish', 'unregister_rpmsg', 'finish']
        result = replay(events)
        self.assertEqual(result['queue_results'], [True, False, True])
        self.assertEqual((result['consumed'], result['outstanding']), (2, 1))
        self.assertTrue(result['pending'])
        drained = replay(events+['start', 'finish'])
        self.assertEqual(drained['consumed'], 3)
        self.assertFalse(drained['callback_drain_verified'] or drained['release_allowed'])
        with self.assertRaises(ValueError):
            replay(events+['publish'])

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
