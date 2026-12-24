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
        actions = ['block_publication', 'sync_irq', 'drain_tasklet', 'stop_requested',
                   'unsubscribe', 'join_dispatch', 'thread_exited', 'cancel_work_sync']
        steps = [(9, action) for action in actions]
        self.assertTrue(shutdown(9, steps))
        for i in range(len(steps)):
            self.assertFalse(shutdown(9, steps[:i]+steps[i+1:]))
            self.assertFalse(shutdown(9, steps[:i]+[(8, actions[i])]+steps[i+1:]))
        for i, j in [(0, 1), (1, 2), (4, 5), (5, 6), (6, 7)]:
            swapped = steps.copy()
            swapped[i], swapped[j] = swapped[j], swapped[i]
            self.assertFalse(shutdown(9, swapped))
        for late in ('event31', 'thread_wake', 'queue_work', 'terminate_all'):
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
