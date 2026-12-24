"""Host-only tests for buffer visibility, masking, topic dispatch and property scope."""
from itertools import product
import unittest

from controller.cleanup import replay_output
from controller.consumers import replay_copyback, replay_mask, replay_output_chain
from test_protection import record


class ConsumerTests(unittest.TestCase):
    def test_data_visibility_depends_on_first_sample(self):
        for before, after in product((0, -110, -5), repeat=2):
            result = replay_copyback(1, b'old', b'new', before, after)
            self.assertEqual(result['caller'], b'old' if before else b'new')
            self.assertEqual(result['subsequent_error'], after)
            self.assertTrue(result['freed_temporary'])
            self.assertFalse(result['dma_idle_verified'])

    def test_direct_read_and_write_bypass_copyback(self):
        direct = replay_copyback(513, b'old', b'new', -110, -110)
        self.assertFalse(direct['copied'] or direct['freed_temporary'])
        self.assertEqual(direct['caller'], b'new')
        write = replay_copyback(0, b'old', b'new', 0, 0)
        self.assertFalse(write['copied'])
        self.assertEqual(write['caller'], b'old')

    def test_invalid_dma_scenarios(self):
        for data in (b'', b'x', b'long'):
            with self.assertRaises(ValueError):
                replay_copyback(1, b'old', data, 0, 0)
        with self.assertRaises(ValueError):
            replay_copyback(1, b'old', b'new', False, 0)

    def test_mask_failure_can_leave_software_bit_set(self):
        result = replay_mask(True, True, False, -110)
        self.assertTrue(result['attempted'] and result['software_masked'] and result['failed'])
        self.assertFalse(result['hardware_verified'] or result['pending_work_drained'])
        self.assertFalse(replay_mask(True, True, result['software_masked'], None)['attempted'])

    def test_other_action_and_inactive_irq(self):
        for last, started in [(True, False), (False, True)]:
            self.assertFalse(replay_mask(last, started, False, None)['attempted'])
            with self.assertRaises(ValueError):
                replay_mask(last, started, False, 0)

    def test_error_topic_and_item_match(self):
        trace = record('observe')['effects']['charging']
        item = trace['message']
        self.assertEqual(item['item'], trace['abnormal']['error_item'])
        self.assertEqual((item['topic'], item['subscriber'], item['type']), ('error', 'track', 1))
        self.assertFalse(item['delivery_verified'] or item['persistence_excluded'])

    def test_property_namespaces(self):
        glink = record('charge')['charger']['glink']
        self.assertNotEqual(glink['battery_set_opcode'], glink['usb_set_opcode'])
        trace = record('observe')['effects']['feedback']
        self.assertEqual(trace['output']['battery_index'], trace['output_properties']['alternate'])
        self.assertEqual(len(trace['output']['usb_setters_same_index']), 2)

    def test_echo_is_inverted_by_wrapper(self):
        for suspend in (True, False):
            query = replay_output(suspend, 0, 'property24', int(not suspend))
            wrapped = replay_output_chain([int(query['returned_bit'])])
            self.assertEqual(wrapped['reported_enabled'], suspend)
            self.assertFalse(wrapped['fresh_verified'] or wrapped['hardware_verified'])

    def test_virtual_and_branch(self):
        self.assertFalse(replay_output_chain([1, 2])['reported_enabled'])
        self.assertTrue(replay_output_chain([1, 0])['reported_enabled'])
        for words in ([], [True], [-1]):
            with self.assertRaises(ValueError):
                replay_output_chain(words)

    def test_kernel_input_literals(self):
        from controller.recovery import sense_literals
        blob = b'CarrierSenseErrors\0board,Rsense\0iin_ratio\0vendor,shunt-uohm\0'
        self.assertEqual(sense_literals(blob), [b'board,Rsense', b'iin_ratio', b'vendor,shunt-uohm'])
