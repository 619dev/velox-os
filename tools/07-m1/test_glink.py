"""Host-only negative cases for the pinned ICL tables and synthetic observations."""
from dataclasses import replace
import json
from pathlib import Path
import unittest

from controller.charge import jump, selector_entry
from controller.link import CurrentLimit, LimitReplay, Query, Reply, Route, SwitchSample

RECORD = Path(__file__).resolve().parents[2] / 'docs/07-m1'


class DispatchTests(unittest.TestCase):
    def test_selector_offsets(self):
        data = bytes([0, 1, 2, 3])
        self.assertEqual(jump(data, 1, 1, 1, 100), 108)
        self.assertEqual(jump(data, 0, 2, 1, 100), 100 + 4 * 0x302)
        for width, index in [(2, 2), (4, 0), (1, -1)]:
            self.assertRaises(ValueError, jump, data, 0, width, index, 0)

    def test_both_relocations_must_match(self):
        body = ('100: 90000000 adrp x0, 0 100: R_AARCH64_ADR_PREL_PG_HI21 .text+0xabc '
                '104: 91000000 add x0, x0, #0x0 104: R_AARCH64_ADD_ABS_LO12_NC .text+0xabc ')
        selector_entry(body, 0x100, 0xabc)
        self.assertRaises(ValueError, selector_entry, body.replace('abc', 'def', 1), 0x100, 0xabc)
        self.assertRaises(ValueError, selector_entry, body, 0x104, 0xabc)

    def test_board_and_module_ids_agree(self):
        board = json.loads((RECORD / 'controller-trees.json').read_text())['topology']
        charger = json.loads((RECORD / 'controller-charge.json').read_text())['charger']
        paths = charger['icl_dispatch']['paths']
        self.assertEqual(board['virtual_buck']['icl_ids'],
                         [paths[op]['function_id'] for op in ('set_icl', 'get_icl')])
        self.assertFalse(charger['icl_dispatch']['runtime_target_verified'])
        self.assertFalse(charger['glink']['effective_limit_verified'])
        checks = charger['usb_supply']['switch_checks']
        for candidate in checks['scan_volatile_candidates']:
            self.assertFalse(SwitchSample(Route.USB2, candidate, True).verifies(Route.USB2))


class ReplayTests(unittest.TestCase):
    good = Reply(0x32, 5, 123)

    def test_observation_is_not_independent_limit_evidence(self):
        replay = LimitReplay()
        replay.observe(replay.start(True), self.good)
        self.assertEqual(replay.sample, 123)
        self.assertFalse(CurrentLimit('glink', 123, 123, replay.sample).confirmed())
        self.assertIsNone(replay.start(False))
        self.assertIsNone(replay.sample)

    def test_wrong_or_missing_response(self):
        for reply in (None, replace(self.good, opcode=0x33), replace(self.good, index=4),
                      replace(self.good, status=1), replace(self.good, size=20),
                      replace(self.good, value=-1), replace(self.good, value=2**32)):
            with self.subTest(reply=reply):
                replay = LimitReplay()
                ticket = replay.start(True)
                replay.observe(ticket, reply)
                replay.observe(ticket, self.good)
                self.assertIsNone(replay.sample)
                self.assertTrue(replay.quarantined)

    def test_timeout_and_concurrent_calls(self):
        for timeout in (False, True):
            replay = LimitReplay()
            ticket = replay.start(True)
            if timeout:
                replay.invalidate()
            else:
                self.assertIsNone(replay.start(True))
            replay.observe(ticket, self.good)
            self.assertIsNone(replay.start(True))
            self.assertIsNone(replay.sample)

    def test_late_and_duplicate_response(self):
        for restart in (True, False):
            replay = LimitReplay()
            old = replay.start(True)
            replay.observe(old, self.good)
            if restart:
                replay.start(True)
            replay.observe(old, self.good)
            self.assertIsNone(replay.sample)
            self.assertTrue(replay.quarantined)

    def test_selector_and_channel_match_evidence(self):
        board = json.loads((RECORD / 'controller-trees.json').read_text())['topology']
        trace = json.loads((RECORD / 'controller-charge.json').read_text())['charger']['glink']
        self.assertIs(Query.from_board(board), Query.USB)
        self.assertEqual(board['usb2']['glink_channel'], [self.good.channel])
        self.assertEqual(trace['transport']['client_owner'], self.good.owner)
        self.assertEqual(trace['usb_get_opcode'], Query.USB.value)
        self.assertEqual(trace['alternate']['get_opcode'], Query.SOCCP.value)
        self.assertFalse(trace['transport']['remote_firmware_verified'])
        board['virtual_buck']['soccp_support'] = True
        self.assertIs(Query.from_board(board), Query.SOCCP)
        board['virtual_buck']['soccp_support'] = None
        self.assertRaises(ValueError, Query.from_board, board)

    def test_query_isolation(self):
        for query in Query:
            reply = replace(self.good, opcode=query.value)
            replay = LimitReplay(query)
            replay.observe(replay.start(True), reply)
            self.assertEqual(replay.sample, reply.value)
            self.assertFalse(CurrentLimit(query.name, 123, 123, replay.sample).confirmed())
            for other in Query:
                if other is query:
                    continue
                mismatch = LimitReplay(other)
                mismatch.observe(mismatch.start(True), reply)
                self.assertTrue(mismatch.quarantined)
                ticket = replay.start(True)
                replay.query = other
                replay.observe(ticket, replace(reply, opcode=other.value))
                self.assertIsNone(replay.sample)
                self.assertTrue(replay.quarantined)

    def test_source_mismatch(self):
        for query in Query:
            reply = replace(self.good, opcode=query.value)
            for bad in (replace(reply, channel='PMIC_LOGS_ADSP_APPS'), replace(reply, owner=0),
                        replace(reply, owner=float(reply.owner)), replace(reply, index=135),
                        replace(reply, opcode=0x300), replace(reply, status=1)):
                replay = LimitReplay(query)
                replay.observe(replay.start(True), bad)
                self.assertTrue(replay.quarantined)
                self.assertIsNone(replay.sample)

    def test_diagnostic_values_cannot_prove_usb2(self):
        for source in ('0x403', '0x415', 'sbu', 'register-scan'):
            for result in (True, 0xffff, 0, 1, 2, 3):
                self.assertFalse(SwitchSample(Route.USB2, source, result).verifies(Route.USB2))
