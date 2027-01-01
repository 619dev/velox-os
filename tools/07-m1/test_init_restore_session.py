# SPDX-License-Identifier: AGPL-3.0-only
from contextlib import ExitStack
import hashlib
from subprocess import CompletedProcess, TimeoutExpired
import unittest
from unittest.mock import patch

from cold_return import Endpoint
import init_restore_session as session
from init_restore import SIZE
from rehearse import record

ACK = ("Sending 'init_boot_b' (8192 KB)                    OKAY [  0.006s]\n"
       "Writing 'init_boot_b'                              OKAY [  0.000s]\n"
       "Finished. Total time: 0.006s\n")
APPROVAL = "RESTORE ORIGINAL init_boot_b ONCE"


class SessionTests(unittest.TestCase):
    raw = bytes(SIZE)
    before = Endpoint("simulated", 12, 1, "transport_id:1")
    pin = ("simulated", 12, 2)

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        entry = dict(size=SIZE, sha256=hashlib.sha256(self.raw).hexdigest())
        for key, value in dict(prepare=({}, {"init_boot": entry}), source=(self.raw, entry),
                               observe=record("return-baseline"), endpoint=self.before, identify=self.pin,
                               inspect={"restore_verified": False},
                               sdk=CompletedProcess([], 0, record("fastboot-loopback")["client"], ""),
                               after_return={"original_b_state_verified": True}).items():
            setattr(self, key, stack.enter_context(patch.object(session, key, return_value=value)))
        self.run = stack.enter_context(patch.object(session.subprocess, "run",
                                                    return_value=CompletedProcess([], 0, "", ACK)))
        self.trial = session.RescueSession(None, None)

    def test_exact_target_one_shot_and_readback(self):
        self.assertRaises(ValueError, self.trial.verify_return)
        result = self.trial.restore_once(authorization=APPROVAL)
        self.assertTrue(result["readback_pending"])
        self.assertFalse(result["restore_verified"])
        self.assertRaises(ValueError, self.trial.restore_once, authorization=APPROVAL)
        self.run.assert_called_once()
        args = self.run.call_args.args[0]
        self.assertEqual(args[:-1], [session.CLIENT, "-s", self.pin[0], "flash", "init_boot_b"])
        self.assertFalse(args[-1].exists())
        self.assertTrue(self.trial.verify_return()["original_b_state_verified"])
        self.assertRaises(ValueError, self.trial.verify_return)

    def test_wrong_permission(self):
        for value in (None, True, "RESTORE", APPROVAL+" "):
            self.assertRaises(ValueError, self.trial.restore_once, authorization=value)
        self.sdk.assert_not_called()
        self.run.assert_not_called()

    def test_mismatch_blocks_send(self):
        for other in (("other", 12, 2), ("simulated", 13, 2), ("simulated", 12, 1)):
            self.identify.return_value = other
            trial = session.RescueSession(None, None)
            self.assertRaises(ValueError, trial.restore_once, authorization=APPROVAL)
        self.identify.side_effect = [self.pin, ("simulated", 12, 3)]
        self.assertRaises(ValueError, self.trial.restore_once, authorization=APPROVAL)
        self.run.assert_not_called()

    def test_baseline_mismatch(self):
        self.observe.return_value = dict(record("return-baseline"), gpt_exact=False)
        self.assertRaises(ValueError, session.RescueSession, None, None)
        self.run.assert_not_called()

    def test_timeout_never_retries(self):
        self.run.side_effect = TimeoutExpired(["private"], 60)
        self.assertRaisesRegex(ValueError, "unknown restore", self.trial.restore_once, authorization=APPROVAL)
        self.assertRaises(ValueError, self.trial.restore_once, authorization=APPROVAL)
        self.run.assert_called_once()
        self.after_return.return_value = {"original_b_state_verified": False}
        self.assertRaises(ValueError, self.trial.verify_return)

    def test_altered_backup(self):
        self.trial._raw = b"x"+self.raw[1:]
        self.assertRaises(ValueError, self.trial.restore_once, authorization=APPROVAL)
        self.run.assert_not_called()

    def test_ambiguous_ack(self):
        for text in (ACK.replace("_b", "_a"), ACK.replace("8192", "8191"), ACK+"FAILED",
                     ACK+ACK, ACK.split("\n", 1)[1], ACK.replace("Writing", "Erasing")):
            self.assertFalse(session.acknowledged(CompletedProcess([], 0, "", text)))
        self.assertFalse(session.acknowledged(CompletedProcess([], 1, "", ACK)))
