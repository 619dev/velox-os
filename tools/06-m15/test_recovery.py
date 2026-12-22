import unittest
from unittest.mock import Mock, patch

from ready import ready
from board_gate import Locked, wait_ready, clean_policy, check_observations
from tpm_status import Status


def state(n):
    return Status(n, 3, 1000, n >= 3)


class Recovery(unittest.TestCase):
    def test_complete_wait(self):
        sleeps = []
        result = wait_ready("test", 30, drain=True, now=lambda: sum(sleeps),
                            sleep=sleeps.append, read=Mock(side_effect=list(map(state, [3, 2, 1, 0]))))
        self.assertEqual(result, state(0))
        self.assertEqual(sleeps, [10, 10, 10])

    def test_partial_recovery(self):
        for n in [1, 2, 3]:
            with self.assertRaises(Locked):
                wait_ready("test", 0, drain=True, read=lambda _: state(n))

    def test_policy_changed(self):
        with self.assertRaises(ValueError):
            wait_ready("test", 30, drain=True, sleep=lambda _: None,
                       read=Mock(side_effect=[state(2), Status(0, 4, 1000, False)]))

    @patch("ready.clock_info", side_effect=[1, 2])
    @patch("ready.wait_ready", return_value=state(0))
    def test_reset(self, wait, clock):
        with self.assertRaises(ValueError):
            ready("test", 0)

    @patch("ready.clock_info", return_value=1)
    @patch("ready.wait_ready", side_effect=[state(0), state(1)])
    def test_new_failure(self, wait, clock):
        with self.assertRaises(Locked):
            ready("test", 0)

    def test_observation(self):
        policy = clean_policy(state(0))
        obs = dict(lockout=policy)
        captures = [(dict(observations=[obs]), [])]
        check_observations(captures, policy)
        for invalid in [None, dict(policy, count=False), dict(policy, count=1), dict(policy, limit=5)]:
            obs["lockout"] = invalid
            with self.assertRaises(ValueError):
                check_observations(captures, policy)

    def test_reject_changed_trace(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from preflight import recovery
        source = Path(__file__).resolve().parents[2] / "docs/06-m15/verified.txt"
        with TemporaryDirectory() as folder:
            path = Path(folder) / "trace"
            for old, new in [("extra-cut 1 0", "extra-cut 3 1"), ("drained 0", "drained 1"),
                             ("total_wait_s 3002", "total_wait_s 1001")]:
                path.write_text(source.read_text().replace(old, new))
                with self.assertRaises(ValueError):
                    recovery(path, False)
