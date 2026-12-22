import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

from board_gate import check_resets, wait_ready, observe, series
from hardware import counter
from nv_guard import read_nv
from tpm_status import Locked, Status, parse

PROPERTIES = """  inLockout: 0
TPM2_PT_LOCKOUT_COUNTER: 0x2
TPM2_PT_MAX_AUTH_FAIL: 0x3
TPM2_PT_LOCKOUT_INTERVAL: 0x3E8
"""


class Gate(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse(PROPERTIES), Status(2, 3, 1000, False))
        self.assertTrue(parse(PROPERTIES.replace("0x2", "0x3")).locked)
        self.assertTrue(parse(PROPERTIES.replace("inLockout: 0", "inLockout: 1")).locked)
        for bad in ("", PROPERTIES * 2, PROPERTIES.replace("0x3\n", "0x0\n")):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_wait_budget(self):
        locked = Status(3, 3, 1000, True)
        ready = Status(2, 3, 1000, False)
        sleeps = []
        timer = lambda: sum(sleeps)
        state = Mock(side_effect=[locked, locked, ready])
        self.assertEqual(wait_ready("mock", 12, now=timer, sleep=sleeps.append, read=state), ready)
        self.assertEqual(sleeps, [10, 2])
        for budget in (0, 9):
            with self.assertRaises(Locked):
                wait_ready("mock", budget, now=timer, sleep=sleeps.append, read=lambda _: locked)
        with self.assertRaises(ValueError):
            wait_ready("mock", 3601)
        with self.assertRaises(TimeoutError):
            wait_ready("mock", 10, read=Mock(side_effect=TimeoutError))

    @patch("subprocess.run")
    def test_no_authorized_read_when_locked(self, run):
        name = "000b" + "1" * 64
        for reader, size, fields in ((counter, 8, "ownerwrite|nt=0x1|authread|written"),
                                     (read_nv, 32, "ownerwrite|authread|written")):
            run.reset_mock()
            public = f"  name: {name}\n    friendly: {fields}\n  size: {size}\n"
            run.side_effect = [SimpleNamespace(stdout=public.encode()),
                               SimpleNamespace(stdout=PROPERTIES.replace("0x2", "0x3").encode())]
            with self.assertRaises(Locked):
                reader(name, "test")
            self.assertEqual([call.args[0][0] for call in run.call_args_list],
                             ["tpm2_nvreadpublic", "tpm2_getcap"])

    def test_reset_sequence(self):
        entries = [dict(reset_count=i, restart_count=0, clock_safe=i != 2) for i in range(1, 5)]
        runs = [(dict(observations=entries[i:i+2]), []) for i in (0, 2)]
        self.assertEqual(check_resets(runs), (4, 1))
        for value in (2, True, -1, 2**32):
            entries[2]["reset_count"] = value
            with self.assertRaises(ValueError):
                check_resets(runs)

    @patch("board_gate.collect", return_value={})
    @patch("board_gate.clock_info", side_effect=[{"reset_count": 1}, {"reset_count": 2}])
    def test_changed_device(self, clock, collect):
        with self.assertRaises(ValueError):
            observe({})

    @patch("board_gate.check_series")
    @patch("board_gate.verify")
    @patch("board_gate.pin", return_value=b"x"*32)
    @patch("board_gate.clock_info", return_value={"reset_count": 5})
    def test_replayed_capture(self, clock, pin, verify, check):
        capture = dict(observations=[dict(reset_count=3, restart_count=0, clock_safe=True)])
        with self.assertRaises(ValueError):
            series(dict(odd_nv_name="odd"), [(capture, [])], None, None)
        verify.assert_not_called()
