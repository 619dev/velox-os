import contextlib
import io
import unittest
from unittest.mock import Mock, patch
from gate import decode, read, wait_zero


def packet(count, flags=0):
    result = bytearray.fromhex("80010000009b00000000010000000600000011")
    for offset in range(17):
        result += (512 + offset).to_bytes(4, 'big')
        value = {0: flags, 14: count, 15: 3, 16: 1000}.get(offset, 0)
        result += value.to_bytes(4, 'big')
    return result


class Reboot(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_public_fields(self):
        self.assertEqual(decode(packet(2)), (2, False, 3, 1000))
        self.assertEqual(decode(packet(0, 512)), (0, True, 3, 1000))

    def test_malformed(self):
        for offset in [0, 5, 9, 10, 14, 18, 22, 142]:
            data = packet(0)
            data[offset] = 255
            with self.assertRaises(ValueError):
                decode(data)

    def test_wait(self):
        sleeps = []
        states = [packet(3, 512), packet(2), packet(1), packet(0), packet(1), packet(0), packet(0)]
        sample = Mock(side_effect=list(map(decode, states)))
        wait_zero(sample, lambda: sum(sleeps), sleeps.append)
        self.assertEqual(sleeps, [10]*4)
        self.assertEqual(sample.call_count, 7)

    def test_timeout(self):
        sleeps = []
        with self.assertRaises(TimeoutError):
            wait_zero(lambda: decode(packet(0, 512)), lambda: sum(sleeps), sleeps.append)
        self.assertEqual(sum(sleeps), 3600)

    def test_policy_change(self):
        with self.assertRaises(ValueError):
            wait_zero(Mock(side_effect=[(0, False, 3, 1000), (0, False, 4, 1000)]))

    @patch("gate.os.write", return_value=16)
    @patch("gate.os.read", return_value=bytes(16))
    @patch("gate.os.urandom", return_value=b'x'*16)
    def test_stale_reply(self, random, receive, send):
        with self.assertRaises(ValueError):
            read(3, True)

    @patch("gate.os.write", return_value=22)
    @patch("gate.os.read", return_value=packet(1))
    def test_direct(self, receive, send):
        self.assertEqual(read(3, False), (1, False, 3, 1000))
        self.assertEqual(send.call_args.args[1].hex(), "8001000000160000017a000000060000020000000011")

    @patch("crosscheck.clock_info", return_value={"reset_count": 7})
    @patch("crosscheck.status")
    @patch("crosscheck.pin", return_value=bytes(32))
    @patch("crosscheck.read")
    def test_board_cross_check(self, raw, pin, status, clock):
        import crosscheck as board
        from tpm_status import Status
        status.return_value = Status(0, 3, 1000, False)
        raw.return_value = (0, False, 3, 1000)
        profile = dict(generation=2, odd_nv_name="odd")
        self.assertFalse(board.verify(profile, 3)["release_approved"])
        pin.reset_mock()
        raw.return_value = (1, False, 3, 1000)
        with self.assertRaises(ValueError):
            board.verify(profile, 3)
        pin.assert_not_called()
