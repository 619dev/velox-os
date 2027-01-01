import socket
import time
import unittest
from unittest.mock import Mock, patch

from acm.host_check import finish_console
from acm.live import Stream, exchange
from rehearse import record
from udc_status import analyze

RUN = b"a"*32
NONCE = b"b"*32
HELLO = b"VX1 HELLO " + RUN + b"\n"
READY = b"VX1 READY " + RUN + b" " + NONCE + b"\n"
DONE = b"VX1 DONE " + NONCE + b"\n"


CLOSED = b"VX1 CLOSED " + RUN + b" " + NONCE + b"\n"


class LiveReceiptTest(unittest.TestCase):
    def attempt(self, frames, nonce=NONCE, pending=b""):
        self.wire = Mock(pending=pending)
        self.wire.line.side_effect = frames
        with patch("acm.live.secrets.token_hex", return_value=nonce.decode()):
            return exchange(self.wire, RUN.decode(), 10)

    def test_success(self):
        result = self.attempt([HELLO, READY, DONE])
        self.assertEqual(result, record("live")["cases"]["normal"])
        self.assertEqual([call.args[0] for call in self.wire.send.call_args_list],
                         [b"VX1 PING " + NONCE + b"\n", b"VX1 ACK " + NONCE + b"\n"])

    def test_usb_close_only_after_matching_done(self):
        for final in (DONE, DONE.replace(NONCE, RUN)):
            wire = Mock(pending=b"")
            wire.line.side_effect = [HELLO, READY, final, CLOSED]
            with patch("acm.live.secrets.token_hex", return_value=NONCE.decode()):
                if final == DONE:
                    result = exchange(wire, RUN.decode(), 10, confirm_close=True)
                    self.assertTrue(result["close_accepted"] and result["release_sent"])
                    self.assertEqual([c.args[0] for c in wire.send.call_args_list[-2:]],
                                     [b"VX1 CLOSE " + RUN + b" " + NONCE + b"\n",
                                      b"VX1 RELEASE " + NONCE + b"\n"])
                else:
                    with self.assertRaises(ValueError):
                        exchange(wire, RUN.decode(), 10, confirm_close=True)
                    self.assertEqual(wire.send.call_count, 2)

    def test_close_requires_device_reply(self):
        for final in (CLOSED.replace(RUN, NONCE), CLOSED.replace(NONCE, RUN), CLOSED[:-1],
                      DONE, EOFError(), TimeoutError()):
            wire = Mock(pending=b"")
            wire.line.side_effect = [HELLO, READY, DONE, final]
            with self.subTest(final=final), patch("acm.live.secrets.token_hex", return_value=NONCE.decode()):
                with self.assertRaises((ValueError, EOFError, TimeoutError)):
                    exchange(wire, RUN.decode(), 10, confirm_close=True)
                self.assertEqual(wire.send.call_count, 3)
                wire.send.assert_called_with(b"VX1 CLOSE " + RUN + b" " + NONCE + b"\n", 10)

    def test_stale_and_out_of_order(self):
        for frames, sent in (([HELLO.replace(RUN, NONCE)], 0),
                             ([HELLO, READY.replace(NONCE, RUN)], 1),
                             ([HELLO, READY.replace(RUN, NONCE)], 1),
                             ([HELLO, READY, DONE.replace(NONCE, RUN)], 2)):
            with self.subTest(frames=frames), self.assertRaises(ValueError):
                self.attempt(frames)
            self.assertEqual(self.wire.send.call_count, sent)

    def test_early_bytes_and_reused_challenge(self):
        for args in (dict(pending=READY), dict(nonce=RUN)):
            with self.assertRaises(ValueError):
                self.attempt([HELLO], **args)
            self.wire.send.assert_not_called()

    def test_console_boundary(self):
        for prefix in (b"", b"\r\n", b"\r\n\r\n", b"other\n", b"\n", b"VX1 BAD\n"):
            with self.subTest(prefix=prefix):
                stream = Stream(-1, -1)
                stream.pending.extend(prefix + HELLO)
                deadline = time.monotonic()+2
                finish_console(stream, deadline)
                self.assertEqual(stream.line(deadline) == HELLO, prefix in (b"", b"\r\n"))
        stream = Stream(-1, -1)
        stream.pending.extend(b"\r\n" + HELLO + READY)
        finish_console(stream, deadline)
        with self.assertRaises(ValueError):
            exchange(stream, RUN.decode(), deadline)

    def test_stream_bounds(self):
        rx, tx = socket.socketpair()
        with rx, tx:
            stream = Stream(rx.fileno(), rx.fileno())
            deadline = time.monotonic()+2
            tx.sendall(HELLO + DONE)
            self.assertEqual(stream.line(deadline), HELLO)
            with self.assertRaises(TimeoutError):
                stream.line(0)
            self.assertEqual(stream.line(deadline), DONE)
            tx.shutdown(socket.SHUT_WR)
            with self.assertRaises(EOFError):
                stream.line(deadline)
            stream.pending.extend(b"x"*96)
            with self.assertRaises(ValueError):
                stream.line(deadline)

    def test_scope(self):
        for name in ("live", "board-live"):
            report = record(name)
            self.assertTrue(report["external_host"])
            self.assertFalse(report["physical_usb_verified"])
            self.assertFalse(report["native_boot_verified"])
        for case in ("storage", "wrong-slot"):
            self.assertFalse(record("board-live")["cases"][case]["receipt_sent"])

    def test_udc_snapshot(self):
        rows = ["1", "configured", "high-speed", "super-speed", "yes", "yes", "yes",
                "yes", "1", "0", "no", "configured", "high-speed"]
        self.assertEqual(analyze("\n".join(rows)), record("udc-status"))
        for index, value in ((0, "-1"), (3, "low-speed"), (6, "?"), (8, "1\n1"),
                             (11, "suspended"), (12, "full-speed")):
            changed = rows.copy()
            changed[index] = value
            with self.assertRaises(ValueError):
                analyze("\n".join(changed))
