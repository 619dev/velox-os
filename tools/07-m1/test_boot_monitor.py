# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import Mock, patch

from boot_observer import monitor
from test_boot_observer import BEFORE, LOADER, RUN, CLOSE, gadget
from test_usb_watch import node


class BootMonitorTests(unittest.TestCase):
    def replay(self, frames, client):
        now = [0.]

        def step(seconds):
            now[0] += seconds
            if len(frames) > 1:
                frames.pop(0)

        with patch("boot_observer.query") as query, patch("acm.mac.receive", return_value=CLOSE) as receive, \
                patch("boot_observer.returned", return_value=True):
            report = monitor(BEFORE, LOADER, RUN, client, scan=lambda: frames[0],
                             clock=lambda: now[0], pause=step, seconds=1)
        return report, query, receive

    def test_new_fastboot_must_wait_for_sdk(self):
        client = Mock()
        client.poll.return_value = None
        report, query, _ = self.replay([[node(3, 99)]], client)
        query.assert_not_called()
        self.assertEqual(report["sdk_status"], "pending")
        self.assertEqual(report["outcome"], "timeout_fastboot_interface")

    def test_release_allows_read_only_check(self):
        client = Mock()
        client.poll.side_effect = [None, 1, 1]
        report, query, _ = self.replay([[node(3, 99)]], client)
        query.assert_called_once()
        self.assertEqual(report["outcome"], "bootloader")
        self.assertEqual(report["sdk_status"], "error")

    def test_early_receipt_independent_of_exit(self):
        android = dict(node(), **{"USB Serial Number": BEFORE.serial})
        for code, status in ((None, "pending"), (1, "error"), (0, "accepted")):
            client = Mock()
            client.poll.return_value = code
            report, query, receive = self.replay([[node(3, 90)], [], [gadget()], [android]], client)
            receive.assert_called_once()
            query.assert_not_called()
            client.wait.assert_not_called()
            self.assertEqual(report["receipt"], "close_accepted")
            self.assertTrue(report["android_return_verified"])
            self.assertFalse(report["native_boot_verified"])
            self.assertEqual(report["sdk_status"], status)
