import unittest

from rehearse import record
from target.boot_transport import after_return, audit, link_event, release_case


class TransportTests(unittest.TestCase):
    def test_service_status_boundaries(self):
        for ok in (0, 1, (1 << 63)-1):
            self.assertEqual(release_case(ok, ok),
                             dict(release_calls=["tx", "rx"], assumed_released=["tx", "rx"],
                                  cleanup_error=False, boot_linux_call=True))
            for err in (1 << 63, (1 << 64)-1):
                self.assertEqual(release_case(err, None),
                                 dict(release_calls=["tx"], assumed_released=[],
                                      cleanup_error=True, boot_linux_call=True))
                self.assertEqual(release_case(ok, err),
                                 dict(release_calls=["tx", "rx"], assumed_released=["tx"],
                                      cleanup_error=True, boot_linux_call=True))

    def test_missing_or_impossible_callbacks(self):
        for bad in (None, False, -1, 1 << 64):
            self.assertRaises(ValueError, release_case, bad, None)
            self.assertRaises(ValueError, release_case, 0, bad)
        self.assertRaises(ValueError, release_case, 1 << 63, 0)
        self.assertRaises(ValueError, audit, bytes(0x100000))

    def test_exit_byte(self):
        for flag in range(256):
            self.assertEqual(after_return(flag), "exit_path" if flag else "poll_event")
        for bad in (-1, 256, True, None):
            self.assertRaises(ValueError, after_return, bad)

    def test_reconnection_status(self):
        special = 0x8000000000000015
        for flag in (0, 1, 255):
            self.assertEqual(link_event(False, None, flag), after_return(flag))
            for status in (0, 1, (1 << 63)-1, special):
                self.assertEqual(link_event(True, status, flag), after_return(flag))
            for status in (1 << 63, special-1, special+1, (1 << 64)-1):
                self.assertEqual(link_event(True, status, flag), "event_error_exit")
        for args in ((False, 0, 0), (True, None, 0), (1, 0, 0), (True, -1, 0), (True, 1 << 64, 0)):
            self.assertRaises(ValueError, link_event, *args)

    def test_report_keeps_transport_unconfirmed(self):
        report = record("download")
        self.assertEqual(report["return_paths"]["command"]["boot_linux_returns"],
                         ["OKAY", "BootLinux", "command_return"])
        transport = report["transport"]
        self.assertEqual(transport["before_boot_linux"],
                         dict(success=release_case(0, 0), tx_error=release_case(1 << 63, None),
                              rx_error=release_case(0, 1 << 63)))
        self.assertEqual(transport["synchronous_return"],
                         dict(zero_flag="poll_event", nonzero_flag="exit_path"))
        for key in ("actual_exit_flag_verified", "usb_reinitialized_verified",
                    "next_command_verified", "independent_recovery_verified"):
            self.assertIs(transport[key], False)
