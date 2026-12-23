from contextlib import redirect_stdout
from io import StringIO
from threading import Event
import unittest
from unittest.mock import Mock, patch

import gated
from records22 import CPUS, check_buffer, check_rows, host_rows


class LaunchTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))

    def test_second_waits_for_verified_nv(self):
        events = []
        launched = Event()

        def worker(case, stop, *, observe, **kwargs):
            events.append(case)
            if case == "standard":
                self.assertFalse(observe("boot"))
                self.assertEqual(events, ["standard"])
                events.append("ready")
                self.assertTrue(observe("verified"))
                self.assertTrue(launched.wait(2))
            else:
                launched.set()
                self.assertTrue(observe("verified"))

        with patch.object(gated, "verified", side_effect=lambda log, pin: log == "verified"):
            gated.pair("max", None, b"", worker, 3)
        self.assertEqual(events, ["standard", "ready", "changed"])

    def test_live_nv_read_requires_the_pinned_digest(self):
        def packet(direction, data):
            return f" SWTPM_IO_{direction}: length {len(data)}\n" + "".join(
                " " + data[i:i+16].hex(" ") + "\n" for i in range(0, len(data), 16))

        nv = gated.nv
        pin = b"x" * 32
        status = (packet("Read", nv["proxy"]["gate"]["QUERY"]) +
                  packet("Write", nv["lab"]["packet"]("zero")))
        request = bytes.fromhex("8002 00000023 0000014e 40000001 01500020 "
                                "00000009 40000009 0000 00 0000 0020 0000")
        response = bytes.fromhex("8002 00000035 00000000 00000022 0020") + pin + bytes(5)
        log = ("Booting Linux on physical CPU\nvelox.tpm=required\n SWTPM_IO_Read: length 11\n "
               + gated.records["timing"]["SELFTEST"] + "\n SWTPM_IO_Write: length 10\n"
               " 80 01 00 00 00 0A 00 00 00 00\n" + nv["proxy"]["READY"] + "\n"
               + nv["lab"]["START"] + "\n" + status*2 + "M616 zero confirmed\n"
               + packet("Read", request) + packet("Write", response) + nv["READ"])
        self.assertTrue(gated.verified(log, pin))
        self.assertFalse(gated.verified(log[:-1], pin))
        for bad in (log.replace(status, "", 1), log.replace("01 50", "01 51"),
                    log.replace("78 78", "78 79", 1)):
            with self.assertRaises(ValueError):
                gated.verified(bad, pin)

        worker = Mock(side_effect=lambda case, stop, **kw: kw["observe"](log))
        with self.assertRaisesRegex(ValueError, "unexpected NV read"):
            gated.pair("max", None, bytes(32), worker, 2)
        self.assertEqual(worker.call_count, 1)

    def test_failure_before_nv(self):
        for error in (None, RuntimeError("first failure")):
            worker = Mock(side_effect=error)
            with self.assertRaisesRegex(RuntimeError, "first failure|without verified NV"):
                gated.pair("max", None, b"", worker, 2)
            self.assertEqual(worker.call_count, 1)

    def test_deadline_cancels_first(self):
        stopped = Event()

        def worker(case, stop, **kwargs):
            if stop.wait(2):
                stopped.set()

        with self.assertRaises(TimeoutError):
            gated.pair("max", None, b"", worker, .05)
        self.assertTrue(stopped.is_set())

    def test_failed_peer_cancels_hash(self):
        stopped = Event()

        def worker(case, stop, *, observe, **kwargs):
            if case == "changed":
                raise RuntimeError("peer")
            observe("ready")
            if stop.wait(2):
                stopped.set()

        with patch.object(gated, "verified", return_value=True), self.assertRaisesRegex(RuntimeError, "peer"):
            gated.pair("max", None, b"", worker, 2)
        self.assertTrue(stopped.is_set())

    def test_missing_or_untrusted_trace(self):
        self.assertFalse(gated.verified("boot", bytes(32)))
        for bad in ("tpm tpm0: Operation Timed out", "SWTPM_IO_Write: Error",
                    "Dependency failed for systemd-reboot.service", gated.nv["READ"]):
            with self.assertRaises(ValueError):
                gated.verified(bad, bytes(32))


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.log = ["Image: OK", "initrd.img: OK", "standard.raw: OK", "changed final byte xor 1"]
        for cpu in CPUS:
            self.log.extend([
                f"M622 {cpu} standard launch 1",
                f"M622 {cpu} standard nv-verified 32000",
                f"M622 {cpu} changed launch 32000",
                f"M622 {cpu} changed nv-verified 62000",
                "standard reset",
                f"M622 {cpu} standard finished 100000",
                "changed blocked 10s",
                f"M622 {cpu} changed finished 120000",
                f"M622 {cpu} complete",
            ])

    def test_buffer_order(self):
        steps = ["M622 buffered initialization", gated.nv["proxy"]["READY"],
                 "M616 zero confirmed", "M622 buffered NV read", gated.nv["READ"]]
        check_buffer("\n".join(steps))
        for invalid in (steps[1:], steps[::-1], steps + steps):
            with self.assertRaises(ValueError):
                check_buffer("\n".join(invalid))

    def test_start_order_and_coverage(self):
        rows = host_rows(self.log)
        self.assertEqual(len(rows), 5)
        for index in range(len(self.log)):
            with self.assertRaises(ValueError):
                host_rows(self.log[:index] + self.log[index+1:])
        wrong = self.log.copy()
        wrong[5], wrong[6] = wrong[6], wrong[5]
        with self.assertRaises(ValueError):
            host_rows(wrong)
        for field, replacement in ((2, "31999"), (3, "32000"), (4, "70000"), (5, "reset")):
            bad = rows[2].split(",")
            bad[field] = replacement
            with self.assertRaises(ValueError):
                check_rows(rows[:2] + [",".join(bad)] + rows[3:])
