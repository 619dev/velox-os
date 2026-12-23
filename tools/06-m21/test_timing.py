from pathlib import Path
import tempfile
from threading import Barrier, Event
import unittest
from unittest.mock import Mock, patch

import records21 as records
import timing


class TimingTest(unittest.TestCase):
    def test_complete_matrix(self):
        rows = [records.HEADER] + [
            f"{cpu},{gap},{case},{gap*1000 if case == 'changed' else 0},900,42000,nv-read"
            for cpu, gap, case in records.CASES]
        records.check_rows(rows)
        for invalid in (rows[:-1], rows + [rows[-1]], [*rows[:-1], rows[-2]]):
            with self.assertRaises(ValueError):
                records.check_rows(invalid)
        for old, new in [("nv-read", "reset"), ("15000", "0"), ("900", "42001"), ("42000", "-1")]:
            with self.assertRaises(ValueError):
                records.check_rows([*rows[:-1], rows[-1].replace(old, new)])

    def test_export_needs_eight_distinct_guests(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "provision.log").write_text("M620 NV provisioned\n")
            host = ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            for cpu, gap, disk in records.CASES:
                label = f"{cpu}-{gap}-{disk}"
                start = gap*1000 if disk == "changed" else 0
                host.append(f"M621 {label} {start} 1990 60000 timeout")
                (folder / (label + ".log")).write_text(
                    "Booting Linux on physical CPU\nvelox.tpm=required\n SWTPM_IO_Read: length 11\n "
                    + timing.SELFTEST + "\n" + timing.TIMEOUT)
            log = folder / "run.log"
            log.write_text("\n".join(host))
            self.assertEqual(len(records.export(folder)), 9)
            for bad in (host[:-1], host[:-1] + [host[-2]], host[1:],
                        host[:-1] + [host[-1].replace("timeout", "nv-read")]):
                log.write_text("\n".join(bad))
                with self.assertRaises(ValueError):
                    records.export(folder)

    def test_timeout_scope(self):
        trace = ("Booting Linux on physical CPU\nvelox.tpm=required\n SWTPM_IO_Read: length 11\n "
                 + timing.SELFTEST + "\n" + timing.TIMEOUT)
        records.check_trace(trace, "timeout", bytes(32))
        for bad in (trace + timing.READY, trace + records.lab["RESET"],
                    trace.replace(timing.TIMEOUT, timing.REPLY + timing.TIMEOUT),
                    trace.replace(timing.SELFTEST, ""), trace.replace(timing.TIMEOUT, "")):
            with self.assertRaises(ValueError):
                records.check_trace(bad, "timeout", bytes(32))

    def test_nv_and_command_order(self):
        trace = ("Booting Linux on physical CPU\nvelox.tpm=required\n SWTPM_IO_Read: length 11\n "
                 + timing.SELFTEST + "\n " + timing.REPLY + "\n 80 01 00 00 00 0A 00 00 00 00\n"
                 + records.nv["proxy"]["READY"] + "\n" + records.lab["START"]
                 + "\nM616 zero confirmed\n" + timing.READY)
        with patch.dict(records.nv, check_traffic=Mock()) as nv:
            records.check_trace(trace, "nv-read", bytes(32))
            nv["check_traffic"].assert_called_once()
            for bad in (trace + timing.TIMEOUT, trace + timing.READY,
                        trace.replace("M616 zero confirmed", ""), trace + records.lab["FAIL"],
                        trace.replace("0A 00 00 00 00", "0A 00 00 00 01")):
                with self.assertRaises(ValueError):
                    records.check_trace(bad, "nv-read", bytes(32))
        # The service markers alone cannot stand in for the TPM transactions.
        with self.assertRaises(ValueError):
            records.check_trace(trace, "nv-read", bytes(32))


class PairTest(unittest.TestCase):
    def test_early_failure_suppresses_second_launch(self):
        worker = Mock(side_effect=RuntimeError("first"))
        with self.assertRaisesRegex(RuntimeError, "first"):
            timing.trial["run_pair"](worker, gap=2)
        self.assertEqual(worker.call_count, 1)

    def test_failure_in_either_worker_stops_peer(self):
        for failing in ("standard", "changed"):
            barrier = Barrier(2, timeout=3)
            cancelled = Event()

            def worker(case, stop):
                barrier.wait()
                if case == failing:
                    raise RuntimeError(case)
                if stop.wait(3):
                    cancelled.set()

            with self.assertRaisesRegex(RuntimeError, failing):
                timing.trial["run_pair"](worker, gap=0)
            self.assertTrue(cancelled.is_set())

    def test_cancel_reaps_guest(self):
        guest = Mock()
        guest.poll.return_value = None
        stop = Event()
        stop.set()
        with patch("subprocess.Popen", return_value=guest):
            timing.trial["run"]("standard", stop)
        guest.kill.assert_called_once()
        guest.wait.assert_called_once()
