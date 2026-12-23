import runpy
from pathlib import Path
import tempfile
import unittest

from matrix import CASES, DONE, FAIL, RESET, START, packet, verify
from records17 import export, expected

gate = runpy.run_path(str(Path(__file__).resolve().parents[1] / "06-m16/gate.py"))


class MatrixTest(unittest.TestCase):
    def test_packets_match_guest(self):
        decode = gate["decode"]
        self.assertEqual(decode(packet("zero")), (0, False, 3, 1000))
        self.assertEqual(packet("replay"), packet("zero"))
        self.assertEqual(decode(packet("locked")), (0, True, 3, 1000))
        self.assertEqual(decode(packet("residual")), (1, False, 3, 1000))
        self.assertEqual(decode(packet("changed")), (0, False, 4, 1000))
        with self.assertRaises(ValueError):
            decode(packet("bad"))

    def test_trace(self):
        prefix = "velox.tpm=required\n" + START
        for extra in [RESET, DONE, FAIL]:
            with self.assertRaises(ValueError):
                verify("stale", prefix + FAIL + extra)
        for trace in [prefix + RESET + DONE, prefix + DONE, prefix + FAIL + DONE + RESET]:
            with self.assertRaises(ValueError):
                verify("healthy", trace)

    def test_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            log = folder / "run.log"
            events = ["Image: OK", "initrd.img: OK", "standard.raw: OK"]
            for case, kinds in CASES.items():
                positive = case in ("healthy", "relapse")
                events.extend(case + " " + k for k in kinds)
                events.append(case + (" rebooted" if positive else " blocked"))
                trace = "velox.tpm=required\n[ 1.0] systemd[1]: " + START + "\n"
                trace += ("[ 21.0] systemd[1]: " + DONE + "\n" + RESET if positive else
                          "code=killed, status=14/ALRM\n" + FAIL if case == "silent" else FAIL)
                (folder / (case + ".log")).write_text(trace)
            valid = "\n".join(events)
            log.write_text(valid)
            self.assertEqual(export(folder), expected())
            for bad in ["standard.raw: OK", "policy changed", "stale replay", "relapse rebooted"]:
                log.write_text(valid.replace(bad, ""))
                with self.assertRaises(ValueError):
                    export(folder)
            log.write_text(valid)
            for case, marker in [("silent", "14/ALRM"), ("relapse", "21.0")]:
                path = folder / (case + ".log")
                original = path.read_text()
                path.write_text(original.replace(marker, "20.9"))
                with self.assertRaises(ValueError):
                    export(folder)
                path.write_text(original)
