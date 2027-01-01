from pathlib import Path
import subprocess
import tempfile
import unittest

from rehearse import record
from udc_owner import analyze


class ControllerTest(unittest.TestCase):
    def test_snapshot(self):
        raw = "configured\nhigh-speed\nyes\nconfigured\nhigh-speed"
        self.assertEqual(analyze(raw), record("udc-owner"))
        self.assertTrue(analyze(raw)["function_matches_binding"])
        self.assertFalse(analyze(raw.replace("yes", "no"))["function_matches_binding"])
        for bad in (raw.replace("yes", "private"), raw.replace("configured", "default", 1),
                    raw.replace("high-speed", "super-speed", 1), raw + "\nextra"):
            with self.assertRaises(ValueError):
                analyze(bad)

    def test_gate(self):
        include = Path(__file__).resolve().parents[2] / "platform/oneplus12/ram"
        source = """
#include "udc.h"
int main(int argc, char **argv) {
    return udc_check("udc", "a600000.dwc3", argc > 1) ? 0 : 1;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["cc", "-I", str(include), "-x", "c", "-", "-o", "gate"],
                           cwd=tmp, input=source, text=True, check=True)
            root = Path(tmp)/"udc"
            dev = Path(tmp)/"device"
            root.mkdir()
            dev.mkdir()
            dev_link = root/"a600000.dwc3"
            dev_link.symlink_to(dev)

            def check(idle, ready):
                for expected, args in ((idle, []), (ready, ["configured"])):
                    self.assertEqual(subprocess.run(["./gate", *args], cwd=tmp).returncode,
                                     0 if expected else 1)

            check(False, False)
            (dev/"function").write_text("")
            check(True, False)
            # Replay the occupied Android controller with a synthetic gadget name.
            snapshot = record("udc-owner")
            self.assertEqual(snapshot["udc"], dev_link.name)
            (dev/"function").write_text("fixture-gadget\n")
            (dev/"state").write_text(snapshot["state"] + "\n")
            (dev/"current_speed").write_text(snapshot["speed"] + "\n")
            check(False, False)
            (dev/"function").write_text("velox\n")
            (dev/"state").write_text("configured\n")
            (dev/"current_speed").write_text("high-speed\n")
            check(False, True)
            for key, bad in (("function", "other\n"), ("state", "suspended\n"),
                             ("current_speed", "unknown\n"), ("function", "velox\nextra")):
                file = dev/key
                saved = file.read_text()
                file.write_text(bad)
                check(False, False)
                file.write_text(saved)
            (dev/"current_speed").write_text("super-speed\n")
            check(False, True)
            (root/"other").mkdir()
            check(False, False)
