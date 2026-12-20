"""Exercise USB retries without a phone, including interruption mid-batch."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "04-m5"))
import relay


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "serial.log"
        self.log.touch()
        self.calls = []
        mocks = patch.multiple(relay, create=True, root=self.root, log=self.log,
                               ready=lambda _: 0, until=lambda *_: None)
        mocks.start()
        self.addCleanup(mocks.stop)
        sleep = patch.object(relay.time, "sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def attempt(self, index, phase, begin):
        (self.root / f"used-{index}").touch(exist_ok=False)
        self.calls.append((index, phase))
        if index in self.interrupt:
            raise RuntimeError("incomplete")
        with self.log.open("a") as f:
            for device in ("sensor", "battery"):
                f.write(f"V43 service={device} generation=2 source=None\n")
            f.write("V5 sensors.drain EXPIRED\n")

    def run_batch(self, interrupt):
        self.interrupt = interrupt
        with patch.object(relay, "trial", self.attempt):
            relay.faults(55, "usb", 5)

    def test_rc1_sequence(self):
        self.run_batch({56, 58, 60, 62, 64})
        self.assertEqual(self.calls[-2:], [(64, "probe"), (65, "probe")])
        self.assertEqual((self.root / "progress-usb-55-5").read_text(), "6")

    def test_resume(self):
        with self.assertRaisesRegex(RuntimeError, "resume"):
            self.run_batch(set(range(57, 63)))
        self.run_batch(set())
        self.assertEqual(self.calls[-4:], [(63, "usb"), (64, "usb"),
                                           (65, "usb"), (66, "probe")])
        self.run_batch(set())
        self.assertEqual(len(self.calls), 12)

    def test_fail_closed(self):
        with patch.object(relay, "trial", lambda *_: None):
            with self.assertRaises(AssertionError):
                relay.faults(55, "usb", 5)
        self.assertFalse((self.root / "progress-usb-55-5").exists())


if __name__ == "__main__":
    unittest.main()
