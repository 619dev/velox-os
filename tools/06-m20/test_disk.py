import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import check
import trial


class DiskTest(unittest.TestCase):
    def test_complete_read(self):
        content = b"a" * (4*1024**2 + 1)
        pin = hashlib.sha256(content).digest()
        self.assertTrue(check.verify(pin, pin, io.BytesIO(content), len(content)))
        self.assertFalse(check.verify(pin, pin, io.BytesIO(content[:-1]+b"b"), len(content)))
        for bad in (content[:-1], content+b"b"):
            with self.assertRaises(ValueError):
                check.verify(pin, pin, io.BytesIO(bad), len(content))

    def test_wrong_nv_never_reads_disk(self):
        disk = Mock()
        for pin in (b"", bytes(31), bytes(33), b"x"*32):
            with self.assertRaisesRegex(ValueError, "NV pin"):
                check.verify(pin, bytes(32), disk)
        disk.read.assert_not_called()

    @patch("check.sys.stdout")
    @patch("check.Path.read_text", return_value="4")
    def test_drain_only_new_traffic(self, offset, stdout):
        with patch("builtins.open", return_value=io.BytesIO(b"initreadback")):
            check.drain_trace()
        stdout.buffer.write.assert_called_once_with(b"readback")
        for data in (b"init", b"init" + bytes(1024**2+1)):
            with patch("builtins.open", return_value=io.BytesIO(data)), self.assertRaises(ValueError):
                check.drain_trace()

    def test_fixture_difference(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "candidate"
            disk.write_bytes(b"abc")
            trial.change_last_byte(disk)
            self.assertEqual(disk.read_bytes(), b"abb")

    @patch("check.subprocess.run")
    def test_device_path(self, run):
        run.return_value.stdout = b"x"*32
        self.assertEqual(check.read_pin(), b"x"*32)
        self.assertEqual(run.call_args.args[0][1:], ["-T", "device:/dev/tpmrm0", "-C", "o", "0x1500020"])
        self.assertTrue(run.call_args.kwargs["check"])
        self.assertEqual(run.call_args.kwargs["timeout"], 30)
