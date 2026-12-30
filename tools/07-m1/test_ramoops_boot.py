from pathlib import Path
import subprocess
import tempfile
import unittest

from ramoops_boot import KEYS, analyze, script
from rehearse import record
from target.pmsg_cache import generate


def simulate(lines, mode="cold", success=True):
    # Substitute only the two sources. No access to the workstation kernel ring.
    probe = script().replace("cat /sys/kernel/reboot/mode", "printf '%s' \"$1\"")
    probe = probe.replace("dmesg &&", ("cat" if success else "false") + " &&")
    return subprocess.check_output(["/bin/sh", "-c", probe, "test", mode],
                                   input=lines, text=True, timeout=5)


class BootMetadata(unittest.TestCase):
    def test_zero_counts_are_inconclusive(self):
        result = analyze(simulate("unrelated message\n"))
        self.assertEqual(result, record("ramoops-boot"))
        self.assertFalse(result["retention_verified"])
        self.assertEqual(analyze(simulate("", mode="unrecognized"))["reboot_mode"], "unknown")
        self.assertRaises(subprocess.CalledProcessError, simulate, "", "cold", False)

    def test_classifications_do_not_export_text(self):
        messages = ["pstore: Registered ramoops as persistent store backend",
                    "ramoops: using private, ecc: 0", "ramoops: found existing invalid buffer, size 20",
                    "ramoops: found existing empty buffer", "ramoops: found existing buffer, size 20",
                    "ramoops: no valid data in buffer (sig = private)", "ramoops: failed to allocate buffer"]
        for error in ("No such file or directory", "Permission denied"):
            for name in ("console", "pmsg"):
                messages.append(f"init: Command 'chmod 0440 /sys/fs/pstore/{name}-ramoops-0' failed: {error}")
        raw = simulate("".join("[1] private " + m + "\n" for m in messages), "warm")
        self.assertEqual(analyze(raw)["counts"], dict.fromkeys(KEYS, 1))
        self.assertNotIn("private", raw)
        for bad in (raw + " 0", raw.replace("warm", "private"), raw.replace("1", "-1"), ""):
            self.assertRaises(ValueError, analyze, bad)

    def test_unknown_kernel_rejected_without_modification(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "ram.c"
            source.write_bytes(b"unreviewed")
            self.assertRaises(ValueError, generate, source, Path(folder))
            self.assertEqual(source.read_bytes(), b"unreviewed")
            self.assertEqual(list(Path(folder).iterdir()), [source])
