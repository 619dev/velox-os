from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from pmsg_receipt import FILE, observe, probe
from pmsg_status import SCRIPT, analyze
from rehearse import record
from target.image_v4 import encode, trial_args, trial_payload
from target.pmsg import receipt
from test_image_v4 import image

RUN = "ab" * 16
OTHER = "cd" * 16


class Pmsg(unittest.TestCase):
    def test_metadata_only(self):
        status = analyze("00 20 00 00\n2097152\nyes\nyes\nmissing")
        self.assertEqual(status, record("pmsg-status"))
        self.assertFalse(status["previous_contents_read"] or status["velox_receipt_verified"])
        self.assertEqual([line for line in SCRIPT.splitlines() if "pmsg-ramoops" in line],
                         ["elif [ -f /sys/fs/pstore/pmsg-ramoops-0 ]; then echo present"])
        unmounted = analyze("00 20 00 00\n0\nno\nno\npresent")
        self.assertEqual(unmounted["previous_file"], "unknown")
        self.assertFalse(unmounted["device_present"])
        for bad in ("", "00 20 00 00\n0\nno\nyes\nprivate", "00 20 00 00\n-1\nno\nno\nmissing"):
            self.assertRaises(ValueError, analyze, bad)

    def test_request_in_header_only(self):
        payload = encode(image(), 123)
        tagged = trial_payload(payload, RUN, return_id=RUN, pmsg_id=RUN)
        args = trial_args(tagged, payload, RUN, "ro", return_id=RUN, pmsg_id=RUN)
        self.assertEqual(args, f"ro VELOX_RUN={RUN} VELOX_RETURN={RUN} VELOX_PMSG={RUN}")
        self.assertEqual(tagged[1580:], payload[1580:])
        for token in (None, OTHER):
            self.assertRaises(ValueError, trial_payload, payload, RUN, return_id=token, pmsg_id=RUN)
            self.assertRaises(ValueError, trial_args, tagged, payload, RUN, "ro",
                              return_id=RUN, pmsg_id=token)
        for token in ("", RUN.upper(), RUN+" ro"):
            self.assertRaises(ValueError, trial_payload, payload, RUN, return_id=RUN, pmsg_id=token)
        extra = "VELOX_PMSG=" + OTHER
        for before, after in ((extra, ""), ("ro", extra)):
            self.assertRaises(ValueError, trial_args, tagged, payload, RUN, before, after,
                              return_id=RUN, pmsg_id=RUN)

    def test_exact_single_receipt(self):
        data = f"VELOX07 pmsg worker-ready run={RUN}\n".encode()
        zone = bytearray(0x200000)
        struct.pack_into("<4sII", zone, 0, b"DBGC", len(data), len(data))
        zone[12:12+len(data)] = data
        self.assertEqual(receipt(zone, RUN), 63)
        for wrong in (OTHER, None, "", RUN.upper()):
            self.assertRaises(ValueError, receipt, zone, wrong)
        self.assertRaises(ValueError, receipt, zone[:-1], RUN)
        for i in (0, 4, 8, 12, 74):
            zone[i] ^= 1
            self.assertRaises(ValueError, receipt, zone, RUN)
            zone[i] ^= 1
        struct.pack_into("<II", zone, 4, len(data)*2, len(data)*2)
        zone[12+len(data):12+2*len(data)] = data
        self.assertRaises(ValueError, receipt, zone, RUN)

    def test_recorded_virtual_reset(self):
        result = record("modified-replay")["identity"]["pmsg"]
        self.assertEqual(result["events"], dict(prior_reset="guest-reset", qmp_reason="guest-shutdown",
                                                terminal_psci_smc=True))
        self.assertEqual(result["receipt_bytes"], 63)
        self.assertTrue(result["run_id_matched"] and result["second_ready_poweroff"])
        self.assertFalse(result["first_console"] or result["native_boot_verified"]
                         or result["android_file_retrieval_verified"])
        self.assertEqual(result["no_device"]["qmp_reason"], "guest-shutdown")
        self.assertTrue(result["stale"]["pmsg_empty"])
        self.assertEqual(result["stale"]["poweroff"]["qmp_reason"], "guest-shutdown")

    def test_file_check_without_log_export(self):
        for label in (None, "", RUN.upper(), RUN + "'"):
            self.assertRaises(ValueError, observe, label, lambda *args: self.fail("USB access"))
        message = f"VELOX07 pmsg worker-ready run={RUN}\n".encode()
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            (base / "mounts").write_text("pstore /sys/fs/pstore pstore rw 0 0\n")
            script = (probe(RUN).replace("/proc/mounts", "./mounts")
                      .replace("[ -x /sys/fs/pstore ]", "[ -x . ]")
                      .replace(FILE, "./receipt"))
            if sys.platform == "darwin":
                script = script.replace("stat -c %s", "stat -f %z")
            path = base / "receipt"
            for data, verdict in ((None, "missing"), (message, "match"), (message*2, "other"),
                                  (message.replace(RUN.encode(), OTHER.encode()), "other"),
                                  (message[:-1] + b"\0", "other"), (message[:-1], "other")):
                if data is not None:
                    path.write_bytes(data)
                result = subprocess.run(["/bin/sh", "-c", script], cwd=folder, capture_output=True,
                                        check=True, timeout=3)
                self.assertEqual((result.stdout, result.stderr), ((verdict+"\n").encode(), b""))
            path.unlink()
            path.symlink_to("mounts")
            self.assertNotEqual(subprocess.run(["/bin/sh", "-c", script], cwd=folder,
                                               timeout=3).returncode, 0)
