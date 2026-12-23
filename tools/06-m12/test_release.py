import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from bundle import verify, FILES
from hardware import pin, validate_observation
from regression import expected, service_status


class HardwareTest(unittest.TestCase):
    @patch("hardware.read_nv", return_value=bytes(32))
    @patch("hardware.counter")
    def test_generation(self, counter, nv):
        profile = dict(generation=2, nv_name="test", counter_name="test")
        counter.side_effect = [2, 2]
        self.assertEqual(pin(profile), bytes(32))
        for values in ([1], [2, 3]):
            counter.side_effect = values
            with self.assertRaises(ValueError):
                pin(profile)
        with self.assertRaises(ValueError):
            pin(dict(profile, generation=True))

    def test_identity(self):
        profile = dict(serial_sha256="a"*64, generation=1)
        obs = dict(profile, nv_sha256="0"*64)
        validate_observation(profile, obs, bytes(32))
        for change in (dict(generation=2), dict(nv_sha256="1"*64), dict(serial_sha256="b"*64)):
            with self.assertRaises(ValueError):
                validate_observation(profile, {**obs, **change}, bytes(32))


class StartupTest(unittest.TestCase):
    def test_timing_evidence(self):
        from quota_report import validate as quota
        from startup import validate
        import csv
        folder = Path(__file__).resolve().parents[2] / "docs/05-review"
        for filename, check in (("quota.csv", quota), ("startup.csv", validate)):
            with (folder / filename).open(newline="") as stream:
                rows = list(csv.reader(stream))
            check(rows)
            with self.assertRaises(ValueError):
                check(rows[:-1])
            rows[1][4] = "0"
            with self.assertRaises(ValueError):
                check(rows)

    def test_restart_does_not_erase_timeout(self):
        log = ("velox-device@battery.service: start operation timed out. Terminating.\n"
               "Started \x1b[0;1;39mvelox-device@battery.service\x1b[0m\n"
               "Started velox-device@battery.service\n")
        self.assertEqual(service_status(log), (1, 1))
        self.assertEqual(len(expected()), 11)


class KitTest(unittest.TestCase):
    def test_bundle(self):
        def sha(data):
            return hashlib.sha256(data).hexdigest()
        revision = "a"*64
        data = dict(Image=b"kernel", REVISION=revision.encode())
        data.update({"initrd.img": b"initrd", "standard.raw.gz": gzip.compress(b"root"),
                     "source.tar.gz": gzip.compress(b"code"), "EVIDENCE.sha256": b"proof"})
        pins = {"standard.raw": sha(b"root"), "source.tar": sha(b"code"),
                "Image": sha(b"kernel"), "initrd.img": sha(b"initrd")}
        receipt = dict(revision=revision, kind="velox-0.6-m12-source-review", release_approved=False,
                       signature=None, hardware_validation="pending", physical_power_cut="pending",
                       standard_root_sha256=sha(b"root"), archive_sha256=sha(data["source.tar.gz"]),
                       evidence_sha256=sha(b"proof"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "kit.tar"

            def pack(files):
                data["RC-CHECKS.json"] = json.dumps(receipt).encode()
                data["SHA256SUMS"] = "".join(sha(data[k])+"  "+k+"\n" for k in FILES[3:-1]).encode()
                with tarfile.open(path, "w") as tar:
                    for name in files:
                        entry = tarfile.TarInfo(name)
                        entry.size = len(data[name])
                        tar.addfile(entry, io.BytesIO(data[name]))

            pack(FILES)
            verify(path, revision, pins)
            for name in pins:
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, name: "0"*64})
            kind = "velox-0.6-m17-source-review"
            pins.update(kind=kind, matrix=["cases"], reboot=["ok"], recovery="ok", waits=[10],
                        campaigns=["boots", "workers"])
            receipt.update(kind=kind, synthetic_reboot_matrix=["cases"], guest_reboot=["ok"],
                           fault_campaign_root="M13", swtpm_recovery="ok", standard_root_version="M16",
                           regression_version="M16", permission_turns=5, physical_reset_validation="pending",
                           tpm_lockout_wait_seconds=[10], physical_board="pending", independent_approval="pending",
                           fault_campaign_version="M15", standard_boot_campaign="boots", fault_campaign="workers",
                           regression_boot_count=10)
            pack(FILES)
            verify(path, revision, pins)
            with self.assertRaisesRegex(ValueError, "M17 reboot matrix"):
                verify(path, revision, {**pins, "matrix": ["altered"]})
            kind = "velox-0.6-m18-source-review"
            pins.update(kind=kind, warm=["boots"])
            receipt.update(kind=kind, synthetic_warm_boots=["boots"])
            pack(FILES)
            verify(path, revision, pins)
            for field in ("matrix", "warm", "reboot"):
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, field: ["altered"]})
            kind = "velox-0.6-m19-source-review"
            pins.update(kind=kind, proxy=["direct", "ambiguous"])
            receipt.update(kind=kind, vtpm_proxy=pins["proxy"], proxy_image_included=False)
            pack(FILES)
            verify(path, revision, pins)
            for field in ("proxy", "warm", "matrix"):
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, field: ["altered"]})
            receipt["proxy_image_included"] = True
            pack(FILES)
            with self.assertRaisesRegex(ValueError, "M19 vTPM proxy"):
                verify(path, revision, pins)
            receipt["proxy_image_included"] = False
            kind = "velox-0.6-m20-source-review"
            pins.update(kind=kind, nv=["match", "mismatch"])
            receipt.update(kind=kind, guest_nv_disk=pins["nv"], nv_check_in_standard_root=False)
            pack(FILES)
            verify(path, revision, pins)
            for field in ("nv", "proxy", "warm"):
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, field: ["altered"]})
            receipt["nv_check_in_standard_root"] = True
            pack(FILES)
            with self.assertRaisesRegex(ValueError, "M20 guest NV disk"):
                verify(path, revision, pins)
            receipt["nv_check_in_standard_root"] = False
            kind = "velox-0.6-m21-source-review"
            pins.update(kind=kind, timing=["boot observations"])
            receipt.update(kind=kind, tpm_startup_timing=pins["timing"])
            pack(FILES)
            verify(path, revision, pins)
            for field in ("timing", "nv", "proxy", "warm", "matrix", "reboot"):
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, field: ["altered"]})
            kind = "velox-0.6-m22-source-review"
            pins.update(kind=kind, gated=["NV before launch"])
            receipt.update(kind=kind, gated_disk_trials=pins["gated"])
            pack(FILES)
            verify(path, revision, pins)
            for field in ("gated", "timing", "nv"):
                with self.assertRaises(ValueError):
                    verify(path, revision, {**pins, field: ["altered"]})
            pack((*FILES, "Image"))
            with self.assertRaises(ValueError):
                verify(path, revision, pins)
            receipt["release_approved"] = True
            pack(FILES)
            with self.assertRaises(ValueError):
                verify(path, revision, pins)
