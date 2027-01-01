# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import unittest
from unittest.mock import patch

from builtin.check import digest
from panel_offline import loopback, verify
from rehearse import record
from target.image_v4 import encode
from target.panel_candidate import check_program, key_check, key_program, replay_check
from test_image_v4 import image, flip


class Candidate(unittest.TestCase):
    def test_exclude_lab_paths(self):
        data = (b"\x7fELF"+bytes(14)+b"\xb7\0VELOX_PANEL\0panel committed\0qcom,pineapple\0"
                b"/proc/oplusVersion/prjName\0reject split inputs\0")
        check_program(data)
        for tail in (b"linux,dummy-virt", b"VELOX07 pid1 warm-check", b"/vkms.ko",
                     b"/iris_probe.ko", b"/run/pmsg0"):
            self.assertRaises(ValueError, check_program, data+tail)
        for altered in (data[:-5], flip(data, 18), data.replace(b"VELOX_PANEL", b"VELOX_USB")):
            self.assertRaises(ValueError, check_program, altered)

    def test_key_program(self):
        code = b"stop volume down\0/sys/class/input\0gpio-keys/input0\0VXPANEL key early\n"
        key_program(code, True)
        key_program(b"", False)
        for bad in (b"", code[1:], code[:-3], code+b"key-stop"):
            self.assertRaises(ValueError, key_program, bad, True)
        self.assertRaises(ValueError, key_program, code, False)

    def test_key_proof(self):
        report = record("panel-key-candidate")
        replay_check(report, record("panel-board"))
        key_check(report)
        self.assertFalse(report["physical_key_verified"])
        for name in ("gpio_stop", "gpio_stall", "clock_stall", "gpio_wrong"):
            missing = report.copy()
            missing.pop(name)
            self.assertRaises(ValueError, key_check, missing)
        self.assertRaises(ValueError, key_check, dict(report, gpio_stall=report["clock_stall"]))
        self.assertNotEqual(report["embedded"]["pid1_sha256"], record("panel-candidate")["embedded"]["pid1_sha256"])
        self.assertRaises(ValueError, key_check, record("panel-candidate"))
        for field, value in dict(loaded=10, display_committed=True, terminal_psci_smc=False,
                                 outcome="reject panel suppliers", qmp_reason="guest-reset").items():
            bad = dict(report["gpio_stop"], **{field: value})
            self.assertRaises(ValueError, key_check, dict(report, gpio_stop=bad))

    def test_header_only_request(self):
        raw = b"synthetic"
        packed = gzip.compress(raw)
        kernel = bytearray(image())
        kernel[512:512+len(packed)] = packed
        payload = encode(bytes(kernel), 123)
        token = "a"*32
        report = dict(profile="PJD110-panel", request_present=False, flashable=False,
                      physical_recovery_verified=False, kernel_sha256=digest(kernel), kernel_bytes=len(kernel),
                      embedded=dict(kernel_offset=512, compressed_bytes=len(packed), archive_sha256=digest(raw)),
                      transport=dict(payload_bytes=len(payload), limit_bytes=len(payload), untagged_sha256=digest(payload)))
        args = (report, payload[:4096], "console=ttynull", token)
        verify(payload, *args)
        self.assertRaises(ValueError, verify, payload, *args, key=True)
        keyed = dict(report, profile="PJD110-panel-key", physical_key_verified=False,
                     **{name: case for name, case in record("panel-key-candidate").items()
                        if name.startswith("gpio_") or name == "clock_stall"})
        verify(payload, keyed, *args[1:], key=True)
        self.assertRaises(ValueError, verify, payload, keyed, *args[1:])
        for offset in (0, 44, 1579, 4096+512, len(payload)-1):
            self.assertRaises(ValueError, verify, flip(payload, offset), *args)
        self.assertRaises(ValueError, verify, payload, *args[:-1], "bad")
        report["embedded"]["archive_sha256"] = digest(b"wrong")
        self.assertRaises(ValueError, verify, payload, *args)

    def test_replay(self):
        reference = record("panel-board")
        candidate = record("panel-candidate")
        replay_check(candidate, reference)
        self.assertEqual(candidate["embedded"]["entries"], 14)
        self.assertEqual(candidate["embedded"]["firmware"], 6)
        self.assertFalse(candidate["request_present"] or candidate["flashable"] or
                         candidate["physical_recovery_verified"])
        self.assertRaises(ValueError, replay_check, reference, reference)
        for key in ("external_test_overlay", "native_boot_verified", "display_verified"):
            self.assertRaises(ValueError, replay_check, dict(candidate, **{key: True}), reference)
        candidate["cases"].pop("bad-id")
        self.assertRaises(ValueError, replay_check, candidate, reference)

    def test_wrong_transport(self):
        version = record("fastboot-loopback")["client"]
        data = bytes(4096)
        for actual, code in ((data, 0), (data[:-1], 1)):
            with patch("panel_offline.subprocess.check_output", return_value=version), \
                 patch("panel_offline.capture", return_value=(actual, code)) as client:
                self.assertRaises(ValueError, loopback, None, data, None)
                self.assertEqual(client.call_count, 1)
