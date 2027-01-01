# SPDX-License-Identifier: AGPL-3.0-only
import gzip
import unittest
from unittest.mock import patch

from builtin.check import digest
from panel_offline import loopback, verify
from rehearse import record
from target.image_v4 import encode
from target.panel_candidate import check_program, key_check, key_program, rebind_program, replay_check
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
        rebind = dict(keyed, profile="PJD110-panel-rebind", allow_modeset=True, physical_handoff_verified=False)
        verify(payload, rebind, *args[1:], key=True, rebind=True)
        retained = dict(rebind, profile="PJD110-panel-retained", retain_splash=True)
        verify(payload, retained, *args[1:], key=True, rebind=True, retained=True)
        for wrong in (rebind, dict(retained, retain_splash=False), dict(retained, profile=rebind["profile"])):
            self.assertRaises(ValueError, verify, payload, wrong, *args[1:], key=True, rebind=True, retained=True)
        self.assertRaises(ValueError, verify, payload, retained, *args[1:], key=True, rebind=True)
        for wrong in (keyed, dict(rebind, allow_modeset=False), dict(rebind, physical_handoff_verified=True)):
            self.assertRaises(ValueError, verify, payload, wrong, *args[1:], key=True, rebind=True)
        self.assertRaises(ValueError, verify, payload, rebind, *args[1:], key=True)
        self.assertRaises(ValueError, verify, payload, rebind, *args[1:], rebind=True)
        self.assertRaises(ValueError, verify, payload, dict(keyed, allow_modeset=True), *args[1:], key=True)
        for offset in (0, 44, 1579, 4096+512, len(payload)-1):
            self.assertRaises(ValueError, verify, flip(payload, offset), *args)
        self.assertRaises(ValueError, verify, payload, *args[:-1], "bad")
        report["embedded"]["archive_sha256"] = digest(b"wrong")
        self.assertRaises(ValueError, verify, payload, *args)

    def test_retained_profile(self):
        from target.panel_candidate import profile, RETAINED_NAME
        from target.retain_splash import check_embedded
        self.assertEqual(profile(True, True, True), ("panel-retained", RETAINED_NAME))
        self.assertNotEqual(profile(True, True, False)[1], RETAINED_NAME)
        for flags in ((False, True, True), (True, False, True), (False, False, True), (False, True, False)):
            self.assertRaises(ValueError, profile, *flags)
        lab = record("panel-retained-lab")
        self.assertRaises(ValueError, check_embedded, bytes(lab["stripped_bytes"]), lab)

    def test_retained_evidence(self):
        candidate = record("panel-retained-candidate")
        modules = record("panel-retained-modules")
        offline = record("panel-retained-offline")
        local = record("panel-retained-local")
        old = record("panel-rebind-candidate")
        key_check(candidate)
        replay_check(candidate, record("panel-board"))
        self.assertEqual(candidate["embedded"]["pid1_sha256"], old["embedded"]["pid1_sha256"])
        self.assertNotEqual(candidate["embedded"]["module_sha256"], old["embedded"]["module_sha256"])
        self.assertNotEqual(candidate["kernel_sha256"], old["kernel_sha256"])
        self.assertTrue(candidate["retain_splash"] and modules["retained_module_verified"])
        self.assertFalse(modules["memblock_free_imported"])
        self.assertEqual(modules["modules"], offline["audited_modules"])
        self.assertEqual(offline["audited_modules"], 68)
        self.assertEqual(offline["loopback_cases"], 3)
        for name in ("backup_files_replayed", "gpt_units_replayed"):
            self.assertEqual(offline[name], 6)
        self.assertTrue(offline["vendor_backup_replayed"])
        for report in (candidate, modules, offline, local):
            self.assertEqual(report["kernel_sha256"], candidate["kernel_sha256"])
            self.assertIs(report["native_boot_verified"], False)
        for report in (candidate, offline):
            self.assertEqual(report["profile"], "PJD110-panel-retained")
            self.assertTrue(report["allow_modeset"])
            for flag in ("physical_handoff_verified", "physical_key_verified", "flashable"):
                self.assertIs(report[flag], False)
        self.assertFalse(offline["phone_contacted"] or offline["device_restore_verified"])
        self.assertFalse(local["phone_contacted"] or local["synthetic_generic"] or local["flashable"])
        self.assertEqual(local["cases"], record("panel-local-generic")["cases"])

    def test_rebind_evidence(self):
        candidate = record("panel-rebind-candidate")
        key_check(candidate)
        replay_check(candidate, record("panel-board"))
        self.assertNotEqual(candidate["embedded"]["pid1_sha256"],
                            record("panel-key-candidate")["embedded"]["pid1_sha256"])
        modules = record("panel-rebind-modules")
        offline = record("panel-rebind-offline")
        replay = record("panel-rebind-sdk")
        for report in (candidate, modules, offline, replay):
            self.assertFalse(report["native_boot_verified"])
            self.assertEqual(report["kernel_sha256"], candidate["kernel_sha256"])
        for report in (candidate, offline):
            self.assertEqual(report["profile"], "PJD110-panel-rebind")
            self.assertTrue(report["allow_modeset"])
            for key in ("physical_handoff_verified", "physical_key_verified", "flashable"):
                self.assertIs(report[key], False)
        self.assertEqual(modules["modules"], 68)
        self.assertEqual(modules["matched_storage_imports"], 0)
        self.assertEqual(dict(modules, kernel_sha256=record("panel-key-candidate")["kernel_sha256"]),
                         record("panel-key-modules"))
        self.assertEqual(offline["backup_files_replayed"], 6)
        self.assertEqual(offline["gpt_units_replayed"], 6)
        self.assertTrue(offline["vendor_backup_replayed"])
        self.assertEqual(offline["loopback_cases"], 3)
        self.assertFalse(offline["device_restore_verified"] or offline["bounded_shutdown_verified"])
        self.assertEqual(replay["transport"], candidate["transport"])
        self.assertEqual(replay["cases"], record("panel-sdk-position")["cases"])
        self.assertTrue(replay["loopback_only"] and replay["crdroid_position_used"])
        self.assertEqual(replay["synthetic_rebind"]["observation"], "match")
        self.assertFalse(replay["phone_contacted"] or replay["display_verified"])

    def test_rebind_program(self):
        marker = b"VXPANEL exact mode rebind\n"
        rebind_program(marker, True)
        rebind_program(b"", False)
        self.assertRaises(ValueError, rebind_program, marker, False)
        self.assertRaises(ValueError, rebind_program, b"", True)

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
        data = (bytes(44)+b"VELOX_RUN="+b"a"*32+b" VELOX_PANEL="+b"a"*32).ljust(4096, b"\0")
        for actual, code in ((data, 0), (data[:-1], 1)):
            with patch("panel_offline.subprocess.check_output", return_value=version), \
                 patch("panel_offline.capture", return_value=(actual, code)) as client:
                self.assertRaises(ValueError, loopback, None, data, None)
                self.assertEqual(client.call_count, 1)
