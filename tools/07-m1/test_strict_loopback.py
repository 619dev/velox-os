# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from builtin.check import digest
from rehearse import record
from target.image_v4 import encode, trial_payload
from target.strict_capture import command_budget, request, unpack
from test_image_v4 import image, flip


class StrictCaptureTests(unittest.TestCase):
    def test_no_usb_and_exact_request(self):
        kernel = image()
        plain = encode(kernel, 123)
        token = "a"*32
        target = dict(kernel_bytes=len(kernel), kernel_sha256=digest(kernel))
        reference = dict(payload_bytes=len(plain), payload_sha256=digest(plain))
        payload = trial_payload(plain, token, return_id=token, pmsg_id=token)
        self.assertEqual(unpack(token, payload, target, reference), (plain, kernel))
        for bad in (payload[:-1], flip(payload, 4097), flip(payload, 50), plain,
                    trial_payload(plain, token, return_id=token, usb_id=token),
                    trial_payload(plain, token, return_id=token, pmsg_id="b"*32)):
            self.assertRaises(ValueError, unpack, token, bad, target, reference)

    def test_warm_requires_exact_opt_in(self):
        kernel = image()
        plain = encode(kernel, 123)
        token = "b"*32
        target = dict(kernel_bytes=len(kernel), kernel_sha256=digest(kernel))
        reference = dict(payload_bytes=len(plain), payload_sha256=digest(plain))
        normal = request(plain, token)
        warm = request(plain, token, warm=True)
        end = normal.index(b"\0", 44, 1580)
        self.assertEqual(warm[:end], normal[:end])
        self.assertEqual(warm[end:end+10], b" reboot=w\0")
        self.assertEqual(warm[end+9:], normal[end+9:])
        self.assertEqual(unpack(token, warm, target, reference, warm=True), (plain, kernel))
        self.assertRaises(ValueError, unpack, token, warm, target, reference)
        for bad in (normal, flip(warm, end+8), flip(warm, end+10),
                    warm.replace(b" reboot=w", b" nokaslr ")):
            self.assertRaises(ValueError, unpack, token, bad, target, reference, warm=True)

    def test_arm64_budget_includes_separator_and_terminator(self):
        config = ('CONFIG_CMDLINE="console=ttynull rdinit=/velox-init"\n'
                  'CONFIG_CMDLINE_EXTEND=y\nCONFIG_PANIC_TIMEOUT=-1')
        line = "init=/init ro "
        room = command_budget(config, line)["spare_bytes"]
        self.assertEqual(command_budget(config, line + "x"*room)["modeled_bytes"], 2047)
        for bad in ("x"*(room+1), "panic=1", "rdinit=/init", "console=ttyAMA0"):
            self.assertRaises(ValueError, command_budget, config, line + bad)
        self.assertRaises(ValueError, command_budget, config.replace("EXTEND=y", "FORCE=y"), line)

    def test_warm_loopback_diff(self):
        baseline = record("strict-loopback")
        warm = record("warm-loopback")
        virtual = baseline["virtual_boot"]
        virtual["virtual_reset"].pop("cold")
        virtual["ota_command"]["modeled_bytes"] += len(" reboot=w")
        virtual["ota_command"]["spare_bytes"] -= len(" reboot=w")
        self.assertEqual(warm, baseline)

    def test_strict_reset_fallback(self):
        traces = record("strict-loopback")["virtual_boot"]["virtual_reset"]
        for mode in ("cold", "warm"):
            self.assertEqual(traces[mode], dict(linux_mode=mode, request="SYSTEM_RESET",
                             system_reset2_advertised=False, warm_fallback=mode == "warm",
                             virtual_hardware=True, physical_warm_reset_verified=False))

    def test_offline_only(self):
        proof = record("strict-loopback")
        self.assertEqual(proof["payload_bytes"], record("strict-v4")["payload_bytes"])
        self.assertTrue(proof["slot_metadata_update_possible"])
        self.assertFalse(proof["persistent_write_ruled_out"] or proof["device_restore_verified"])
        result = proof["virtual_boot"]
        self.assertEqual(result["ota_command"], dict(board_bytes=783, modeled_bytes=1950,
                         spare_bytes=97, physical_order_verified=False))
        self.assertEqual(result["events"], dict(prior_reset="guest-reset",
                         qmp_reason="guest-shutdown", terminal_psci_smc=True))
        self.assertEqual(result["first_receipt_bytes"], 63)
        self.assertEqual(result["second_status"], "root-ro worker-ready")
        self.assertTrue(result["second_shutdown"])
        self.assertEqual(result["ota_kernel_receipt"],
                         dict(shared="match", cleared="missing", relocated="missing"))
        for field in ("usb_drivers_requested", "android_return_verified", "native_boot_verified",
                      "external_init_executed"):
            self.assertIs(result[field], False)
