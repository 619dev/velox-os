# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target import cmdline, early_off, early_replay as replay, poweroff, reset_probe
from test_poweroff import TRACE, events


def call(fn, arg=0):
    return f" PC={16:016x} X00={fn:016x} X01={arg:016x}\nX02={0:016x} X03={0:016x} \n"


class EarlyOffTests(unittest.TestCase):
    def test_insertion(self):
        source = early_off.ENTRY+"\n"+early_off.PSCI
        result = early_off.patch(source)
        self.assertIn("if (!psci_dt_init())\n\t\t\tvx_after_psci();", result)
        self.assertNotIn("early_param(", result)
        for invalid in (result, source*2, early_off.ENTRY, early_off.PSCI):
            with self.assertRaises(ValueError):
                early_off.patch(invalid)

    def test_request(self):
        plain = b"ANDROID!"+bytes(32)+bytes([4])+bytes(4055)+b"kernel"
        token = "a"*32
        tagged = replay.tagged(plain, token)
        self.assertEqual(tagged[:44]+tagged[1580:], plain[:44]+plain[1580:])
        field = tagged[44:1580]
        early = "VELOX_EARLY="+token
        self.assertEqual(cmdline.merge("vendor", field, ""), "vendor VELOX_RUN="+token+" "+early)
        for prefix, suffix in ((early, ""), ("", early)):
            with self.assertRaises(ValueError):
                cmdline.merge(prefix, field, suffix)
        for image, value in ((tagged, token), (plain, None), (plain, token.upper()), (plain, token[:-1])):
            with self.assertRaises(ValueError):
                replay.tagged(image, value)

    def test_stage(self):
        trace = TRACE.replace("EL2", "EL1")
        poweroff.check_exit(events(), trace, early=True)
        for wrong in (TRACE, trace.replace("CPU 0", "CPU 1")):
            with self.assertRaises(ValueError):
                poweroff.check_exit(events(), wrong, early=True)
        for option in ("reset", "restart"):
            with self.assertRaises(ValueError):
                poweroff.check_exit(events(), trace, early=True, **{option: True})

    def test_registers(self):
        off, on = call(replay.OFF), call(replay.CPU_ON)
        replay.trace_check(off, 16, True)
        replay.trace_check(on*3+off, 16, False)
        for bad in ("", off*2, on+off, call(replay.OFF, 1), call(reset_probe.RESET)+off,
                    call(reset_probe.RESET2), off+on):
            with self.assertRaises(ValueError):
                replay.trace_check(bad, 16, True)
        with self.assertRaises(ValueError):
            replay.trace_check(off, 16, False)

    def test_evidence(self):
        vm, sdk = record("early-off"), record("early-loopback")
        self.assertEqual(vm["transport"]["payload_bytes"], sdk["payload_bytes"])
        self.assertEqual(3, sdk["loopback_cases"])
        self.assertFalse(vm["physical_poweroff_verified"] or sdk["phone_contacted"])
        for report in (vm, sdk):
            self.assertFalse(report["flashable"] or report["native_boot_verified"])
        cases = vm["cases"]
        self.assertFalse(cases["silent"]["register_call_verified"])
        self.assertFalse(cases["empty"]["initrd_loaded"])
        for name in ("paired", "empty", "missing", "duplicate", "mismatch", "malformed"):
            early = name in ("paired", "empty")
            self.assertEqual(cases[name]["cpu_on_calls"], 0 if early else 3)
            self.assertIs(cases[name]["before_unpack"], early)
            self.assertTrue(cases[name]["system_off"])
