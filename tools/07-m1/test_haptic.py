# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from haptic_links import probe, result, PROVIDERS
from rehearse import record
from target.haptic_ff import decode, verify
from target.panel_deps import closure
from test_poweroff import START


def pulses(n):
    t = 0
    rows = []
    for count in (n//3+1, n%3+1):
        for _ in range(count):
            rows.append((t, t+90000))
            t += 270000
        t += 670000
    return rows


class HapticTests(unittest.TestCase):
    def test_read_only(self):
        script = probe()
        for path in ("/dev/", "/events", "/value", "/regmap", "/nvmem/", "insmod", "modprobe"):
            self.assertNotIn(path, script)
        raw = "".join(name+"|1\n" for name in PROVIDERS)+"1 1 1"
        self.assertTrue(result(raw)["unique"])
        self.assertFalse(result(raw.replace("1 1 1", "1 1 0"))["unique"])
        self.assertFalse(result(raw.replace("|1", "|2"))["unique"])
        for bad in (raw+" extra", raw.replace("1 1 1", "0 1 1"), raw[::-1]):
            self.assertRaises(ValueError, result, bad)

    def test_timing(self):
        for n in range(9):
            self.assertEqual(decode(pulses(n)), n)
        for bad in ([], pulses(0)[:1], pulses(0)*2, [(0, 90000), (600000, 690000)],
                    [(0, 200000), (1000000, 1090000)], pulses(8)+[(3130000, 3220000)]):
            self.assertRaises(ValueError, decode, bad)

    def test_challenge(self):
        rows = ["VXFF rejected", "VXFF done -1"]
        for i in range(10):
            for start, stop in pulses(5 if i == 9 else i):
                rows.extend((f"VXFF 1 {start}", f"VXFF 0 {stop}"))
            rows.append(f"VXFF done {i}")
        rows.append("VXFF complete")
        text = START.replace("reboot:", "\n".join(rows)+"\nreboot:")
        token = "0"*31+"5"
        self.assertTrue(verify(text, token)["challenge_matched"])
        self.assertRaises(ValueError, verify, text, "0"*32)
        for bad in ("VXFF done 3", "VXFF rejected", "VXFF complete", "VXFF 1 0"):
            self.assertRaises(ValueError, verify, text.replace(bad, ""), token)

    def test_provider_crc(self):
        modules = {"a": dict(exported={}, required={"x": 1}),
                   "b": dict(exported={"x": 1}, required={"y": 2})}
        self.assertEqual(closure(modules, {"y": 2}, root="a")[0], {"a", "b"})
        self.assertRaises(ValueError, closure, modules, {"y": 3}, root="a")
        self.assertRaises(ValueError, closure, modules, {"x": 1, "y": 2}, root="a")

    def test_evidence(self):
        info = record("haptic-route")
        self.assertEqual(len(info["symbol_closure"]), 39)
        self.assertEqual(info["boost_provider"], "oplus_chg_v2")
        self.assertTrue(info["nvmem_write_imports"])
        self.assertFalse(info["driver_loaded"])
        vm = record("haptic-ff")
        self.assertEqual(vm["decoded"], list(range(9)))
        self.assertTrue(vm["virtual_hardware"] and vm["challenge_matched"] and vm["rejected_upload_no_playback"])
        self.assertEqual(vm["qmp_reason"], "guest-shutdown")
        for row in (info, vm):
            self.assertFalse(row["physical_playback_verified"] or row["native_boot_verified"])
