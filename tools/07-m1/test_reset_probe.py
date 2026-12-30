import subprocess
import tempfile
import unittest
from pathlib import Path

from psci_status import SCRIPT, analyze
from rehearse import record
from target.reset_probe import (FEATURES, LINK, NOT_SUPPORTED, RESET, RESET2, SELECT, SMC,
                                addresses, classify)

SITES = (0x1000, 0x2000)


def regs(pc, x0, x1=0, x2=0, x3=0):
    return (f" PC={pc:016x} X00={x0:016x} X01={x1:016x}\n"
            f"X02={x2:016x} X03={x3:016x} X04=0000000000000000\n")


class ResetProbe(unittest.TestCase):
    def test_routine_signatures(self):
        prefix = bytes(8) + bytes.fromhex("08791e121f050071") + bytes(16)
        image = SMC + prefix + SELECT
        self.assertEqual(addresses(image), (LINK, LINK + len(SMC)))
        for bad in (image[1:], image + SELECT, image + SMC, b"x" + image,
                    image.replace(prefix, bytes(32)), SELECT + SMC):
            self.assertRaises(ValueError, addresses, bad)

    def test_reset_matrix(self):
        smc, handler = SITES
        for mode in ("cold", "warm"):
            for supported in (False, True):
                query = regs(smc, FEATURES, RESET2)
                reply = regs(smc+20, 0 if supported else NOT_SUPPORTED)
                reboot = regs(handler, 0, int(mode == "warm"))
                warm = mode == "warm" and supported
                call = regs(smc, RESET2 if warm else RESET)
                trace = query + reply + reboot + call
                result = classify(trace, mode, SITES)
                self.assertEqual(result["request"], "SYSTEM_RESET2" if warm else "SYSTEM_RESET")
                self.assertEqual(result["system_reset2_advertised"], supported)
                self.assertEqual(result["warm_fallback"], mode == "warm" and not supported)
                self.assertFalse(result["physical_warm_reset_verified"])
                for bad in (query + trace, trace + call, trace.replace(reply, ""),
                            trace.replace(reply, regs(smc+20, NOT_SUPPORTED-1)),
                            trace.replace(reboot, regs(handler, 0, int(mode != "warm"))),
                            trace.replace(call, regs(smc, RESET if warm else RESET2)),
                            trace.replace(call, regs(smc, RESET2 if warm else RESET, 1)),
                            trace.replace(call, regs(smc, RESET2 if warm else RESET, 0, 1)),
                            query + reply + call + reboot):
                    self.assertRaises(ValueError, classify, bad, mode, SITES)

    def test_virtual_fallback(self):
        proof = record("modified-replay")["identity"]["pmsg"]["ota_export"]
        self.assertNotIn("psci", proof["shared"]["events"])
        for mode in ("cold", "warm"):
            case = proof[mode]
            self.assertTrue(case["cache_clean_observed"] and case["previous_console_matched"])
            self.assertEqual(case["current"], "match")
            self.assertEqual(case["stale"], "other")
            self.assertEqual(case["events"]["prior_reset"], "guest-reset")
            self.assertEqual(case["events"]["qmp_reason"], "guest-shutdown")
            self.assertEqual(case["events"]["psci"], dict(linux_mode=mode,
                             request="SYSTEM_RESET", system_reset2_advertised=False,
                             virtual_hardware=True, warm_fallback=mode == "warm",
                             physical_warm_reset_verified=False))


class PsciStatus(unittest.TestCase):
    def test_missing_interface_is_not_a_negative_response(self):
        self.assertEqual(analyze("cold\nno_standard_mount"), record("psci-status"))
        for source in ("unavailable", "no_standard_mount", "PSCIv0.2"):
            self.assertEqual(analyze("cold\n" + source)["system_reset2"], "unknown")
        for bad in ("", "cold\nPSCIv0.2\nsupported", "cold\nPSCIv1.1\nsupported\nerror",
                    "warm\nunavailable\nsupported", "wrong\nPSCIv1.1"):
            self.assertRaises(ValueError, analyze, bad)

    def test_filter_virtual_debugfs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"mode").write_text("cold\n")
            (root/"mounts").write_text("debugfs ./debug debugfs ro 0 0\n")
            (root/"debug").mkdir()
            probe = SCRIPT.replace("/sys/kernel/reboot/mode", "./mode").replace(
                "/proc/mounts", "./mounts").replace("/sys/kernel/debug", "./debug")
            for feature, expected in (("SYSTEM_RESET2 is supported", "supported"),
                                      ("PSCI_FEATURES(SYSTEM_RESET2) error (-2)", "error"),
                                      ("", "not_advertised")):
                (root/"debug/psci").write_text(f"PSCIv1.1\nprivate\n{feature}\n")
                raw = subprocess.check_output(["/bin/sh", "-c", probe], cwd=tmp, text=True, timeout=5)
                self.assertNotIn("private", raw)
                result = analyze(raw)
                self.assertEqual(result["system_reset2"], expected)
                self.assertFalse(result["warm_reset_verified"])
