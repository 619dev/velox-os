# SPDX-License-Identifier: AGPL-3.0-only
import hashlib
from pathlib import Path
import tempfile
import unittest

from rehearse import record
from target.adsp_guard import CASES, header, verify
from target.adsp_embedded import space


class AdspGuard(unittest.TestCase):
    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = [Path(tmp)/("adsp.b%02d" % i) for i in range(56)]
            for p in files:
                p.write_bytes(p.name.encode())
            raw = header(files)
            for p in files:
                digest = hashlib.sha256(p.read_bytes()).digest()
                self.assertIn('{"%s", 8, {%s}}' % (p.name, ", ".join(map(str, digest))), raw)
            self.assertRaises(ValueError, header, files[:-1])
            self.assertRaises(ValueError, header, files[:-1]+[files[0]])
            self.assertRaises(ValueError, header, [Path("other")])
            files[0].write_bytes(b"")
            self.assertRaises(ValueError, header, files)

    def test_boundaries(self):
        base = ["Machine model: linux,dummy-virt", "Load bootconfig: 232 bytes",
                "psci: PSCIv1.1 detected in firmware.", "CPU: All CPU(s) started at EL2",
                "Protected nVHE mode initialized successfully", "Run /velox-init as init process"]
        proof = record("adsp-guard")
        self.assertTrue(proof["virtual_hardware"])
        self.assertEqual(proof["headroom_bytes"], space(proof["memory_bytes"], record("initrd-range")))
        self.assertEqual(proof["archive"]["files"], 56)
        for key in ("firmware_authentication_verified", "adsp_started", "native_boot_verified", "image_exported"):
            self.assertIs(proof[key], False)
        self.assertEqual(set(proof["cases"]), {"full", "replaced", "updates", "custom"})
        for mode, (_, error) in CASES.items():
            events = [f"[1] VXFW reject adsp.b41 -{error}" if error else "[1] VXFW matched 56",
                      f"PHY /adsp_guard.ko errno={error}"]
            if not error:
                events.append("BTF mismatch")
                events += [f"PHY /lib/modules/{name}.ko errno=0" for name in record("adsp-preflight")["order"]]
                events.append("VXUSB suppliers missing")
            log = "\n".join(base + events + ["reboot: Power down"])
            case = proof["cases"][mode]
            self.assertEqual(case, dict(verify(log, mode), terminal_psci_smc=True, qmp_reason="guest-shutdown"))
            self.assertEqual(case["vendor_modules"], 34 if mode == "full" else 0)
            for bad in (log+"\nPHY /unexpected.ko errno=0", log.replace(events[0], ""),
                        log.replace("adsp_guard.ko", "other.ko"), log+"\nKernel panic"):
                self.assertRaises(ValueError, verify, bad, mode)
