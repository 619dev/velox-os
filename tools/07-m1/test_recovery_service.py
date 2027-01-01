# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from target.recovery_service import classify, FIRST, ROUTE, MISC, adjusted, check_modules, MODULES
from unittest.mock import patch


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.start = "Run /init as init process\n"+FIRST+"\n"
        self.events = ["init: Loaded 372 modules from /lib/modules",
                       "First stage mount skipped (recovery mode)", "init: Loading SELinux policy",
                       "init: init second stage started!", "init: ... started service 'recovery' has pid 123",
                       "[   T123] "+MISC+" No such file or directory"]
        self.service = self.start+"\n".join(self.events)

    @patch("target.recovery_service.entries")
    def test_exact_module_set(self, parse):
        names = [f"m{i}.ko" for i in range(372)]
        listing = names + ["gunyah_qcom.ko", "llcc_perfmon.ko"]
        parse.return_value = [(MODULES, "\n".join(listing).encode()),
                              (b"lib/modules/modules.blocklist", b"blocklist llcc_perfmon\n")]
        log = "".join("init: Loaded kernel module /lib/modules/"+n+"\n" for n in reversed(names))
        check_modules(b"", log)
        for other in ("m2.ko", "gunyah_qcom.ko", "llcc_perfmon.ko", "unknown.ko"):
            self.assertRaises(ValueError, check_modules, b"", log.replace("m1.ko", other))

    def test_match_process(self):
        report = classify(self.service, "service", False)
        self.assertTrue(report["recovery_process"] and report["misc_device_missing"])
        self.assertEqual(report, classify(self.service.replace(FIRST, ROUTE+"\n"+FIRST), "service", True))
        self.assertRaises(ValueError, classify, self.service, "service", True)

    def test_conflicting_progress(self):
        for bad in ["Kernel panic", "InitFatalReboot", "gunyah_qcom.ko", ROUTE, "VELOX07",
                    "init: ... started service 'recovery' has pid 124"]:
            self.assertRaises(ValueError, classify, self.service+"\n"+bad, "service", False)
        for event in self.events:
            self.assertRaises(ValueError, classify, self.service.replace(event, ""), "service", False)
        self.assertRaises(ValueError, classify, self.service.replace("T123", "T124"), "service", False)
        self.assertRaises(ValueError, classify, self.start+"\n".join(reversed(self.events)), "service", False)

    def test_identify_virtual_dependencies(self):
        failed = self.start+("init: Failed to insmod '/lib/modules/gunyah_qcom.ko' with args '': No such device\n"
                             "init: Loaded 207 modules from /lib/modules\ninit: Failed to load kernel modules\n"
                             "init: InitFatalReboot: signal 6\nreboot: Restarting system with command 'recovery'\n")
        self.assertEqual(classify(failed, "devices", False)["no_device"], ["gunyah_qcom"])
        self.assertRaises(ValueError, classify, failed, "base", False)
        self.assertRaises(ValueError, classify, failed.replace("No such device", "Invalid argument"),
                          "devices", False)

    @patch("target.recovery_service.entries")
    def test_only_recovery_list(self, parse):
        key = b"gunyah_qcom.ko\n"
        prefix = b"archive"+key+b"more"
        listing = b"abc.ko\n"+key+b"xyz.ko\n"
        for data in (listing, key+listing, b"abc.ko\n", b"abc"+key):
            parse.return_value = [(b"lib/modules/modules.load.recovery", data)]
            if data == listing:
                self.assertEqual(adjusted(prefix+data), prefix+data.replace(key, b" "*14+b"\n"))
                self.assertRaises(ValueError, adjusted, prefix+data+data)
            else:
                self.assertRaises(ValueError, adjusted, prefix+data)
