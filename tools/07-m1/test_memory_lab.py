# SPDX-License-Identifier: AGPL-3.0-only
import unittest

from rehearse import record
from target import memory_lab, poweroff
from test_poweroff import TRACE, events


class MemoryLab(unittest.TestCase):
    def test_cpu_bounds(self):
        cmd = memory_lab.command()
        self.assertEqual(cmd[cmd.index("-smp")+1], "8")
        self.assertEqual(cmd[cmd.index("-m")+1], "4096")
        self.assertEqual(poweroff.COMMAND[poweroff.COMMAND.index("-smp")+1], "4")
        trace = TRACE.replace("CPU 0", "CPU 7")
        self.assertRaises(ValueError, poweroff.check_exit, events(), trace)
        self.assertTrue(poweroff.check_exit(events(), trace, cpus=8)["terminal_psci_smc"])
        self.assertRaises(ValueError, poweroff.check_exit, events(), trace.replace("CPU 7", "CPU 8"), cpus=8)

    def test_dynamic_range(self):
        params = dict(fixed=39, dynamic=15, pools=16, omitted_boot_log=False)
        log = ("failed to reserve memory for node 'aop_tme_uefi_merged_region@81c80000'\n"
               "OVERLAP DETECTED!\n" + "OF: reserved mem: 0x0\n"*55 +
               "created CMA memory pool at 0x0\n"*16 +
               "618496K cma-reserved\nsmp: Brought up 1 node, 8 CPUs\n"
               "OF: reserved mem: 0x13e5c0000..0x13e7fffff (2304 KiB) map non-reusable ramoops_region\n"
               "ramoops: using 0x240000@0x13e5c0000, ecc: 0\n")
        self.assertEqual(memory_lab.validate(log, params), 0x13e5c0000)
        for key in ("0x13e7fffff", "618496K", "8 CPUs", "OVERLAP", "using", "aop_tme", "0x13e5c0000"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                memory_lab.validate(log.replace(key, "0", 1), params)
        self.assertRaises(ValueError, memory_lab.validate, log, dict(params, omitted_boot_log=True))

    def test_report(self):
        data = record("panel-memory")
        self.assertTrue(data["virtual_hardware"] and data["loopback_only"])
        self.assertFalse(data["phone_contacted"] or data["native_boot_verified"] or data["flashable"])
        self.assertEqual(data["kernel_sha256"], record("panel-rebind-candidate")["kernel_sha256"])
        cases = data["cases"]
        self.assertEqual(set(cases), {"full-command", "full-bad-sn", "no-log-control"})
        for name, case in cases.items():
            self.assertEqual(case["outcome"], "reject panel selection" if name == "full-bad-sn"
                             else "reject panel suppliers")
            self.assertEqual(case["reservation_failures"], int(name != "no-log-control"))
            self.assertEqual(case["simulated_cpus"], 8)
            self.assertEqual(case["qmp_reason"], "guest-shutdown")
            self.assertTrue(case["dynamic_console_above_4g"] and case["protected_kvm"])
            self.assertEqual(case["spare_bytes"] + case["modeled_bytes"], 2047)
