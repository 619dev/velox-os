# SPDX-License-Identifier: AGPL-3.0-only
import struct
import unittest

from rehearse import record
from target.panel_audit import gpio_effects, inspect_imports, key_profile, shutdown, verify_table


class ModuleAudit(unittest.TestCase):
    def test_table_order_and_mapping(self):
        paths = [f"/lib/modules/test-{i}.ko" for i in range(64)]+["/panel.ko"]
        raw = b""
        addresses = []
        for path in reversed(paths):
            addresses.insert(0, 0x4000+len(raw))
            raw += path.encode()+b"\0"
        table = struct.pack("<65Q", *addresses)
        segments = [(0, len(raw+table), 0x4000)]
        verify_table(raw+table, segments, paths)
        for bad in (raw, raw+table[8:]+table[:8], raw+table*2, raw+table+b"/panel.ko\0"):
            self.assertRaises(ValueError, verify_table, bad, segments, paths)
        self.assertRaises(ValueError, verify_table, raw+table, [(0, len(raw), 0x4000)], paths)
        self.assertRaises(ValueError, verify_table, raw+table, segments*2, paths)
        self.assertRaises(ValueError, verify_table, raw+table, segments, paths[:-1])

    def test_pmic_writes(self):
        parent = "00 <pmic_spmi_probe>:\n  R_AARCH64_CALL26 devm_of_platform_populate\n"
        gpio = "00 <pmic_gpio_probe>:\n  R_AARCH64_CALL26 gpiochip_add_data_with_key\n"
        for name, n in (("set_mux", 5), ("write", 1), ("config_set", 8)):
            gpio += f"00 <pmic_gpio_{name}>:\n" + "  R_AARCH64_CALL26 regmap_write\n"*n
        self.assertTrue(gpio_effects(parent, gpio)["register_changes_possible"])
        self.assertRaises(ValueError, gpio_effects, parent, gpio+"  R_AARCH64_CALL26 regmap_write\n")
        self.assertRaises(ValueError, gpio_effects, "", gpio)

    def test_storage(self):
        self.assertEqual(inspect_imports(["panic", "module_layout", "regmap_write"]), ["panic", "regmap_write"])
        for name in ("__kernel_write", "vfs_write", "filp_open", "blkdev_get_by_path", "submit_bio",
                     "nvmem_device_write", "scsi_execute", "mmc_wait_for_req", "ufshcd_writel",
                     "mtd_write", "pstore_register", "efivar_set_variable", "call_usermodehelper",
                     "__request_module", "kallsyms_lookup_name"):
            self.assertRaises(ValueError, inspect_imports, [name])

    def test_shutdown(self):
        text = """0001 <msm_pdev_shutdown>:
  10: 94000077 bl 0x20 <msm_lastclose>
0020 <msm_lastclose>:
  20: R_AARCH64_CALL26 del_timer_sync
  24: R_AARCH64_CALL26 __flush_workqueue
  28: R_AARCH64_CALL26 kthread_flush_worker
  2c: R_AARCH64_CALL26 drm_client_modeset_commit_locked
0030 <_sde_dump_array>:
  30: R_AARCH64_CALL26 panic
0040 <sde_dbg_ctrl>:
  40: R_AARCH64_CALL26 panic"""
        self.assertFalse(shutdown(text)["bounded_shutdown_verified"])
        for key in ("bl ", "kthread_flush_worker", "sde_dbg_ctrl", "del_timer_sync", "panic"):
            self.assertRaises(ValueError, shutdown, text.replace(key, "other"))

    def test_key_codes_not_names(self):
        config = "CONFIG_KEYBOARD_GPIO=y\nCONFIG_INPUT_PM8941_PWRKEY=m\nCONFIG_POWER_RESET_QCOM_PON=m"
        codes = dict(vol_up=[114], resin=[115], pwrkey=[116])
        self.assertEqual(key_profile(codes, config, []), record("panel-modules")["keys"])
        self.assertRaises(ValueError, key_profile, dict(codes, vol_up=[115], resin=[114]), config, [])
        self.assertRaises(ValueError, key_profile, codes, config.replace("=m", "=y"), [])
        for driver in ("pm8941_pwrkey", "qcom_pon"):
            self.assertRaises(ValueError, key_profile, codes, config, [driver])

    def test_pinned_candidate(self):
        module = record("panel-modules")
        host = record("panel-offline")
        self.assertEqual(module["kernel_sha256"], record("panel-candidate")["kernel_sha256"])
        self.assertEqual(module["modules"], len(record("panel-suppliers")["load_order"]))
        self.assertEqual(host["audited_modules"], module["modules"])
        self.assertTrue(host["module_table_verified"])
        self.assertFalse(host["bounded_shutdown_verified"] or host["persistent_write_ruled_out"])
        self.assertEqual(module["matched_storage_imports"], 0)
        self.assertIn("panic", module["watched_imports"]["msm_drm"])
