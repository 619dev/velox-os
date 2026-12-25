"""Synthetic inline directories and Android init rules. No live device access."""
import json
from pathlib import Path
import struct
import unittest

from controller.waffle_hal import WaffleHal
from ota_policy import OLC, child, owner_rule, inspect_ota, INPUTS
from test_protection import record


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.action = 'on property:sys.boot_completed=1\n    chown system system ' + OLC
        self.odm = record('odm')

    def test_owner_is_not_mode_or_effective_access(self):
        result = owner_rule('# comment\n' + self.action + ' # comment\n    chmod 0666 /other')
        self.assertEqual(result, self.odm['olc'])
        self.assertFalse(result['chmod_in_fragment'] or result['applied_verified'] or
                         result['selinux_write_verified'])

    def test_changed_or_duplicate_directive(self):
        for text in [self.action.replace('system system', 'root system'),
                     self.action.replace('sys.boot_completed=1', 'sys.boot_completed=0'),
                     self.action + '\n    chmod 0666 ' + OLC, self.action + '\n' + self.action,
                     self.action.replace('    chown', 'service other /bin/x\n    chown'),
                     '# ' + self.action]:
            with self.assertRaises(ValueError):
                owner_rule(text)

    def test_inline_directory(self):
        entries = struct.pack('<QHBBQHBB', 40, 24, 2, 0, 57, 25, 2, 0) + b'.etc'
        header = struct.pack('<HHHHI', 4, 0, 0o40755, 2, len(entries)).ljust(32, b'\0')
        self.assertEqual(child(header+entries, 0, 'etc'), 57)
        for blob in [header, header+entries[:-1], header+bytes(len(entries)), bytes(32)+entries]:
            with self.assertRaises(ValueError):
                child(blob, 0, 'etc')

    def test_reject_other_ota_before_parsing(self):
        with self.assertRaises(ValueError):
            inspect_ota(Path(__file__), Path('.'))

    def test_module_and_provider_scope(self):
        self.assertEqual(self.odm['input_path_literals'], list(INPUTS.values()))
        self.assertEqual(self.odm['zip_sha256'], json.loads(
            (Path(__file__).resolve().parents[2]/'docs/07-m1/receipt.json').read_text())['zip_sha256'])
        self.assertEqual(len(self.odm['vendor_dlkm']['matching_vendor_boot_modules']), 11)
        self.assertTrue(self.odm['vendor_dlkm']['battery_debug_depends_on_glink'])
        self.assertFalse(self.odm['input_provider_verified'])
        self.assertEqual(record('observe')['cache']['named_adc']['input_current_now'], [])

    def test_hal_retains_quarantine(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        before = hal.snapshot()
        review = hal.review_odm(self.odm)
        self.assertEqual(review['input_candidates'], 3)
        self.assertIsNone(review['measured_current_ua'])
        self.assertIs(before, hal.snapshot())
        self.assertFalse(before.reporting_access_verified or before.independent_measurement)
        self.odm['olc']['requested_group'] = 'other'
        with self.assertRaises(ValueError):
            hal.review_odm(self.odm)

    def test_vendor_fallback_and_numeric_errors(self):
        for method in ('getUsbInputCurrentNow', 'queryChargeInfo'):
            for first in ('open_error', b'-2147483648'):
                result = WaffleHal.replay_current(method, dict(power_supply=first, oplus_chg=b'42\n'))
                self.assertEqual(result, dict(source='oplus_chg', vendor_integer=42, measured_current_ua=None))
            for first, expected in [('read_error', -2147483646), (b'', 0), (b'invalid', 0),
                                    (b'  -13mA', -13), (b'1000', 1000)]:
                result = WaffleHal.replay_current(method, dict(power_supply=first))
                self.assertEqual(result['vendor_integer'], expected)
                self.assertIsNone(result['measured_current_ua'])
        result = WaffleHal.replay_current('getPsyInputCurrent', dict(proc='open_error'))
        self.assertEqual(result['vendor_integer'], -2147483648)
        for sample in (b'1'*16, b'2147483648', None):
            with self.assertRaises(ValueError):
                WaffleHal.replay_current('getPsyInputCurrent', dict(proc=sample))

    def test_service_access_and_reader_order(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        service = self.odm['service']
        self.assertEqual(hal.review_odm(self.odm)['current_readers'],
                         ['getPsyInputCurrent', 'getUsbInputCurrentNow', 'queryChargeInfo'])
        for obj, key in [(service['selinux'], 'effective_access_verified'),
                         (service, 'independent_feedback_verified'), (service, 'units_verified'),
                         (service, 'freshness_verified'), (self.odm, 'input_provider_verified')]:
            obj[key] = True
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            obj[key] = False
        service['methods']['queryChargeInfo']['paths'].reverse()
        with self.assertRaises(ValueError):
            hal.review_odm(self.odm)

    def test_extended_permissions_are_not_ordinary_allows(self):
        from merged_policy import av_rules
        extended = struct.pack('<4H', 1, 2, 6, 256)+bytes(34)
        ordinary = struct.pack('<4HI', 1, 2, 6, 1, 0x40006)
        self.assertEqual(list(av_rules(extended+ordinary, 0, 2)), [(1, 2, 6, 1, 0x40006)])
        for data in (extended[:-1], ordinary[:-1], ordinary+b'!', bytes(12)):
            with self.assertRaises(ValueError):
                list(av_rules(data, 0, 1))

    def test_precompiled_does_not_prove_runtime_access(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        policy = self.odm['service']['merged_policy']
        self.assertEqual(policy['unconditional_records'], 98576)
        self.assertFalse(hal.review_odm(self.odm)['effective_access_verified'])
        for key in ('selected_at_boot_verified', 'target_context_verified', 'symlink_read', 'directory_search'):
            policy[key] = not policy[key]
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            policy[key] = not policy[key]
        del policy['matching_digest_files']['system_ext']
        with self.assertRaises(ValueError):
            hal.review_odm(self.odm)

    def test_dlkm_scan_rejects_provider_or_shunt(self):
        from ota_policy import scan_blocks
        from unittest.mock import patch
        with patch('ota_policy.inflate', return_value=b'no match'):
            for marker in (b'INPUT_CURRENT_NOW', b'current_shunt', b'ibus_rsns'):
                with self.assertRaises(ValueError):
                    scan_blocks(marker.ljust(4096, b'\0'))
        with patch('ota_policy.inflate', return_value=b'usb_in_imon'):
            with self.assertRaises(ValueError):
                scan_blocks(bytes(4096))

    def test_sparse_init_layout(self):
        from merged_policy import ext4_file
        image = bytearray(1 << 21)
        struct.pack_into('<I', image, 1048, 2)
        struct.pack_into('<I', image, 1064, 32)
        struct.pack_into('<H', image, 1080, 0xef53)
        struct.pack_into('<H', image, 1112, 256)
        struct.pack_into('<I', image, 4104, 4)
        pos = 4*4096+256
        struct.pack_into('<I', image, pos+4, 8193)
        struct.pack_into('<4H', image, pos+40, 0xf30a, 2, 4, 0)
        struct.pack_into('<IHHI', image, pos+52, 0, 1, 0, 6)
        struct.pack_into('<IHHI', image, pos+64, 2, 1, 0, 7)
        image[6*4096] = 1
        image[7*4096] = 2
        self.assertEqual(ext4_file({0: image}, [], 8193), b'\x01'+bytes(8191)+b'\x02')
        for logical, length, physical in [(0, 1, 7), (2, 2, 7), (2, 1, 512), (2, 0, 7)]:
            struct.pack_into('<IHHI', image, pos+64, logical, length, 0, physical)
            with self.assertRaises(ValueError):
                ext4_file({0: image}, [], 8193)

    def test_lib64_index_rejects_changed_leaf_or_overlapping_extents(self):
        from merged_policy import ext4_file
        meta, leaf = bytearray(1 << 21), bytearray(1 << 21)
        chunks = {0: meta, 0x31e00000: leaf}
        struct.pack_into('<I', meta, 1048, 2)
        struct.pack_into('<I', meta, 1064, 2048)
        struct.pack_into('<H', meta, 1080, 0xef53)
        struct.pack_into('<H', meta, 1112, 256)
        struct.pack_into('<I', meta, 4104, 4)
        root = 4*4096+256
        directory = 4*4096+1744*256
        struct.pack_into('<I', meta, root+4, 4096)
        struct.pack_into('<4H', meta, root+40, 0xf30a, 1, 4, 0)
        struct.pack_into('<IHHI', meta, root+52, 0, 1, 0, 128)
        struct.pack_into('<IHBB5s', meta, 128*4096, 1745, 4096, 5, 2, b'lib64')
        struct.pack_into('<I', meta, directory+4, 24576)
        struct.pack_into('<4H', meta, directory+40, 0xf30a, 1, 4, 1)
        struct.pack_into('<IIH', meta, directory+52, 0, 204327, 0)
        offset = (204327 % 512)*4096
        struct.pack_into('<4H', leaf, offset, 0xf30a, 6, 340, 0)
        for i in range(6):
            struct.pack_into('<IHHI', leaf, offset+12+i*12, i, 1, 0, 130+i)
            meta[(130+i)*4096] = i+1
        def read():
            return ext4_file(chunks, [('lib64', 4096)], 24576)
        self.assertEqual(read()[::4096], bytes(range(1, 7)))
        for page, pos in [(meta, directory+56), (leaf, offset), (leaf, offset+2),
                          (leaf, offset+6), (leaf, offset+24)]:
            page[pos] ^= 1
            with self.assertRaises(ValueError):
                read()
            page[pos] ^= 1

    def test_init_selection_is_static(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        selection = self.odm['service']['merged_policy']['selection']
        for key, bad in [('read_order', ['vendor', 'odm']), ('digest_pairs', 2),
                         ('loaded_verified', True), ('open_failure_fallback', False)]:
            original = selection[key]
            selection[key] = bad
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            selection[key] = original

    def test_compiler_branch_does_not_establish_loaded_policy(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        compiler = self.odm['service']['merged_policy']['selection']['compiler']
        self.assertFalse(hal.review_odm(self.odm)['effective_access_verified'])
        for key, bad in [('path', '/vendor/bin/secilc'), ('zero_exit_required', False),
                         ('unlink_after_launch', False), ('successful_load_verified', True)]:
            old = compiler[key]
            compiler[key] = bad
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            compiler[key] = old

    def test_module_helper_provenance(self):
        from ota_policy import scan_blocks
        from unittest.mock import patch
        with patch('ota_policy.inflate', side_effect=[ValueError(), b'oplus_usb_node_delete']):
            result = scan_blocks(b'oplus_usb_node_add'.ljust(8192, b'\0'))
        self.assertEqual(result['helper_blocks'], {'oplus_usb_node_add': [0], 'oplus_usb_node_delete': [1]})
        scans = self.odm['vendor_dlkm']['block_scan']
        self.assertFalse(any(scans['system_dlkm']['helper_blocks'].values()))
        for hits in scans['vendor_dlkm']['helper_blocks'].values():
            self.assertTrue(hits and all(0x13ff <= block < 0x1721 for block in hits))
        for term in (b'USB_OCP', b'input_shunt', b'ibus_sense_resistor', b'overcurrent_gpio'):
            with patch('ota_policy.inflate', return_value=term), self.assertRaises(ValueError):
                scan_blocks(bytes(4096))

    def test_loader_is_not_kernel_acceptance(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        loader = self.odm['service']['merged_policy']['selection']['loader']
        for key, bad in [('reader', 'unknown'), ('load', 'unknown'), ('conditional_setenforce', False),
                         ('kernel_acceptance_verified', True), ('enforcement_verified', True)]:
            old = loader[key]
            loader[key] = bad
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            loader[key] = old
        self.assertFalse(hal.snapshot().reporting_access_verified)

    def test_input_binding_scan(self):
        from ota_policy import scan_blocks
        from unittest.mock import patch
        for term in (b'oplus,pmic-ocp-device', b'OPLUS,PMIC-OCP-LOG', b'usb_in_shunt', b'ibus_monitor_gain',
                     b'vbus_ocp_latch', b'usb_shunt_microohms', b'USBin_RSNS', b'vbus_protection_status',
                     b'usb_efuse_fault', b'ibus_sense_ratio', b'oplus,pps_rmos_mohm', b'ibus_shunt_microohms'):
            with patch('ota_policy.inflate', return_value=term), self.assertRaisesRegex(ValueError, 'input binding'):
                scan_blocks(bytes(4096))

    def test_monitor_is_not_an_independent_read_only_source(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        self.assertFalse(hal.review_odm(self.odm)['monitor_read_only'])
        self.assertFalse(hal.snapshot().protection_verified)
        monitor = self.odm['vendor_dlkm']['pmic_monitor']
        for key, value in [('conditional_regmap_update', False), ('mask', 0),
                           ('register_offset', 0), ('independent_protection_verified', True)]:
            original = monitor[key]
            monitor[key] = value
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            monitor[key] = original

    def test_known_ocp_block_still_checks_shunt(self):
        from ota_policy import scan_blocks
        from unittest.mock import patch
        with patch('ota_policy.inflate', return_value=b'oplus,pmic-ocp-log\0usb_in_shunt'):
            with self.assertRaisesRegex(ValueError, 'usb_in_shunt'):
                scan_blocks(bytes(4096), monitor_blocks=(0,))

    def test_logging_history_does_not_span_exec(self):
        replay = WaffleHal.replay_stage_logging
        normal = replay(exec_succeeded=True)
        self.assertEqual(normal['setup_site'], 0x8e49c)
        self.assertIsNot(normal['setup'], normal['second_stage'])
        self.assertEqual(normal['second_stage']['last_requested'], 'pid_aware')
        self.assertFalse(normal['policy_accepted'] or normal['active_aborter_verified'])
        for failed, site in [(False, 0x8e49c), (True, 0x8e298)]:
            result = replay(exec_succeeded=False, null_open_failed=failed)
            self.assertEqual(result['setup_site'], site)
            self.assertIsNone(result['second_stage'])
        with self.assertRaises(ValueError):
            replay(exec_succeeded=True, null_open_failed=True)

    def test_later_logging_call_can_replace_requested_handler(self):
        simulate = WaffleHal.replay_logging_calls
        for sites, expected, changes in [([], None, 0), ([0x8e298, 0x8e49c], 'pid_aware', 0),
                ([0x7a020, 0x8e49c, 0x133e54], 'default', 2), ([0x133e54, 0x8e49c], 'pid_aware', 1)]:
            result = simulate(sites)
            self.assertEqual((result['last_requested'], result['changes']), (expected, changes))
            self.assertFalse(result['active_aborter_verified'] or result['recovery_verified'])
        with self.assertRaises(ValueError):
            simulate([0x2aa530])

    def test_aborter_dispatch_version_boundary(self):
        for sdk, name, expected in [(29, 'REL', 'indirect'), (29, 'preview', 'liblog'),
                                    (30, 'REL', 'liblog'), (36, 'REL', 'liblog')]:
            result = WaffleHal.replay_fatal_selector(sdk, name, b'', None)
            self.assertEqual(result['dispatch'], expected)
            self.assertFalse(result['active_aborter_verified'] or result['recovery_verified'])

    def test_panic_cmdline_precedes_exact_bootconfig_value(self):
        key = b'androidboot.init_fatal_panic'
        for line, config, source, flag in [(b'', b'true', 'bootconfig', True),
                                           (b'', b'trueX', 'bootconfig', False),
                                           (b'', None, 'bootconfig', False),
                                           (key+b'=false', b'true', 'cmdline', False),
                                           (key+b'=trueX', None, 'cmdline', True),
                                           (key+b'=false '+key+b'=true', None, 'cmdline', True)]:
            result = WaffleHal.replay_fatal_selector(36, 'REL', line, config)
            self.assertEqual((result['source'], result['panic_flag']), (source, flag))
        with self.assertRaises(ValueError):
            WaffleHal.replay_fatal_selector(True, 'REL', b'', None)

    def test_policy_errors_and_ocp_clear_fail_closed(self):
        product = json.loads((Path(__file__).resolve().parents[2]/'platform/oneplus12/waffle.json').read_text())
        hal = WaffleHal(product, record('trees'), record('observe'))
        loader = self.odm['service']['merged_policy']['selection']['loader']
        monitor = self.odm['vendor_dlkm']['pmic_monitor']
        for obj, key, bad in [(loader, 'failure_exit_verified', True), (loader, 'load_error_log', 0),
                              (loader, 'read_error_log', 0), (loader, 'log_severity', 4),
                              (loader, 'stage_calls', {}), (loader, 'second_stage_exec', 0),
                              (self.odm['vendor_dlkm']['matching_vendor_boot_modules'], 'qcom_spmi_pmic.ko', 'other'),
                              (loader, 'later_override_excluded', True), (loader, 'default_slot', 0),
                              (loader, 'pid_aware_sites', []), (loader['fatal'], 'setter_before_once_guard', False),
                              (loader['fatal'], 'wrapper', 0), (loader['fatal'], 'sdk_threshold', 31),
                              (loader['fatal'], 'non_rel_uses_liblog', False),
                              (loader, 'panic_flag', 0), (loader, 'panic_key', 'other'),
                              (loader, 'pid1_handler', 0), (loader, 'restart_request', False),
                              (loader, 'conditional_sysrq', False),
                              (loader['fatal'], 'severity', 5), (loader['fatal'], 'dispatch', []),
                              (loader['fatal'], 'active_aborter_verified', True),
                              (loader['fatal'], 'default_calls_abort', False),
                              (monitor, 'coherent_snapshot_verified', True),
                              (monitor, 'low_mask', 15), (monitor, 'high_shift', 3),
                              (monitor, 'empty_count_reaches_device_check', False),
                              (monitor, 'reread_per_entry', False), (monitor, 'short_entry_errno', 0)]:
            original = obj[key]
            obj[key] = bad
            with self.assertRaises(ValueError):
                hal.review_odm(self.odm)
            obj[key] = original
