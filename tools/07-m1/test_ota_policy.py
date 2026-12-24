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
        self.assertEqual(len(self.odm['vendor_dlkm']['matching_vendor_boot_modules']), 10)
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
