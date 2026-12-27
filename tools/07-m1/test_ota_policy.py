"""Synthetic inline directories and Android init rules. No live device access."""
import json
from pathlib import Path
import struct
import unittest

from controller.waffle_hal import WaffleHal
from merged_policy import post_load_logging
from ota_policy import check_timer_dispatch, check_type26, check_xbl_sense
from ota_policy import check_config_aliases, check_gpio_directory_name, check_listener_options, check_spmi_profile
from ota_policy import OLC, child, owner_rule, inspect_ota, INPUTS, check_usb_references, check_teardown_slots
from test_protection import record


class PolicyTests(unittest.TestCase):
    def test_xbl_sense_checks_both_profiles(self):
        image = bytearray(237568)
        for start, size, strings, charger, trim in (
                (0xcb18, 0x7697, 0x68b8, 0x46bc, 0x4974),
                (0x141b0, 0x13cac, 0x1236c, 0xdf64, 0xe21c)):
            struct.pack_into('>4I', image, start, 0xd00dfeed, size, 56, strings)
            image[start+0x290:start+0x2a4] = struct.pack('>I12sI', 1, b'OEMDevices', 2)
            for pos, name, key, value in ((0x25c, 128, b'PlatformInfo', bytes.fromhex('05080100000000')),
                                          (charger-16, 160, b'ibat-via-ext-sense', b'\0')):
                offset = start+strings+name
                image[offset:offset+len(key)] = key
                struct.pack_into('>3I', image, start+pos-12, 3, len(value), name)
                image[start+pos:start+pos+len(value)] = value
            keys = (b'ext-rsns-adc-scale', b'ext-rsns-installed', b'apply-rsns-trim', b'rsns-trim-value')
            for index, pos in enumerate((charger, charger+16, trim, trim+16)):
                offset = start+strings+32*index
                image[offset:offset+len(keys[index])] = keys[index]
                struct.pack_into('>4I', image, start+pos-12, 3, 4, 32*index, 0)
        check_xbl_sense(image)
        for pos in (0xcb18+0x46ac, 0x141b0+0xdf54, 0xcb18+0x2a3, 0x141b0+0x25c,
                    0xcb18+0x46cc, 0x141b0+0xe22c, 0x141b0+0x1236c, 0xcb18+0x4974-4):
            image[pos] ^= 1
            with self.assertRaises(ValueError):
                check_xbl_sense(image)
            image[pos] ^= 1

    def test_type26_limits_and_second_list(self):
        record = bytearray(struct.pack('<HH149I', 596, 26, *([1, 2]*72+[0, 0, 0, 0, 1])))
        check_type26(record)
        for pos in (0, 2, 4, 4+144*4, 4+146*4):
            record[pos] ^= 1
            with self.assertRaises(ValueError):
                check_type26(record)
            record[pos] ^= 1

    def test_timer_and_irq_dispatch_slots(self):
        server, traps, table = bytearray(0x25be48), bytearray(0x200e8), bytearray(0x5078)
        server[0x25be3c:] = b'/dev/timers\0'
        slots = [(traps, 0x200e4, 0xfe525088), (table, 0x5074, 0xfe532058)]
        slots += [(server, 0x25bca4+4*i, target) for i, target in
                  ((10, 0xf010acf0), (16, 0xf0118dfc), (27, 0xf010ad44), (39, 0xf0118ef4))]
        slots += [(traps, base+31*4, 0xfe532009) for base in (0x1fa20, 0x1fc20, 0x1fe20)]
        for buf, off, word in slots:
            struct.pack_into('<I', buf, off, word)
        check_timer_dispatch(server, traps, table)
        for buf, off, _ in slots:
            buf[off] ^= 1
            with self.assertRaises(ValueError):
                check_timer_dispatch(server, traps, table)
            buf[off] ^= 1

    def test_cached_config_targets_are_distinct_from_heap_words(self):
        first, third = bytearray(0x2604), bytearray(0x25f7c)
        struct.pack_into('<III', first, 0x25f8, 0xf0101000, 0, 0xf03d8f60)
        locations = ((first, 52*4, 0x6f1), (first, 74*4, 0x78f), (third, 0x25f78, 0x16c))
        for table, pos, value in locations:
            struct.pack_into('<H', table, pos, value)
        check_config_aliases(first, third)
        for table, pos, value in locations:
            struct.pack_into('<H', table, pos, 21)
            with self.assertRaises(ValueError):
                check_config_aliases(first, third)
            struct.pack_into('<H', table, pos, value)

    def test_spmi_profile_rejects_property_and_slot_replacement(self):
        seg, tables = bytearray(0x2572ac), bytearray(0x14ec)
        struct.pack_into('<II', seg, 0x256b78, 0x60256c78, 0x60256b88)
        struct.pack_into('<I', seg, 0x2572a8, 0x46c)
        struct.pack_into('<I', seg, 0x256c7c, 0x38)
        struct.pack_into('<5I', seg, 0x2570e4, 0x02800189, 3, 0x1280018f, 23, 0xff00ff00)
        struct.pack_into('<19s', seg, 0x256e39, b'owner\0spmi_devices\0')
        struct.pack_into('<II', seg, 0x256c40, 4, 0x602ef4dc)
        struct.pack_into('<4I', tables, 0x14dc, 3, 0, 2, 0x602ef480)
        for record, prop, start, count in ((0x1480, 0x1450, 0, 896), (0x14a8, 0x146c, 896, 128)):
            struct.pack_into('<I20x', tables, record, 0xb000000)
            struct.pack_into('<I4xI', tables, record+20, 0x602ee000+prop, start)
            struct.pack_into('<H', tables, prop, count)
        check_spmi_profile(seg, tables)
        for blob, offsets in ((seg, (0x2572a8, 0x2570e8, 0x256e39, 0x256c44)),
                              (tables, (0x14dc, 0x14e8, 0x14a8, 0x14c4, 0x146c))):
            for offset in offsets:
                blob[offset] ^= 1
                with self.assertRaises(ValueError):
                    check_spmi_profile(seg, tables)
                blob[offset] ^= 1

    def test_gpio_directory_is_distinct_from_platform_record(self):
        code = bytes(0x261058)+b'GPIOINTADSP\0'
        data = bytearray(0x4a9bc)
        struct.pack_into('<III', data, 0x4a9b0, 210, 0, 0xf03fd91c)
        struct.pack_into('<I', data, 0x4a928, 0xf0365058)
        check_gpio_directory_name(code, data)
        for offset in (0x4a9b0, 0x4a9b8, 0x4a928):
            changed = data.copy()
            changed[offset] ^= 1
            with self.assertRaises(ValueError):
                check_gpio_directory_name(code, changed)
        with self.assertRaises(ValueError):
            check_gpio_directory_name(bytes(0x261058)+b'DAL_PLATFORM_INFO\0', data)

    def setUp(self):
        self.action = 'on property:sys.boot_completed=1\n    chown system system ' + OLC
        self.odm = record('odm')

    def test_constraint_target_decides_unknown_level_or(self):
        from merged_policy import sysfs_constraints
        header = struct.pack('<6I', 4, 4, 6, 0, 0, 1) + b'filefile'
        unknown = struct.pack('<III', 4, 32, 1)
        target = struct.pack('<IIIIIIIQ', 5, 12, 1, 64, 448, 1, 384, 1 << 33)
        target += struct.pack('<III', 64, 0, 0) * 2 + bytes(4)
        for op, result in [(3, True), (2, None)]:
            data = header + struct.pack('<II', 4, 3) + unknown + target + struct.pack('<III', op, 0, 0)
            self.assertEqual(sysfs_constraints(data, 0, len(data), 6, b'file', 4), [(4, result)])
            with self.assertRaises(ValueError):
                sysfs_constraints(data[:-1], 0, len(data)-1, 6, b'file', 4)

    def test_type_bitmap_identity_and_membership(self):
        from merged_policy import type_sets
        def node(bits):
            return struct.pack('<IIIIQ', 64, 64, 1, 0, bits)
        data = node(3) + node(2)
        self.assertEqual(type_sets(data, 0, 2), {1: {1, 2}, 2: {2}})
        for bad in (data[:-1], data + b'0', node(2) + node(2), node(5) + node(2)):
            with self.assertRaises(ValueError):
                type_sets(bad, 0, 2)

    def test_attribute_allow_requires_both_memberships(self):
        from merged_policy import expanded_sysfs_masks
        types = {418: {418, 16}, 848: {848}, 1536: {1536}, 1562: {1562, 3}, 3867: {3867}}
        rules = [(3, 16, 6, 1, 4), (1562, 418, 6, 1, 0x40000), (3, 16, 8, 1, 0x10000000),
                 (3, 49, 6, 1, 8), (3, 16, 6, 16, 8)]
        masks = expanded_sysfs_masks(rules, types)
        self.assertEqual(masks[1562], [0x40004, 0x10000000])
        self.assertEqual(masks[1536], [0, 0])

    def test_peripheral_teardown_references_are_confined_to_table_copies(self):
        check_teardown_slots(20, bytes(32))
        for address in (0x600ddeb0, 0x600e9dd0, 0x600ff630, 0x60107df0):
            with self.assertRaises(ValueError):
                check_teardown_slots(20, b'x'+struct.pack('<I', address))
        for index in (6, 18):
            with self.assertRaises(ValueError):
                check_teardown_slots(index, bytes(16))

    def test_usb_references_reject_unexpected_segments(self):
        check_usb_references(20, bytes(8))
        for target in (0x602f53e0, 0xe0f53590, 0x602f5c3c, 0xe0f53e20, 0x603d6d10):
            with self.assertRaisesRegex(ValueError, 'USB pointer literal'):
                check_usb_references(20, struct.pack('<I', target))
        for target in (0x600e5eb0, 0x600e7750, 0x600e6b50, 0x600e86f0, 0x600e9dd0):
            with self.assertRaises(ValueError):
                check_usb_references(20, bytes(1)+struct.pack('<I', target))
        for prefix in ('7a790006', 'dd790006', '777a0006', 'b2750306'):
            with self.assertRaises(ValueError):
                check_usb_references(20, bytes.fromhex(prefix))
        with self.assertRaises(ValueError):
            check_usb_references(6, bytes(0x7034))

    def test_event_socket_buffer_and_credential_failure(self):
        replay = WaffleHal.replay_event_socket
        target = 2*(1 << 24)
        small = replay(target-1, force_ok=False)
        self.assertTrue(small['force_attempted'] and small['closed'])
        self.assertFalse(small['bind_attempted'])
        unchecked = replay(target, force_ok=False, passcred_ok=False)
        self.assertFalse(unchecked['force_attempted'] or unchecked['closed'] or unchecked['sender_verified'])
        self.assertTrue(unchecked['bind_attempted'])
        self.assertTrue(replay(1, bind_ok=False)['closed'])
        with self.assertRaises(ValueError):
            replay(-1)

    def test_multicast_sender_metadata(self):
        def receive(**changes):
            meta = dict(control_len=32, control_type=2, port=0, groups=1, uid=1000)
            meta.update(changes)
            return WaffleHal.replay_device_sender('poll', b'ACTION=add', 'original', **meta)

        for uid in (0, 1000):
            event = receive(uid=uid)
            self.assertEqual(event['copied_uid'], uid)
            self.assertEqual(event['fields'], {'ACTION': b'add'})
            self.assertFalse(event['sender_verified'] or event['uid_filter_verified'])
        for change in (dict(control_len=15), dict(control_type=None), dict(control_type=1),
                       dict(port=1), dict(groups=0)):
            event = receive(**change)
            self.assertEqual((event['reject_errno'], event['fields'], event['call_site']), (5, {}, None))
            self.assertTrue(event['buffer_cleared'])
        self.assertEqual(receive(port=1)['copied_uid'], 1000)
        self.assertIsNone(receive(control_type=1)['copied_uid'])
        with self.assertRaises(ValueError):
            receive(port=False)

    def test_device_receive_boundaries(self):
        for path in ('scan', 'poll'):
            def receive(raw):
                return WaffleHal.replay_device_receive(path, raw, 'original')
            raw = b'add@/devices/test\0ACTION=add\0DEVPATH=/devices/test\0SUBSYSTEM=block'
            event = receive(raw)
            self.assertEqual(event['fields'], dict(ACTION=b'add', DEVPATH=b'/devices/test', SUBSYSTEM=b'block'))
            self.assertFalse(event['sender_verified'])
            self.assertEqual(receive(b'ACTION=add\0ACTION=remove\0\0DEVPATH=x')['fields'], {'ACTION': b'remove'})
            self.assertEqual(receive(bytes(8191))['parse_result'], 0)
            for size, result in [(0, 1), (8192, 2)]:
                rejected = receive(bytes(size))
                self.assertEqual(rejected['parse_result'], result)
                self.assertIsNone(rejected['call_site'])
            with self.assertRaises(ValueError):
                receive(bytes(8193))

    def test_device_scan_and_poll_callback(self):
        for path, pc in [('scan', 0x1339c0), ('poll', 0x133d24)]:
            call = WaffleHal.replay_device_callback(path, 0, 'original')
            self.assertEqual((call['call_site'], call['original_target']), (pc, 0xda9e0))
            self.assertFalse(call['active_aborter_verified'])
            self.assertIsNone(WaffleHal.replay_device_callback(path, 0, 'replacement')['original_target'])
            self.assertTrue(WaffleHal.replay_device_callback(path, 0, 'null')['empty_callable'])
            for status in (1, 2):
                self.assertIsNone(WaffleHal.replay_device_callback(path, status, 'original')['call_site'])

    def test_config_object_can_change_between_import_and_cleanup(self):
        changed = WaffleHal.replay_init_config('original', 'replacement')
        self.assertEqual((changed['invoke_slot'], changed['initial_invoke']), (48, 0x170a14))
        self.assertEqual(changed['cleanup']['slot'], 40)
        self.assertIsNone(changed['cleanup']['initial_target'])
        missing = WaffleHal.replay_init_config('null', 'null')
        self.assertIsNone(missing['invoke_slot'])
        unknown = WaffleHal.replay_init_config('replacement', 'original')
        self.assertIsNone(unknown['initial_invoke'])
        self.assertFalse(unknown['replacement_excluded'] or unknown['active_aborter_verified'])

    def test_inline_cleanup_keeps_replacement_target_unknown(self):
        for pointer, slot, target in [('null', None, None), ('original', 32, 0x7a108),
                                      ('replacement', 40, None)]:
            replay = WaffleHal.replay_inline_cleanup(pointer)
            self.assertEqual((replay['slot'], replay['initial_target']), (slot, target))
            self.assertFalse(replay['active_aborter_verified'])
        with self.assertRaises(ValueError):
            WaffleHal.replay_inline_cleanup('other')

    def test_new_mmio_subscriber_needs_review(self):
        from ota_policy import scan_blocks
        with self.assertRaisesRegex(ValueError, 'MMIO subscriber'):
            scan_blocks(b'__tracepoint_rwmmio_post_write'.ljust(4096, b'\0'))

    def test_post_load_logging_window_rejects_new_calls(self):
        image = bytearray(0x127b58)
        image[0x24a3d:0x24a4e] = b'/system/bin/init\0'
        pc = 0x127454
        post_load_logging(image)
        for instruction in (0xd63f0100, 0xd61f0100, 0x94000000 | ((0x2aa530-pc)//4),
                            0x14000000 | (((0x8e1fc-pc)//4) & 0x3ffffff)):
            struct.pack_into('<I', image, pc, instruction)
            with self.assertRaises(ValueError):
                post_load_logging(image)
        struct.pack_into('<I', image, pc, 0)
        with self.assertRaises(ValueError):
            post_load_logging(image + b'__android_log_set_aborter\0')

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

    def test_new_listener_configuration_requires_review(self):
        check_listener_options([[b'parallel_restorecon', b'enabled']])
        for key in (b'parallel_ueventd_main_loop', b'parallel_ueventd_main_loop_max_workers'):
            with self.assertRaises(ValueError):
                check_listener_options([[key, b'enabled']])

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
        self.assertEqual(len(self.odm['vendor_dlkm']['matching_vendor_boot_modules']), 12)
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
        for symbol in (b'nvmem_add_cell_lookups', b'nvmem_del_cell_lookups'):
            with patch('ota_policy.inflate', return_value=symbol), self.assertRaisesRegex(
                    ValueError, 'dynamic cell registration'):
                scan_blocks(bytes(4096))
        for term in (b'usb_shunt_gain_ppm', b'vbus_shunt_microohms', b'usbin_ocp_trip_status',
                     b'ibus_efuse_feedback', b'usb_in_current_sense_uohm', b'vbus_rsense_uohm', b'ibus_shunt_gain_ppm', b'usbin_efuse_trip',
                     b'usb_input_ocp_latch', b'ibus_fault_readback', b'usb_in_ocp_readback', b'ibus_shunt_milliohm', b'usbin_current_gain_ppm',
                     b'vbus_fuse_fault_gpio', b'usb_input_shunt_microohms', b'usbin_shunt_microohms', b'vbus_current_gain_ppm', b'usb_in_efuse_readback',
                     b'ibus_ocp_latch_status', b'usbin_trip_status', b'usbin_ocp_latch_status', b'usb_efuse_readback', b'vbus_shunt_uohms',
                     b'ibus_sense_gain_ppm', b'usb_input_rsense_uohm', b'oplus,pmic-ocp-device', b'OPLUS,PMIC-OCP-LOG', b'usb_in_shunt', b'ibus_monitor_gain',
                     b'vbus_ocp_latch', b'usb_shunt_microohms', b'USBin_RSNS', b'vbus_protection_status',
                     b'usb_in_shunt_uohm', b'ibus_adc_scale_ppm', b'usb_ocp_feedback', b'vbus_efuse_latch',
                     b'usbin_ocp_latched', b'ibus_ocp_feedback', b'ibus_shunt_ratio', b'usb_in_sense_uohm',
                     b'usb_efuse_fault', b'ibus_sense_ratio', b'oplus,pps_rmos_mohm', b'ibus_shunt_microohms',
                     b'ibus_shunt_uohms', b'usbin_sense_gain_ppm', b'vbus_ocp_readback',
                     b'vbus_efuse_feedback', b'input_ocp_latched'):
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
                              (self.odm['vendor_dlkm']['matching_vendor_boot_modules'], 'qti_ocp_notifier.ko', 'other'),
                              (self.odm['vendor_dlkm']['block_scan']['vendor_dlkm'], 'ocp_name_blocks', []),
                              (loader['post_load_dispatch']['inline_tables'], 'receive_limit', 8191),
                              (loader['post_load_dispatch']['inline_tables'], 'event_offsets', []),
                              (loader['post_load_dispatch']['inline_tables']['socket'], 'passcred_checked', True),
                              (loader['post_load_dispatch']['inline_tables']['socket'], 'requested_bytes', 8192),
                              (loader['post_load_dispatch']['inline_tables']['sender'], 'port', 1),
                              (loader['post_load_dispatch']['inline_tables']['sender'], 'uid_filter_verified', True),
                              (loader['post_load_dispatch']['inline_tables']['sender'], 'multicast', False),
                              (loader['post_load_dispatch']['inline_tables'], 'device_calls', []),
                              (loader['post_load_dispatch']['inline_tables'], 'nested_invoke', 0),
                              (loader['post_load_dispatch']['inline_tables'], 'nested_flag_stack', 40),
                              (loader['post_load_dispatch']['inline_tables'], 'helper_invoke', 0),
                              (loader['post_load_dispatch']['inline_tables'], 'boot_stack', [36, 40, 48, 72]),
                              (loader['post_load_dispatch']['inline_tables'], 'cmdline_stack', []),
                              (loader['post_load_dispatch']['inline_tables'], 'unchanged_target', 0),
                              (loader['post_load_dispatch']['inline_tables'], 'replacement_excluded', True),
                              (monitor, 'state_stride', 2), (monitor, 'cached_state_pointer', False),
                              (monitor, 'atomic_publication_verified', True),
                              (loader['post_load_dispatch'], 'targets_verified', True),
                              (loader['post_load_dispatch'], 'selected_calls', []),
                              (loader, 'post_load_direct_logging_sites', [0x127454]),
                              (loader, 'enforce_error_log', 0), (loader, 'restorecon_error_log', 0),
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


class RootStartupTests(unittest.TestCase):
    def test_relative_packet_requires_consistent_root_entry_and_segments(self):
        from ota_policy import root_clear_target
        header, directory, packet = bytearray(1876), bytearray(0x4604), bytearray(240)
        for i, virtual, physical in ((7, 0xf0100000, 0x9e400000), (9, 0xf0104000, 0x9e404000)):
            struct.pack_into('<II', header, 52+32*i+8, virtual, physical)
        struct.pack_into('<4I', header, 52+10*32+8, 0xf03b3000, 0x9e6b3000, 0x5a844, 0xaeb000)
        directory[0x45dc:0x45e9] = b'root_process\0'
        struct.pack_into('<I', directory, 0x4600, 0xf0100008)
        packet[0xec:] = directory[0x4600:]
        struct.pack_into('<III', packet, 0x60, 0x6008, 0x5a004028, 0x91ddc000)
        self.assertEqual(root_clear_target(header, directory, packet), 0xf0180274)
        for blob, index in ((header, 52+32*9+8), (header, 52+32*10+20), (directory, 0x4600), (packet, 0xec),
                            (packet, 0x60), (packet, 0x64), (packet, 0x68)):
            blob[index] ^= 4
            with self.assertRaises(ValueError):
                root_clear_target(header, directory, packet)
            blob[index] ^= 4

    def test_root_directory_follows_packed_offsets_and_count(self):
        from ota_policy import root_directory_record
        directory = bytearray(0x201cc)
        for offset, value in ((0x1e638, 0xfe1261b8), (0x201c8, 0xfe106020), (0x24, 1),
                              (0x68, 0x161156), (0x70, 0x2bc116f), (0x4600, 0xf0100008),
                              (0x4614, 46)):
            struct.pack_into('<I', directory, offset, value)
        directory[0x45dc:0x45e9] = b'root_process\0'
        self.assertEqual(root_directory_record(directory), (0x45dc, 0xf0100008, 46))
        for pos in (0x1e638, 0x201c8, 0x24, 0x68, 0x6a, 0x70, 0x72, 0x45cc,
                    0x45dc, 0x45fc, 0x4600, 0x4614, 0x1f99f):
            directory[pos] ^= 1
            with self.assertRaises(ValueError):
                root_directory_record(directory)
            directory[pos] ^= 1
        with self.assertRaises(ValueError):
            root_directory_record(directory[:-1])

    def test_root_mapping_requires_one_relative_translation_per_page(self):
        from ota_policy import check_root_mappings
        header, directory = bytearray(1876), bytearray(60+46*16)
        struct.pack_into('<I', header, 52+32+12, 0x9df00000)
        for index, va, pa, size in ((7, 0xf0100000, 0x9e400000, 240),
                                    (9, 0xf0104000, 0x9e404000, 4096),
                                    (10, 0xf03b3000, 0x9e6b3000, 0xaeb000)):
            struct.pack_into('<4I', header, 52+index*32+8, va, pa, 0, size)
        struct.pack_into('<4I', directory, 60, 0xf0100, 0x500, 0x2b3, 0x70205)
        struct.pack_into('<4I', directory, 76, 0xf03b3, 0x7b3, 0xaeb, 0x70203)
        check_root_mappings(header, directory, 0, 46)
        for pos, value in ((76, 0xf03b4), (80, 0x7b4), (84, 0xaea), (88, 0x70003),
                           (68, 0x2b4)):
            bad = bytearray(directory)
            struct.pack_into('<I', bad, pos, value)
            with self.assertRaises(ValueError):
                check_root_mappings(header, bad, 0, 46)

    def test_init_worker_fdes_bind_the_same_no_lsda_cie(self):
        from merged_policy import check_worker_unwind
        data = bytearray(0x51d24)
        cie = 0x42028
        data[cie:cie+17] = bytes.fromhex('1000000000000000017a5200017c1e011b')
        for pos, length, pc, end in ((0x4364c, 0x7c, 0x79ee4, 0x7a108),
                                     (0x514fc, 0x4c, 0x133bec, 0x133dd0),
                                     (0x5154c, 0x44, 0x133dd0, 0x135c0c),
                                     (0x51594, 0x24, 0x135c0c, 0x135db8),
                                     (0x516b4, 0x2c, 0x135fc0, 0x136014),
                                     (0x51720, 0x30, 0x136060, 0x1360cc),
                                     (0x51b24, 0x60, 0x13760c, 0x137cac),
                                     (0x51cec, 0x34, 0x1389ec, 0x138b84)):
            struct.pack_into('<IIiIB', data, pos, length, pos+4-cie, pc-pos-8, end-pc, 0)
        check_worker_unwind(data)
        for index in (cie+10, 0x43654, 0x4365c, 0x5150c, 0x51550, 0x51558, 0x5155c, 0x5159c, 0x515a4,
                      0x516c4, 0x51730, 0x51b30, 0x51b34, 0x51cf4, 0x51cfc):
            data[index] ^= 1
            with self.assertRaises(ValueError):
                check_worker_unwind(data)
            data[index] ^= 1
        with self.assertRaises(ValueError):
            check_worker_unwind(data[:0x51594])
