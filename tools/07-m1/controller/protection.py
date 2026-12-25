"""Offline interrupt, switch and protection evidence. Never access device registers."""
import hashlib
import json
import re
import struct

if __package__:
    from .charge import check_sequence, command, function_body, pointer_table, require, rodata
else:
    from charge import check_sequence, command, function_body, pointer_table, require, rodata


def diagnostics(path, messages):
    # Kernel printk strings may have a nonprinting log-level prefix. readelf
    # prints the first printable byte, one byte after the relocated address.
    strings = command('readelf', '-p', '.rodata.str1.1', str(path))
    for offset, message in messages.items():
        require(re.search(r'\[\s*%x\]\s+' % offset + re.escape(message), strings), message)


def adc_clear(adc, arb):
    check_sequence(function_body(arb, 'qpnpint_irq_domain_translate'),
                   'lsl w9, w9, #28', 'bfi w9, w10, #20, #8', 'ldr w10, [x8, #20]',
                   'bfi w9, w10, #16, #3', 'bfxil w9, w0, #0, #10', 'str x9, [x21]')
    check_sequence(function_body(arb, 'qpnpint_irq_ack'),
                   'mov w8, #0x1 ', 'ubfx x10, x9, #16, #3', 'lsl x20, x8, x10',
                   'mov w0, w20', '<writel_relaxed>', 'ldr x8, [x19, #8]', 'mov w10, #0x14 ',
                   'lsr x23, x8, #12', 'lsr w24, w8, #28', 'bfxil w23, w10, #0, #8',
                   'mov w2, w23', 'blr x8', 'str w20, [x8]', '<writel_relaxed>',
                   'mov w3, w23', '<pmic_arb_wait_for_done>')
    check_sequence(function_body(adc, 'adc5_gen3_isr'), 'add w1, w8, #0x4a', 'CALL26 regmap_bulk_read',
                   'tbnz w0, #31, 1f94 ', 'tbz w8, #0, 1e6c ', 'CALL26 complete',
                   'add w1, w8, #0x46', 'CALL26 regmap_bulk_read', 'tbnz w8, #31, 1ee4 ',
                   'add w1, w8, #0x4e', 'CALL26 regmap_bulk_write', '1f94:', 'mov w1, #0x4a ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x573 ', 'mov w1, #0x48 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x626 ', 'mov w1, #0x46 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x1fa ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x44a ')
    check_sequence(function_body(adc, 'tm_handler_work'), 'add w1, w8, #0x4c', 'tbnz w0, #31, 2360 ',
                   'add w1, w8, #0x50', 'tbnz w0, #31, 238c ', 'add w1, w8, #0xe5',
                   'tbnz w0, #31, 23b8 ', '2360:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x283 ',
                   '238c:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x128 ',
                   '23b8:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x599 ')
    check_sequence(function_body(adc, 'adc5_gen3_do_conversion'), 'add w1, w8, #0x4b',
                   'CALL26 regmap_bulk_write', 'tbnz w0, #31, 43c ', '43c:',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x3b8 ', 'mov w1, #0x4b ', 'b 468 ')
    return dict(arb_ack_offset=0x14, eoc_status=0x4a, conversion_tail=0x4b, fault_tail=0x4e,
                tm_status=0x48, tm_tail=0x4c, write_one_to_clear_verified=False,
                eoc_deassertion_verified=False, irq_drain_verified=False)


def disconnect_trace(code):
    inner = function_body(code, 'wcd_usbss_dpdm_switch_update')
    check_sequence(inner, 'mov w1, #0x403 ', 'CALL26 regmap_update_bits_base',
                   'cbnz w0, 11c8 ', '10e4:', 'mov w1, #0x415 ', 'CALL26 regmap_update_bits_base',
                   'mov w20, w0', 'cbnz w0, 11e4 ', 'tbz w19, #0, 1128 ', '1128:',
                   '<release_runtime_env>', 'mov w0, w20', '11c8:',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x99c ', 'CALL26 _printk', 'b 10e4 ',
                   '11e4:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x1d8 ', 'CALL26 _printk',
                   'tbnz w19, #0, 111c ', 'b 1128 ')
    scan = function_body(code, 'wcd_usbss_switch_update').split('2034: ', 1)[-1]
    check_sequence(scan, 'mov w1, wzr', 'CALL26 wcd_usbss_dpdm_switch_update 203c:',
                   'ldr x8, [x21]', 'adrp x0,', 'CALL26 _printk', 'mov w1, #0x400 ',
                   'CALL26 regmap_read', 'mov w1, #0x403 ', 'CALL26 regmap_read', 'cbz w0, 2120 ',
                   'mov w8, #0xffff ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x42 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x8ea ', 'mov w1, #0x415 ',
                   'CALL26 regmap_read', 'cbz w0, 24d8 ', 'mov w8, #0xffff ',
                   'mov w1, #0x419 ', 'CALL26 regmap_read', 'mov w19, w0', 'cbnz w0, 258c ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x329 ', 'CALL26 _printk',
                   '<release_runtime_env>', 'CALL26 mutex_unlock', 'mov w0, w19')
    require(scan.count('CALL26 regmap_read') == 26, 'WCD scan changed')
    return dict(scan_reads=26, return_status_register=0x419, dpdm_error_can_be_lost=True,
                previous_read_error_can_be_lost=True, physical_open_verified=False)


def replay_disconnect(first, second, reads):
    """Only the branch reaching both updates and the complete diagnostic scan."""
    require(len(reads) == 26 and all(type(v) is int and -4095 <= v <= 0
                                    for v in (first, second, *reads)), 'invalid regmap results')
    return dict(dpdm_return=second, switch_return=reads[-1],
                failed=any((first, second, *reads)), physical_open_verified=False)


def temperature_trace(code):
    check_sequence(function_body(code, 'oplus_virtual_buck_probe'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x6d14e ', 'CALL26 of_get_named_gpio_flags',
                   'str w0, [x19, #320]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x4bc12 ',
                   'CALL26 pinctrl_lookup_state', 'str x0, [x19, #328]',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x1afde ', 'CALL26 pinctrl_lookup_state',
                   'str x0, [x19, #336]', 'mov x1, x0', 'CALL26 pinctrl_select_state',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x3bdf1 ', 'CALL26 iio_channel_get',
                   'str x0, [x19, #184]', 'ADD_ABS_LO12_NC .rodata.str1.1+0xaf90 ',
                   'CALL26 iio_channel_get', 'str x0, [x19, #192]')
    check_sequence(function_body(code, 'oplus_chg_vb_get_usb_temp_volt'),
                   'ldr x0, [x20, #184]', 'CALL26 iio_read_channel_processed', 'tbnz w0, #31, 10a228 ',
                   'LDST32_ABS_LO12_NC .data+0x7928 ', 'ldr x0, [x20, #192]',
                   'CALL26 iio_read_channel_processed', 'tbnz w0, #31, 10a250 ',
                   'LDST32_ABS_LO12_NC .data+0x792c ', '10a228:', 'ldr w9, [x9]',
                   'LDST32_ABS_LO12_NC .data+0x7928 ', 'str w9, [x8]', '10a250:', 'ldr w8, [x8]',
                   'LDST32_ABS_LO12_NC .data+0x792c ', 'str w8, [x19]', 'mov w0, wzr')
    check_sequence(function_body(code, 'oplus_usbtemp_dischg_action'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x7da7 ', 'CALL26 find_votable',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xfe647 ', 'CALL26 vote', 'CALL26 usleep_range_state',
                   'mov w1, #0x202 ', 'CALL26 oplus_chg_ic_debug_get_func', 'mov w1, #0x1 ', 'blr x8')
    check_sequence(function_body(code, 'oplus_chg_vb_set_usb_dischg_enable'),
                   'mov w2, #0x202 ', 'CALL26 oplus_chg_ic_func_check_support_by_table',
                   'ldr x8, [x21, #336]', 'ldr x9, [x21, #328]', 'tst w19, #0x1 ',
                   'csel x1, x9, x8, ne', 'CALL26 pinctrl_select_state')
    check_sequence(function_body(code, 'oplus_chg_vb_get_usb_dischg_status'),
                   'mov w2, #0x203 ', 'CALL26 oplus_chg_ic_func_check_support_by_table',
                   'ldr w0, [x21, #320]', 'CALL26 gpio_to_desc', 'CALL26 gpiod_get_raw_value',
                   'mov w8, w0', 'mov w0, wzr', 'cmp w8, #0x0 ', 'cset w8, ne', 'strb w8, [x19]')
    return dict(temperature_cache_on_error=True, discharge_set_id=514, discharge_status_id=515,
                gpio_error_nonzero_possible=True, hardware_cutoff_verified=False)


def sense_names(data):
    """Supplement the live property walk with the pinned FDT string block."""
    require(len(data) >= 40, 'short FDT header')
    header = struct.unpack_from('>10I', data)
    start, length = header[3], header[8]
    require(header[0] == 0xd00dfeed and 40 <= start < start + length <= header[1] <= len(data),
            'invalid FDT strings')
    block = data[start:start+length]
    require(block.endswith(b'\0'), 'unterminated FDT strings')
    pattern = re.compile(rb'shunt|resistor|resist.*(sense|sample)|(?:milli|micro).?ohm|'
                         rb'(?:^|[-_,])(?:r|sense)[-_]?(?:sample|sns|sense)|'
                         rb'(?:batt|gauge|ibus|iin|usb|curr|adc).*(?:gain|offset|calib|ratio)|'
                         rb'(?:sense|sample).*ohm', re.I)
    return sorted({name.decode() for name in block.split(b'\0') if pattern.search(name)})


def pmic_parent(path):
    diagnostics(path, {14: 'qcom,can-sleep'})
    require(b'alias=of:N*T*Cqcom,spmi-pmic\0' in path.read_bytes(), 'PMIC parent binding')
    code = command('objdump', '-dr', str(path))
    check_sequence(function_body(code, 'pmic_spmi_probe'), 'ADD_ABS_LO12_NC .rodata.str1.1+0xe ',
                   'CALL26 of_find_property', 'ADD_ABS_LO12_NC .rodata+0x1838 ', 'cmp x0, #0x0',
                   'ADD_ABS_LO12_NC .rodata+0x1980 ', 'csel x1, x9, x8, eq',
                   'CALL26 __devm_regmap_init_spmi_ext', 'cmn x0, #0xfff', 'd0 <',
                   'CALL26 devm_regmap_qti_debugfs_register', 'CALL26 devm_of_platform_populate')
    require(struct.unpack_from('<I16xI', rodata(path), 0x1988) == (16, 8), 'PMIC config words')
    return dict(compatible='qcom,spmi-pmic', absent_config=0x1980, present_config=0x1838,
                extended_bus=True, live_binding_verified=False)


def pps_input(path, code):
    if __package__:
        from .definitions import btf_blob, enums, decode
    else:
        from definitions import btf_blob, enums, decode
    diagnostics(path, {0x21129: 'node_name', 0x73cc2: 'pps_input'})
    require(b'pps_rmos_mohm' not in path.read_bytes(), 'new PPS resistance literal')
    blob = btf_blob(path)
    base, _, fields = decode(blob)
    layouts = []
    _, strings = enums(blob, structures=layouts)
    key = base + strings.index(b'rmos_mohm\0')
    require(sorted((len(group), bits) for group in layouts for field, _, bits in group if field == key)
            == [(144, 2936*8), (179, 3644*8)], 'PPS resistance field layout')
    ids = fields('OPLUS_IC_FUNC_EXIT')
    require([ids['OPLUS_IC_FUNC_'+k] for k in ('CP_GET_VAC', 'CP_GET_IIN', 'GET_PPS_STATUS')]
            == [310, 307, 1007], 'PPS function ids')
    probe = function_body(code, 'oplus_pps_probe')
    check_sequence(probe, 'ADD_ABS_LO12_NC .rodata.str1.1+0x21129 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x73cc2 ',
                   'ADD_ABS_LO12_NC .text+0x9f090 ', 'CALL26 of_property_read_string', 'CALL26 strcmp',
                   'cbz w0, 9622c ', '9622c:', 'mov x3, x26', 'CALL26 oplus_imp_node_register')
    read = function_body(code, 'oplus_pps_get_input_node_impedance')
    check_sequence(read, 'mov w1, #0x136 ', 'CALL26 oplus_chg_ic_debug_get_func', 'add x1, sp, #0x4',
                   'blr x8', 'mov w1, #0x133 ', 'CALL26 oplus_chg_ic_debug_get_func', 'mov x1, sp',
                   'blr x8', 'mov w1, #0x3ef ', 'CALL26 oplus_chg_ic_debug_get_func', 'add x1, x19, #0xb18',
                   'blr x8', 'tbnz w0, #31, 9f330 ', 'ldrh w8, [x19, #2840]', 'ldr w9, [sp, #4]',
                   'sub w8, w8, w9', 'mov w9, #0x3e8 ', 'mul w8, w8, w9', 'ldr w9, [sp]', 'sdiv w0, w8, w9')
    require(not re.search(r'#(?:2936|0xb78)\b', probe + read), 'direct PPS resistance access')
    return dict(rmos_offsets=[2936, 3644], input_callback=0x9f090, functions=[310, 307, 1007],
                direct_consumer_verified=False, shunt_calibration_verified=False)


def sdam_provider(path):
    code = command('objdump', '-dr', str(path))
    require(b'alias=of:N*T*Cqcom,spmi-sdam\0' in path.read_bytes(), 'SDAM binding')
    check_sequence(function_body(code, 'sdam_probe'), 'CALL26 dev_get_regmap', 'CALL26 regmap_read',
                   'lsl w9, w9, #5', 'str w9, [x20, #164]', 'ADD_ABS_LO12_NC .text+0x278 ',
                   'ADD_ABS_LO12_NC .text+0x19c ', 'stp x8, x9, [x20, #96]', 'CALL26 devm_nvmem_register')
    read = function_body(code, 'sdam_read')
    check_sequence(read, 'mov x19, x3', 'mov w20, w1', 'cbz x3, 22c ', 'cmp w20, #0x40',
                   'ldr w8, [x0, #164]', 'add w8, w8, #0x3f', 'cmp w20, w8',
                   'add x9, x19, w20, uxtw', 'sub x9, x9, #0x1', 'cmp x9, w8, uxtw',
                   'b.ls 1fc ', '1fc:', 'ldr w9, [x0, #160]', 'mov x3, x19',
                   'add w1, w9, w20', 'CALL26 regmap_bulk_read', 'tbnz w0, #31, 24c ')
    require(read.count('CALL26 regmap_bulk_read') == 1 and not re.search(
        r'CALL26 (?:mutex_|.*spin_lock|regmap_.*write|regmap_update)', read), 'SDAM serialization')
    return dict(ext_read_limits=[16, 8], long_read_opcode=0x38, runtime_segmentation_verified=False,
                binding='qcom,spmi-sdam', read_offset=0x19c, bulk_sites=1, regmap_lock_slots=[48, 56],
                effective_lock_verified=False, cross_read_snapshot_verified=False)


def audit(folder, charger, switch):
    extra = folder / 'protection'
    arb, bcl, ocp = [extra / (name + '.ko') for name in ('spmi_pmic_arb', 'bcl_pmic5', 'qti_ocp_notifier')]
    adc = folder / 'adc/qcom_spmi_adc5_gen3.ko'
    diagnostics(adc, {0x574: '3adc read eoc status', 0x627: '3adc read TM status',
                      0x1fb: '3adc read status1', 0x44b: '3Unexpected conversion fault',
                      0x284: '3adc write TM status', 0x129: '3adc write status clear conv_req',
                      0x59a: '3adc write conv_req', 0x3b9: '3adc write to register'})
    diagnostics(folder / 'wcd_usbss_i2c.ko', {0x99d: '3%s(): Failed to write dpdm_en_value',
                0x1d9: '3%s(): Failed to write equalizer1_en', 0x43: '3WCD switch registers[0x400~0x407]',
                0x8eb: '3WCD switch registers[0x408~0x40f]', 0x32a: '3WCD switch registers[0x410~0x419]'})
    diagnostics(folder / 'oplus_chg_v2.ko', {0x6d14e: 'oplus,dischg-gpio', 0x4bc12: 'dischg_enable',
                0x1afde: 'dischg_disable', 0x3bdf1: 'usb_temp_adc_l', 0xaf90: 'usb_temp_adc_r',
                0x7da7: 'WIRED_CHARGE_SUSPEND', 0xfe647: 'USB_VOTER'})
    table = pointer_table(command('readelf', '-Wr', str(arb)))
    require(list(table.values()).count(('.text', 0x258c)) == 1, 'SPMI ack relocation')
    def disassemble(driver):
        return command('objdump', '-dr', str(driver))

    parent = extra/'qcom_spmi_pmic.ko'
    sdam = extra/'nvmem_qcom_spmi_sdam.ko'
    battery = disassemble(bcl)
    check_sequence(function_body(battery, 'bcl_read_ibat'), 'CALL26 regmap_read', 'CALL26 regmap_bulk_read')
    check_sequence(function_body(battery, 'bcl_set_ibat'), 'CALL26 disable_irq_nosync',
                   'CALL26 regmap_write', 'CALL26 enable_irq')
    notifier = disassemble(ocp)
    check_sequence(function_body(notifier, 'ocp_notifier_read_entry'), 'CALL26 nvmem_cell_read')
    check_sequence(function_body(notifier, 'ocp_notifier_handler'), '<ocp_notifier_read_entry>',
                   '<ocp_notifier_log_event>', 'CALL26 idr_find', 'mov w1, #0x2 ',
                   'CALL26 regulator_notifier_call_chain')
    trees = ['base2.dtb'] + [f'board{i}.dtbo' for i in range(3, 24, 4)]
    candidates = {name: sense_names((folder / name).read_bytes()) for name in trees}
    return dict(pmic=pmic_parent(parent), pps=pps_input(folder / "oplus_chg_v2.ko", charger),
                sdam=sdam_provider(sdam), bus=bus_trace(folder / "wcd_usbss_i2c.ko", switch), feedback=feedback_trace(folder, charger),
                sense_name_candidates=candidates, module_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (arb, bcl, ocp, sdam, parent)},
                adc=adc_clear(disassemble(adc), disassemble(arb)), switch=disconnect_trace(switch),
                thermal=temperature_trace(charger), bcl_ibat_write_path=True, ocp_notification=True,
                independent_input_protection_verified=False, load_permitted=False)


def transfer_result(operation, attempts):
    """Replay one byte read or one write at the WCD bus boundary, after page selection."""
    require(operation in ('read', 'write'), 'bad operation')
    expected = 2 if operation == 'read' else 1
    require(len(attempts) in (1, 2) and all(type(v) is int and -4095 <= v <= expected for v in attempts),
            'invalid bus results')
    require((attempts[0] == expected) == (len(attempts) == 1), 'wrong retry count')
    complete = attempts[-1] == expected
    return dict(callback_status=0 if complete else attempts[-1], complete=complete,
                physical_open_verified=False)


def bus_trace(path, code):
    table = pointer_table(command('readelf', '-Wr', str(path)))
    require(table.get(('.data', 0xf50)) == ('.data', 0), 'WCD register defaults')
    for offset, callback in [(0xea0, 0x34), (0xfc8, 0xfc), (0xff0, 0x240)]:
        require(table.get(('.data', offset)) == ('.text', callback), 'WCD regmap callback')
    check_sequence(function_body(code, 'wcd_usbss_probe'), 'ADD_ABS_LO12_NC wcd_usbss_regmap_config',
                   'CALL26 wcd_usbss_regmap_init')
    check_sequence(function_body(code, 'wcd_usbss_regmap_init'), 'ADD_ABS_LO12_NC .data+0xfb8 ',
                   'CALL26 __devm_regmap_init')
    check_sequence(function_body(code, 'wcd_usbss_volatile_register'), 'ADD_ABS_LO12_NC wcd_usbss_reg_access',
                   'ldrb w8, [x8, w1, uxtw]', 'and w8, w8, #0x3 ', 'cmp w8, #0x1 ', 'cset w0, eq')
    dump = command('objdump', '-s', '-j', '.rodata', str(path))
    rows = re.findall(r'^ 04[01]0 ((?:[a-f0-9]{8} ){4})', dump, re.M)
    access = bytes.fromhex(''.join(rows))[:26]
    require(len(access) == 26 and set(access) == {1, 3}, 'WCD access flags')
    volatile = [0x400+i for i, flags in enumerate(access) if flags == 1]
    check_sequence(function_body(code, 'wcd_usbss_reset_routine'), 'CALL26 regcache_mark_dirty',
                   'CALL26 regcache_sync 3bc:', 'ldr x0, [x8]', 'CALL26 regmap_update_bits_base')
    check_sequence(function_body(code, 'regmap_bus_read'), '<wcd_usbss_page_write>', 'cbnz w0, 42c ',
                   'b.ls 428 ', 'CALL26 i2c_transfer', 'cmp w0, #0x2 ', 'b.eq 2f4 ',
                   'CALL26 i2c_transfer', 'cmp w0, #0x2 ', 'b.eq 2f4 ', 'mov w23, w0',
                   'mov w0, w23', 'tbz w23, #31, 42c ', 'b 4bc ', '428:', 'mov w0, wzr',
                   '42c:', 'mov w20, w0', 'CALL26 mutex_unlock', 'mov w0, w20', 'ret',
                   '4bc:', 'mov w0, w23', 'b 42c ')
    check_sequence(function_body(code, 'wcd_usbss_i2c_write_device'),
                   'CALL26 i2c_transfer', 'cmp w0, #0x1 ', 'b.eq 6c0 ',
                   'CALL26 i2c_transfer', 'cmp w0, #0x1 ', 'b.ne 714 ', '6c0:', 'mov w21, wzr',
                   '6c4:', 'CALL26 kfree', 'mov w0, w21', 'ret', '714:', 'mov w20, w0',
                   'mov w21, w20', 'b 6c4 ')
    check_sequence(function_body(code, 'wcd_usbss_page_write'), 'ldrb w8, [x0, #377]',
                   'ldrb w8, [x21, #376]', 'cmp w20, w8', 'b.ne 574 ', 'mov w0, wzr', 'b 590 ',
                   '<wcd_usbss_i2c_write_device>', 'tbnz w0, #31, 5c8 ', 'strb w20, [x21, #376]',
                   'strb w23, [x21, #377]', '<wcd_usbss_i2c_write_device>', 'tbnz w0, #31, 5e8 ',
                   'strb w20, [x21, #376]')
    return dict(volatile_scan_registers=volatile, retries=1, zero_message_false_success=True,
                page_cache_can_diverge=True, diagnostic_freshness_verified=False)


def feedback_trace(folder, charger):
    extra = folder / 'protection'
    inventory = json.loads((extra / 'inventory.json').read_text())
    require(inventory['modules'] == 374 and inventory['notifier_candidates'] ==
            ['dwc3_msm', 'qcom_pm8008_regulator', 'ufs_qcom'], 'review notifier candidates')
    controller = folder / 'dwc3_msm.ko'
    diagnostics(controller, {0x1e88: 'dpdm'})
    dwc, pm, ufs = [command('objdump', '-dr', str(p)) for p in
                    (controller, extra / 'qcom_pm8008_regulator.ko', extra / 'ufs_qcom.ko')]
    check_sequence(function_body(dwc, 'dwc3_msm_probe'), 'ADD_ABS_LO12_NC .rodata.str1.1+0x1e88 ',
                   'CALL26 devm_regulator_get_optional', 'str x0, [x19, #1264]', 'CALL26 regulator_is_enabled',
                   'cbz w0, 58dc ', 'ldr x0, [x19, #1264]', 'ADD_ABS_LO12_NC .text+0x71c8 ',
                   'CALL26 regulator_register_notifier')
    check_sequence(function_body(dwc, 'dwc_dpdm_cb'), '71c8:', 'cmp x1, #0x80 ', 'b.ne 71dc ',
                   '71dc:', 'ret', 'CALL26 queue_work_on')
    check_sequence(function_body(ufs, 'ufs_qcom_init'), 'ADD_ABS_LO12_NC .text+0x9d14 ',
                   'CALL26 devm_regulator_register_notifier')
    check_sequence(function_body(ufs, 'ufs_qcom_vdd_hba_reg_notifier'), '9d14:', 'cmp x1, #0x80 ',
                   'b.ne 9d40 ', '9d40:', 'ret')
    check_sequence(function_body(pm, 'pm8008_regulator_probe'), 'ADD_ABS_LO12_NC .text+0x1240 ',
                   'CALL26 devm_regulator_register_notifier')
    check_sequence(function_body(pm, 'pm8008_ldo_cb'), '1240:', 'cmp x1, #0x2 ', 'b.ne 12a0 ',
                   'CALL26 regmap_bulk_read', 'tbnz w8, #5, 1314 ', '1314:', 'CALL26 regmap_update_bits_base',
                   'CALL26 regmap_update_bits_base', 'mov w1, #0x2 ', 'CALL26 regulator_notifier_call_chain')
    check_sequence(function_body(charger, 'oplus_usbtemp_restart_work'), 'mov w1, #0x203 ',
                   'CALL26 oplus_chg_ic_debug_get_func', 'add x1, sp, #0x4', 'blr x8',
                   'tbnz w0, #31, 164064 ', 'ldrb w8, [sp, #4]', 'cmp w8, #0x1 ', 'b.ne 16401c ',
                   'CALL26 oplus_wired_clear_usb_status', 'mov w1, #0x202 ',
                   'CALL26 oplus_chg_ic_debug_get_func', 'mov w1, wzr', 'blr x8 1640f4:',
                   'ldr w8, [x20]', 'CALL26 find_votable', 'mov w2, wzr', 'CALL26 vote')
    return dict(inventory=inventory, event_filters=dict(dwc_dpdm_cb=128, pm8008_ldo_cb=2,
                ufs_qcom_vdd_hba_reg_notifier=128), usb_ocp_subscriber_verified=False,
                restart_checks_gpio=True, independent_discharge_feedback_verified=False)
