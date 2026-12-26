"""Offline interrupt, switch and protection evidence. Never access device registers."""
import hashlib
import json
import re
import struct

if __package__:
    from .charge import check_sequence, command, function_body, jump, pointer_table, require, rodata, selector_entry
else:
    from charge import check_sequence, command, function_body, jump, pointer_table, require, rodata, selector_entry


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
    config = rodata(path)[0x1980:0x1980+328]
    slots = pointer_table(command('readelf', '-Wr', str(path)))
    require(config[80] == 0 and config[88:104] == bytes(16) and config[168] == 1
            and config[300:302] == bytes(2)
            and all(('.rodata', 0x1980+i) not in slots for i in (88, 96)), 'PMIC lock config')
    return dict(static_lock='spin_lock_irqsave', compatible='qcom,spmi-pmic', absent_config=0x1980, present_config=0x1838,
                extended_bus=True, live_binding_verified=False)


def pps_properties(code, probe):
    check_sequence(function_body(code, 'oplus_get_node_by_type'), 'mov x19, x0',
                   'CALL26 oplus_gauge_get_battery_type_str', 'cbnz w0, 17235c ',
                   'add x1, sp, #0x8', 'mov x0, x19', 'CALL26 of_get_child_by_name',
                   'cmp x0, #0x0', 'csel x19, x19, x0, eq', '17235c:', 'mov x0, x19')
    require(probe.count('CALL26 oplus_get_node_by_type') == 8, 'PPS node selectors')
    # Linear argument sites only. Helpers and remote decoders remain outside this scan.
    calls = re.finditer(r'R_AARCH64_CALL26 of_(?:property_read_variable_u32_array|find_property|'
                        r'property_read_string|property_count_elems_of_size)\b', probe)
    literal = saved = 0
    for call in calls:
        args = list(re.finditer(r'\b(?:add|mov|ldr|ldur|adrp) x1, ', probe[:call.start()]))
        require(bool(args), 'missing PPS key')
        arg = probe[args[-1].start():call.start()]
        if arg.startswith('mov x1, x22 '):
            saved += 1
        else:
            require(re.match(r'add x1, x1, #0x0 [0-9a-f]+: R_AARCH64_ADD_ABS_LO12_NC '
                             r'\.rodata\.str1\.1\+0x[0-9a-f]+ ', arg), 'review PPS key')
            literal += 1
    require((literal, saved) == (44, 1), 'PPS property sites')
    return dict(battery_selectors=8, property_calls=literal+saved, dynamic_rmos_verified=False)


def glink_dispatch(path):
    """Separate endpoint loss, client removal and platform teardown."""
    code = command('objdump', '-dr', str(path))
    def body(suffix):
        return function_body(code, 'pmic_glink_'+suffix)

    slots = pointer_table(command('readelf', '-Wr', str(path)))
    require([slots.get(('.data', 0x138+i)) for i in (192, 200)] ==
            [('.text', 0x109c), ('.text', 0x1174)], 'RPMsg remove and receive slots')
    check_sequence(body('probe'), 'ADD_ABS_LO12_NC .text+0xacc ', 'str x9, [x19, #208]')
    # Platform driver +0x30 embeds device_driver. Bit zero at +32
    # suppresses bind attributes. This only checks the initial value.
    section = re.search(r'\]\s+\.data\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                        command('readelf', '-WS', str(path)))
    require(section and int(section[2], 16) > 0x90
            and not path.read_bytes()[int(section[1], 16) + 0x90] & 1
            and slots.get(('.data', 0x48)) == ('.text', 0x9c0),
            'PMIC platform unbind candidate')
    native = path.with_name('qcom_glink.ko')
    ops = pointer_table(command('readelf', '-Wr', str(native)))
    require(ops.get(('.rodata', 0x128)) == ('.text', 0x28e4), 'endpoint destroy operation')
    transport = command('objdump', '-dr', str(native))
    check_sequence(function_body(transport, 'qcom_glink_alloc_channel'),
                   '1edc:', 'str wzr, [x19, #312]', '1ef0:', 'str wzr, [x19, #280]')
    check_sequence(function_body(transport, 'qcom_glink_work'),
                   '908:', 'str wzr, [x23, #280]', '90c:', 'strb wzr, [x23, #393]',
                   'd60:', 'add x0, x24, #0x138 ', 'CALL26 complete_all')
    check_sequence(function_body(transport, 'qcom_glink_native_rx'),
                   '39e0:', 'add x0, x22, #0x118 ', 'CALL26 complete_all')
    check_sequence(function_body(transport, 'qcom_glink_announce_create'),
                   '2544:', 'add x0, x19, #0x118 ', 'CALL26 completion_done',
                   'tbz w0, #0, 2620 ', '2558:', 'strb w8, [x19, #393]')
    work = function_body(transport, 'qcom_glink_work')
    check_sequence(work, '7cc:', 'ldrh w1, [x20, #16]', 'ldrh w28, [x20, #18]',
                   '874:', 'cmp w1, #0x3 ', 'b.eq 968 ', '884:', 'cmp w1, #0xb ', 'b.ne 770 ',
                   'CALL26 __wake_up', 'add x0, x19, #0x50 ', 'CALL26 idr_find', 'cbz x0, fac ',
                   '8e8:', 'ldr w1, [x23, #128]', 'CALL26 idr_remove', 'str wzr, [x23, #128]',
                   'CALL26 _raw_spin_unlock_irqrestore', '908:', '90c:', 'b fd4 ')
    # A repeated CLOSE with a missing remote ID reaches the warning.
    # Waiting for TX space is distinct from resending a written ACK.
    check_sequence(work, '780:', 'CALL26 kfree', '99c:', 'cbz x22, f98 ',
                   'a3c:', 'mov w5, #0x1 ', 'bl 1ae8 ', 'a44:', 'add x0, x19, #0x4c ',
                   'CALL26 idr_remove', 'f98:', 'CALL26 __warn_printk', 'brk #0x800 ', 'b 780 ')
    check_sequence(function_body(transport, 'qcom_glink_tx'),
                   'blr x9 ', 'cmp x0, x26 ', 'b.cs 1d98 ', 'CALL26 schedule_timeout',
                   'CALL26 finish_wait', 'blr x8 ', 'cmp x0, x26 ', 'b.cc 1ba8 ',
                   '1d98:', '1dcc:', 'blr x8 ', 'CALL26 mbox_send_message',
                   'ldr x0, [x19, #72]', 'mov w1, wzr ', 'CALL26 mbox_client_txdone',
                   'mov w20, wzr ')
    check_sequence(function_body(transport, 'qcom_glink_native_rx'),
                   '4074:', 'blr x8 ', 'tbz w0, #31, 42f0 ', 'cbz x8, 42ec ',
                   'CALL26 ___ratelimit', 'cbz w0, 42ec ', 'CALL26 _dev_err',
                   'b 42ec ', '42ec:', '42f0:', 'CALL26 _raw_spin_unlock_irqrestore')
    check_sequence(work, '968:', 'add x0, x19, #0x68 ', 'CALL26 idr_find', 'cbz x22, f98 ',
                   'add x0, x22, #0xc0 ', 'CALL26 kthread_cancel_work_sync', 'ldr x8, [x22, #96]',
                   'cbz x8, 9fc ', 'CALL26 rpmsg_unregister_device', 'str xzr, [x22, #96]',
                   'ldr w3, [x22, #132]', 'mov w8, #0xb ', 'strh w3, [sp, #10]',
                   '<qcom_glink_tx>', 'a44:', 'CALL26 _raw_spin_lock_irqsave', 'ldr w1, [x22, #132]',
                   'CALL26 idr_remove', 'str wzr, [x22, #132]', 'CALL26 _raw_spin_unlock_irqrestore',
                   'b ff8 ', 'fdc:', 'ldxr', 'stlxr', 'b.eq 924 ', 'ff8:', 'ldxr', 'stlxr', 'b.eq a84 ')
    check_sequence(work, 'd34:', 'add x0, x19, #0x68 ', 'add w3, w28, #0x1 ',
                   'mov w2, w28', 'CALL26 idr_alloc ', 'tbnz w0, #31, f84 ',
                   'str w0, [x24, #132]', 'CALL26 complete_all')
    check_sequence(function_body(transport, 'qcom_glink_send_open_req'),
                   '2738:', 'add x0, x19, #0x128 ', 'mov w2, #0x1 ', 'mov w3, #0x10000 ',
                   'CALL26 idr_alloc_cyclic', 'mov w22, w0', 'tbnz w22, #31, 2864 ',
                   'str w22, [x20, #128]', '2808:', '<qcom_glink_tx>', 'cbz w0, 2864 ',
                   '2844:', 'ldr w1, [x20, #128]', 'CALL26 idr_remove', 'str wzr, [x20, #128]')
    check_sequence(function_body(transport, 'qcom_glink_native_rx'),
                   '344c:', 'ldrh w21, [sp, #42]', '397c:', 'add x0, x19, #0x128 ',
                   'mov x1, x21', 'CALL26 idr_find', 'cbz x0, 3f68 ', 'mov x22, x0',
                   'CALL26 _raw_spin_unlock_irqrestore', '39e0:', 'CALL26 complete_all')
    smem = command('objdump', '-dr', str(path.with_name('qcom_glink_smem.ko')))
    check_sequence(function_body(smem, 'qcom_glink_smem_register'),
                   'mov x3, x20 ', 'ADD_ABS_LO12_NC .text+0x504 ', 'str x9, [x20, #32]',
                   'CALL26 qcom_glink_native_probe')
    check_sequence(function_body(transport, 'qcom_glink_native_probe'),
                   'mov x24, x3 ', 'stp x23, x24, [x0, #80]')
    check_sequence(function_body(transport, 'qcom_glink_tx'),
                   '1d9c:', 'ldr x0, [x19, #88]', 'ldr x8, [x0, #32]',
                   'blr x8 ', 'CALL26 mbox_send_message', 'CALL26 mbox_client_txdone')
    check_sequence(function_body(smem, 'glink_smem_tx_avail'), 'ldp x9, x8, [x0, #48]',
                   'ldr w8, [x8]', 'ldr w9, [x9]', 'subs w8, w9, w8', 'b.ls 4d0 ',
                   'add w8, w8, w9', 'subs w8, w8, #0x10', 'csel w8, wzr, w8, cc')
    check_sequence(function_body(smem, 'glink_smem_tx_write'), 'CALL26 memcpy',
                   'add w9, w25, #0x7 ', 'dsb st ', 'and w9, w9, #0xfffffff8 ',
                   'ldr x10, [x19, #56]', 'str w8, [x10]')
    check_sequence(function_body(smem, 'qcom_glink_smem_unregister'),
                   '67c:', 'CALL26 qcom_glink_native_remove')
    check_sequence(function_body(transport, 'qcom_glink_rx_defer'),
                   '4894:', 'add x24, x19, #0x110 ', 'CALL26 __list_add_valid',
                   'str x21, [x19, #280]', 'CALL26 _raw_spin_unlock_irqrestore',
                   'add x2, x19, #0xd8 ', 'CALL26 queue_work_on')
    check_sequence(function_body(transport, 'qcom_glink_native_remove'),
                   'CALL26 qcom_glink_early_ssr_notify', 'CALL26 disable_irq',
                   'add x0, x19, #0xd8 ', 'CALL26 cancel_work_sync',
                   'ldr x0, [x19, #272]', 'add x20, x19, #0x110 ', 'b.eq 1548 ',
                   '1534:', 'ldr x21, [x0]', 'CALL26 kfree', 'b.ne 1534 ',
                   'CALL26 device_for_each_child', 'CALL26 idr_remove', 'CALL26 idr_remove',
                   '171c:', 'CALL26 idr_destroy', 'CALL26 idr_destroy',
                   'CALL26 kthread_flush_worker', 'CALL26 kthread_stop')
    create = function_body(transport, 'qcom_glink_create_ept')
    check_sequence(create, 'mov x23, x1', 'CALL26 _raw_spin_lock_irqsave', 'add x0, x20, #0x140 ',
                   'CALL26 idr_get_next', 'ldr x0, [x19, #120]', 'CALL26 strcmp', 'cbz w0, 221c ',
                   '2170:', 'CALL26 _raw_spin_unlock_irqrestore', '<qcom_glink_alloc_channel>',
                   '<qcom_glink_send_open_req>', 'cbz w0, 22c8 ', '221c:', 'CALL26 _raw_spin_unlock_irqrestore',
                   '<qcom_glink_send_open_req>', 'cbz w0, 2340 ', '22c8:', 'add x0, x19, #0x118 ',
                   'mov w1, #0x4e2 ', 'CALL26 wait_for_completion_timeout', 'cbz w0, 22e8 ',
                   'add x0, x19, #0x138 ', 'mov w1, #0x4e2 ', 'CALL26 wait_for_completion_timeout',
                   'cbnz w0, 2350 ', '22e8:', '2310:', 'CALL26 idr_remove', '2340:',
                   'add x0, x19, #0x118 ', 'mov w1, #0x4e2 ', 'CALL26 wait_for_completion_timeout',
                   'cbz w0, 23d0 ', '2350:', 'cbz x8, 23b8 ', '2388:', 'str x23, [x19, #16]',
                   '23b8:', 'str x23, [x19, #16]', 'stp x21, x8, [x19, #80]')
    check_sequence(create,
                   'ADD_ABS_LO12_NC .rodata+0x128 ', 'str x23, [x19, #16]', 'stp x21, x9, [x19, #80]')
    check_sequence(function_body(transport, 'qcom_glink_native_rx'), '4034:', 'add x0, x28, #0x74 ',
                   'CALL26 _raw_spin_lock_irqsave', 'ldr x8, [x28, #16]', 'cbz x8, 42a0 ',
                   '4074:', 'blr x8', 'tbz w0, #31, 42f0 ', '42f0:', 'add x0, x28, #0x74 ',
                   'CALL26 _raw_spin_unlock_irqrestore')
    check_sequence(function_body(transport, 'qcom_glink_destroy_ept'), 'mov x20, x0',
                   'add x0, x0, #0x74 ', 'CALL26 _raw_spin_lock_irqsave', 'ldr x8, [x20, #16]',
                   'cbz x8, 29c4 ', 'str xzr, [x20, #16]', 'CALL26 _raw_spin_unlock_irqrestore')
    # Driver exit unregisters the RPMsg producer first. Ordinary endpoint
    # removal and platform unbind are separate entry points.
    check_sequence(function_body(code, 'cleanup_module'), 'ADD_ABS_LO12_NC .data+0x138 ',
                   'CALL26 unregister_rpmsg_driver', 'ADD_ABS_LO12_NC .data+0x40 ',
                   'CALL26 platform_driver_unregister')
    register = body('register_client')
    check_sequence(register, 'sub x22, x23, #0x130 ', 'sub x19, x23, #0xc0 ', 'CALL26 down_read',
                   'ldr w20, [x23, #16]', 'CALL26 up_read', 'cbz w20, 39c ', 'CALL26 kmalloc_trace', 'CALL26 kstrdup',
                   'CALL26 __mutex_init', 'str w8, [x20, #16]', 'stp x10, x9, [x20, #72]',
                   'str x8, [x20, #104]', 'CALL26 mutex_lock', 'ldr w2, [x20, #16]',
                   'add w3, w2, #0x1 ', 'CALL26 idr_alloc', 'tbnz w0, #31, 3b8 ',
                   'ldr x9, [x24, #104]', 'cbz x9, 304 ', 'CALL26 __list_add_valid',
                   '304:', 'CALL26 mutex_unlock', '3b8:', 'CALL26 mutex_unlock', 'CALL26 kfree', 'CALL26 kfree')
    check_sequence(body('rpmsg_callback'), 'cmp w2, #0xb ', 'b.ls 123c ', 'CALL26 memcpy',
                   'CALL26 _raw_spin_unlock_irqrestore', 'ldr x1, [x23, #280]',
                   'add x2, x23, #0xb8 ', 'CALL26 queue_work_on')
    check_sequence(register, '39c:', '3b0:', 'mov x0, #0xfffffffffffffdfb ')
    check_sequence(body('rpmsg_callback'), 'add x0, x23, #0xb0 ', 'CALL26 _raw_spin_lock_irqsave',
                   'ldr x21, [x23, #296]', 'add x22, x23, #0x120 ', 'CALL26 __list_add_valid',
                   'str x19, [x23, #296]', 'stp x22, x21, [x19]', 'str x19, [x21]')
    rx = body('rx_work')
    check_sequence(rx, 'mov x26, x20', 'ldr x21, [x26, #104]!', 'cmp x21, x26', 'b.eq c54 ',
                   'b34:', 'cmp x24, x26', 'mov x21, x24', 'b.eq c54 ', 'b40:', 'ldr x24, [x21]')
    check_sequence(rx, 'sub x19, x0, #0x8 ', 'mov x20, x0', 'CALL26 _raw_spin_lock_irqsave',
                   'sub x23, x20, #0x78 ', 'sub x25, x20, #0x90 ', 'b24:', 'CALL26 kfree',
                   'b40:', 'CALL26 _raw_spin_unlock_irqrestore', 'mov x0, x23', 'CALL26 mutex_lock',
                   'mov x0, x25', 'ldr w1, [x28, #24]!', 'CALL26 idr_find', 'mov x27, x0',
                   'mov x0, x23', 'CALL26 mutex_unlock', 'cbz x27, bf8 ', 'ldr x8, [x27, #80]',
                   'cbz x8, bf8 ', 'ba8:', 'ldp x0, x8, [x27, #72]', 'mov x1, x28',
                   'ldr x2, [x21, #16]', 'bcc:', 'blr x8', 'bd0:', 'CALL26 _raw_spin_lock_irqsave',
                   'CALL26 __list_del_entry_valid', 'b b24 ', 'bf8:', 'b bd0 ')
    unregister = body('unregister_client')
    check_sequence(unregister, 'add x0, x8, #0x40 ', 'CALL26 mutex_lock', 'CALL26 __list_del_entry_valid',
                   'ldr w1, [x19, #16]', 'add x0, x8, #0x28 ', 'CALL26 idr_remove',
                   'CALL26 mutex_unlock', 'CALL26 kfree', 'mov x0, x19', 'CALL26 kfree')
    endpoint = body('rpmsg_remove')
    check_sequence(endpoint, 'sub x22, x21, #0x130 ', 'sub x20, x21, #0xc0 ', 'CALL26 down_write',
                   'str wzr, [x21, #16]', 'str xzr, [x22]', 'CALL26 up_write')
    ssr, pdr = body('ssr_notifier_cb'), body('pdr_notifier_cb')
    check_sequence(ssr, 'cmp x20, #0x2 ', 'b.ne e70 ', 'sub x20, x19, #0x128 ', 'CALL26 mutex_lock',
                   'ldr x8, [x23, #16]', 'ldur x0, [x23, #-16]', 'mov w1, wzr', 'blr x8', 'CALL26 mutex_unlock')
    check_sequence(pdr, 'mov w8, #0xfffffff ', 'cmp w20, w8', 'b.ne f88 ', 'add x0, x19, #0x40 ',
                   'CALL26 mutex_lock', 'ldr x8, [x20, #16]', 'ldur x0, [x20, #-16]',
                   'mov w1, wzr', 'blr x8', 'CALL26 mutex_unlock')
    for path_body in (ssr, pdr, endpoint, unregister, register, body('rpmsg_probe')):
        require(not re.search(r'(?:flush_work|cancel_work|drain_work|destroy_workqueue|synchronize_rcu)',
                              path_body), 'review GLINK disconnect synchronization')
    # The frame is linked before queue_work_on. Its result is discarded.
    check_sequence(body('rpmsg_callback'), 'sxtw x21, w2', 'str x21, [x0, #16]',
                   '11f8:', 'str x19, [x21]', 'CALL26 _raw_spin_unlock_irqrestore',
                   'ldr x1, [x23, #280]', 'add x2, x23, #0xb8 ', 'CALL26 queue_work_on',
                   '1218:', 'mov w0, wzr')
    check_sequence(rx, 'ldr x2, [x21, #16]', 'bcc:', 'blr x8', 'c54:',
                   'CALL26 _raw_spin_unlock_irqrestore', 'ret')
    require('queue_work_on' not in rx, 'review receive work requeue')
    check_sequence(body('remove'), 'CALL26 pdr_handle_release', 'CALL26 qcom_unregister_ssr_notifier',
                   'CALL26 debugfs_remove', 'ldr x0, [x21, #280]', 'CALL26 __flush_workqueue',
                   'ldr x0, [x21, #280]', 'CALL26 destroy_workqueue', 'CALL26 idr_destroy',
                   'CALL26 of_platform_depopulate')
    return dict(queue_head=288, queue_lock=176, offline_register_errno=-517, reuse_drain_verified=False,
                client_slot=432, state_callback=104, remove_wait_verified=False, workqueue=280, client_lock=64, registry=40, unlock=0xb70, invoke=0xbcc,
                platform_flush=True, disconnect_drain_verified=False, client_lifetime_verified=False)


def glink_reconnect(code):
    probe = function_body(code, 'battery_chg_probe')
    check_sequence(probe, '1b7880:', 'CALL26 devm_kmalloc', 'str x0, [x19, #256]', 'cbz x0, 1b8488 ',
                   '1b7904:', 'ldr w8, [x19, #664]', 'lsl x1, x8, #2', 'CALL26 devm_kmalloc',
                   'str x0, [x19, #656]', 'cbz x0, 1b8488 ',
                   'ADD_ABS_LO12_NC .text+0x1b9124 ', 'str x8, [x19, #816]',
                   '1b8420:', 'mov w23, #0x1 ', 'str w23, [x19, #776]',
                   'ADD_ABS_LO12_NC .text+0x1bceb0 ', 'stp x19, x8, [sp, #32]',
                   'ADD_ABS_LO12_NC .text+0x1bec30 ', 'str x8, [sp, #48]', 'CALL26 pmic_glink_register_client')
    check_sequence(probe, 'CALL26 pmic_glink_register_client', 'str x0, [x19, #432]',
                   '1b89a8:', 'ldr x0, [x19, #432]', 'CALL26 pmic_glink_unregister_client')
    remove = function_body(code, 'battery_chg_remove')
    check_sequence(remove, 'ldr x20, [x0, #168]', 'CALL26 oplus_mms_unsubscribe',
                   'CALL26 class_unregister', 'CALL26 unregister_reboot_notifier',
                   'ldr x0, [x20, #432]', 'CALL26 pmic_glink_unregister_client',
                   'mov w19, wzr', 'tbz w0, #31, 1b8d90 ', '1b8d90:', 'mov w0, w19')
    require(not re.search(r'cancel_work|flush_work|drain_work|cancel_delayed_work', remove),
            'review charger client teardown')
    state = function_body(code, 'battery_chg_state_cb')
    up = function_body(code, 'battery_chg_subsys_up_work')
    check_sequence(state, 'cmp w1, #0x1', 'str w1, [x0, #776]', 'b.ne 1bec64 ',
                   'add x2, x0, #0x318', 'CALL26 queue_work_on', '1bec64:', 'ret')
    check_sequence(up, 'mov w9, #0x4', 'sub x0, x0, #0x318', 'add x1, sp, #0xc',
                   'mov w2, #0x1c', 'mov x8, #0x800a', 'movk x8, #0x2, lsl #32',
                   'stur x8, [sp, #12]', 'str w9, [sp, #20]', '<battery_chg_write>', 'tbz w0, #31')
    require(not re.search(r'#(?:256|656)\]|\b(?:blr|memset|memzero_explicit)\b', state+' '+up),
            'review GLINK state cache access')
    # Opcode 4 enters the completion tail directly, bypassing GET cache stores.
    rx = function_body(code, 'battery_chg_callback')
    check_sequence(rx, '1bceec:', 'ldr w9, [x1, #8]', 'cmp w9, #0x2ff', 'b.gt 1bcf64 ',
                   'sub w8, w9, #0x4 ', 'cmp w8, #0x43', 'b.hi 1bd4b4 ', '.rodata+0xee38 ',
                   'adr x11, 1bcf1c ', 'ldrh w12, [x10, x8, lsl #1]', 'add x11, x11, x12, lsl #2',
                   'br x11', '1bd584:', 'add x0, x0, #0x1e8', '1bd588:', 'CALL26 complete',
                   '1bd58c:', 'mov w0, wzr', '1bd5a8:', 'ret')
    tail = rx.split('1bd584:', 1)[1].split('1bd5a8:', 1)[0]
    require(not re.search(r'\b(?:st[a-z]+|blr) |\[x1,', tail), 'review notification cache updates')
    return dict(reply_target=0x1bd584, completion_offset=488, direct_cache_store=False,
                state_offset=776, up_work=792, up_opcode=4, down_return=0,
                retention_verified=False, refresh_verified=False)


def pps_verification(code):
    check_sequence(function_body(code, 'oplus_chg_adsp_pps_get_func'), 'cmp w3, #0x3f2',
                   'b.eq 1cbd70 ', '1cbd70:', 'ADD_ABS_LO12_NC .text+0x1d4dfc ')
    check_sequence(function_body(code, 'oplus_pps_get_authentiate'),
                   'mov w20, #0x16b7', 'ldrb w8, [x19, x20]', 'cmp w8, #0x1', 'b.ne 1d4e74 ',
                   'ldr w10, [x19, #268]', 'mov x8, #0x2500000000', 'stur x8, [sp, #12]',
                   'b 1d4e94 ', '1d4e74:', 'mov x8, #0x2a00000000', 'stur x8, [sp, #12]',
                   'ldr w8, [x19, #668]', 'mov w2, #0x18', '<battery_chg_write>',
                   'tbnz w0, #31, 1d4f10 ', 'ldrb w8, [x19, x20]', 'mov w9, #0x100',
                   'mov w11, #0x94', 'cmp w8, #0x0', 'mov w8, #0x290', 'csel x8, x9, x8, ne',
                   'mov w9, #0xa8', 'ldr x8, [x19, x8]', 'csel x9, x11, x9, ne',
                   'ldr w0, [x8, x9]', 'b.lt 1d4f24 ', 'mov w19, w0', 'mov w0, w19',
                   '1d4f10:', '1d4f20:', 'mov w0, #0xffffffff ', '1d4f84:', 'b 1d4f20 ')
    # Completion reset, transport and timeout. Both success cases below join the
    # shared cache update and completion. Only the message fields are observed.
    check_sequence(function_body(code, 'battery_chg_write'), 'str wzr, [x19, #488]',
                   'CALL26 pmic_glink_write', 'cbz w0, 1b771c ', '1b771c:', 'add x0, x19, #0x1e8',
                   'mov w1, #0x271', 'CALL26 wait_for_completion_timeout', 'cbz w0, 1b7744 ',
                   'cmp w8, #0x1', 'b.ne 1b775c ', '1b775c:', 'mov w0, wzr')
    check_sequence(function_body(code, 'battery_chg_callback'), '1bd584:', 'add x0, x0, #0x1e8',
                   'CALL26 complete', '1bd908:', 'ldr w8, [x1, #12]', 'ldr x9, [x0, #656]',
                   'b 1bd9a8 ', '1bd938:', 'ldr w8, [x1, #12]', 'ldr x9, [x0, #256]',
                   'b 1bd9a8 ', '1bd9a8:', 'ldr w10, [x1, #16]', 'str w10, [x9, x8, lsl #2]', 'b 1bd584 ')
    tx = function_body(code, 'battery_chg_write')
    check_sequence(tx, 'ldr w8, [x0, #776]', 'cbz w8, 1b7714 ', '1b76c8:', 'mov w22, #0x2b09',
                   'CALL26 mutex_lock', 'str wzr, [x19, #488]', 'strb wzr, [x19, x22]',
                   'CALL26 pmic_glink_write', '1b76f0:', 'mov w20, w0', 'CALL26 mutex_unlock',
                   'mov w0, w20', 'ret', '1b7714:', 'mov w0, wzr', 'ret', '1b7728:', 'cbz w0, 1b7744 ',
                   '1b7744:', 'b.ge 1b7764 ', 'mov w0, #0xffffff92 ', 'b 1b76f0 ',
                   '1b7764:', 'CALL26 _printk', 'mov w0, #0xffffff92 ', 'b 1b76f0 ')
    for start, end in [('1b7744:', None), ('1b76f0:', '1b7714:')]:
        tail = tx.split(start, 1)[1]
        if end:
            tail = tail.split(end, 1)[0]
        require(not re.search(r'\b(?:st[a-z]+|blr) |#(?:256|656)\]', tail), 'review timeout cache stores')
    return dict(link=glink_reconnect(code), timeout_errno=-110, cache_invalidation_verified=False, timeout_ticks=625, generation_verified=False, standard=[0x32, 42, 656, 168], soccp=[0x301, 37, 256, 148],
                selector_reread=True, freshness_verified=False)


def pps_remote(path, code, ids):
    require(ids['OPLUS_IC_FUNC_PPS_PDO_SET'] == 1001 and ids['OPLUS_IC_FUNC_PPS_VERIFY_ADAPTER'] == 1010,
            'PPS setter and verification IDs')
    check_sequence(function_body(code, 'oplus_chg_adsp_pps_get_func'), 'cmp w3, #0x3e9',
                   'b.ne 1cbd38 ', 'ADD_ABS_LO12_NC .text+0x1d4bb0 ')
    check_sequence(function_body(code, 'oplus_pps_verify_adapter'), 'ldr x0, [x0, #144]',
                   'mov w1, #0x3f2', 'CALL26 oplus_chg_ic_debug_get_func', 'blr x8')
    check_sequence(function_body(code, 'oplus_pps_switch_check_work'),
                   'mov x19, x0', 'sub x20, x19, #0xf8', 'ldrb w8, [x19, #2784]', 'cmp w8, #0x1', 'b.ne 975f4 ', '<oplus_pps_verify_adapter>',
                   'cmp w0, #0x0', 'b.le 975e4 ', '974bc:', 'mov w8, #0x1', 'b 975f0 ',
                   '975ec:', 'mov w8, wzr', 'strb w8, [x19, #2631]', '97db8:', 'ldrb w8, [x19, #2631]',
                   'mov w9, #0x320', 'mov w1, #0x157c', 'cmp w8, #0x0', 'mov w8, #0x3e8',
                   'csel w2, w9, w8, ne', '<oplus_pps_pdo_set>', 'tbnz w0, #31, 97e1c ')
    check_sequence(function_body(code, 'oplus_pps_pdo_set'), 'ldr x0, [x0, #144]', 'mov w21, w1',
                   'mov w1, #0x3e9', 'mov w19, w2', 'CALL26 oplus_chg_ic_debug_get_func',
                   'mov w1, w21', 'mov w2, w19', 'blr x8', 'cbnz w0, 9da04 ',
                   'str w19, [x20, #2900]', 'str w21, [x20, #2904]')
    send = function_body(code, 'oplus_chg_set_pps_config')
    check_sequence(send, 'mov w20, w2', 'mov w8, #0x16b7', 'ldrb w8, [x19, x8]',
                   'cmp w8, #0x1', 'b.ne 1d4c70 ', 'mov x23, #0x800a', 'ldr w9, [x19, #272]',
                   'mov x8, #0x1d00000000', 'str w1, [sp, #20]', 'movk x23, #0x1, lsl #32',
                   'mov w2, #0x18', 'stur x8, [sp, #12]', 'str w9, [sp, #8]', '<battery_chg_write>',
                   'ldr w9, [x19, #272]', 'mov x8, #0x1e00000000', 'mov w21, w0', 'str w20, [sp, #20]',
                   'stur x8, [sp, #12]', 'b 1d4cbc ', '1d4c70:', 'mov x23, #0x800a',
                   'mov x8, #0x2200000000', 'str w1, [sp, #20]', 'stur x8, [sp, #12]',
                   'ldr w8, [x19, #672]', '<battery_chg_write>', 'mov x8, #0x2300000000',
                   'str w20, [sp, #20]', 'mov w21, w0', 'stur x8, [sp, #12]', 'ldr w8, [x19, #672]',
                   '1d4cbc:', 'mov w2, #0x18', '<battery_chg_write>', 'mov w4, w0',
                   'tbnz w21, #31, 1d4ce0 ', 'tbnz w4, #31, 1d4ce0 ', 'mov w0, wzr', 'mov w0, #0xffffffff ')
    # Existing battery_chg_probe checks bind +272 to 0x300 and +672 to 0x33.
    table = rodata(path)
    require(jump(table, 0xee38, 2, 0, 0x1bcf1c) == 0x1bd584, 'GLINK opcode 4 completion')
    require(struct.unpack_from('<H', table, 0xee38+2*(0x33-4))[0] == 0, 'PPS reply table')
    check_sequence(function_body(code, 'battery_chg_callback'), '1bcf1c:', 'cmp x2, #0x18',
                   'b.ne 1bd140 ', 'ldr w5, [x1, #20]', 'cbz w5, 1bd584 ', 'cmp w9, #0x300',
                   'b.eq 1bd360 ', '1bd360:', 'cmp x2, #0x18', 'b.ne 1bd720 ', 'ldr w5, [x1, #20]',
                   'cbz w5, 1bd584 ', '1bd584:', 'add x0, x0, #0x1e8', 'CALL26 complete')
    return dict(verification=pps_verification(code), switch_args=[5500, 800, 1000], verify_id=1010, cache_offsets=[2904, 2900],
                setter=1001, soccp=[0x300, 29, 30], standard=[0x33, 34, 35],
                completion_offset=488, application_verified=False)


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
    # x19 is the embedded work pointer. x20 points to the PPS object.
    expected = dict(pps_ic=144, switch_check_work=248, oplus_pps_adapter=248+2631,
                    pdsvooc_id_adapter=248+2784, curr_set_ma=2900, vol_set_mv=2904, rmos_mohm=2936)
    slots = {(base+strings.index(b'\0'+label.encode()+b'\0')+1, offset*8)
             for label, offset in expected.items()}
    require(sum(slots <= {(name, bits) for name, _, bits in group} for group in layouts) == 1,
            'PPS selector and requested value fields')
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
    return dict(remote=pps_remote(path, code, ids), **pps_properties(code, probe),
                rmos_offsets=[2936, 3644], input_callback=0x9f090, functions=[310, 307, 1007],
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
    write = function_body(code, 'sdam_write')
    check_sequence(write, 'mov x19, x3', 'mov w20, w1', 'cbz x3, 34c ', 'cmp w20, #0x40',
                   'ldr w8, [x0, #164]', 'add w9, w8, #0x3f', 'cmp w20, w9', 'b.hi 2c8 ',
                   'add x10, x8, x19', 'sub x10, x10, #0x1', 'cmp x10, w9, uxtw', 'b.ls 30c ',
                   'sub w8, w20, #0xe5', 'cmp w8, #0x1', 'b.hi 34c ', 'cmp x19, #0x1',
                   'b.ne 34c ', '2dc:', 'ldr w9, [x0, #160]', 'add w1, w9, w20',
                   'CALL26 regmap_bulk_write', 'tbnz w0, #31, 36c ', '30c:', 'cmp w20, #0x40',
                   'b.hi 320 ', '320:', 'cmp w20, #0x41', 'b.hi 330 ', '330:', 'cmp w20, #0x44',
                   'b.hi 2dc ')
    return dict(write_offset=0x278, ocp_writer_verified=False, ext_read_limits=[16, 8], long_read_opcode=0x38, runtime_segmentation_verified=False,
                binding='qcom,spmi-sdam', read_offset=0x19c, bulk_sites=1, regmap_lock_slots=[48, 56],
                effective_lock_verified=False, cross_read_snapshot_verified=False)


def remaining_writes(extra, charger):
    led, regulator, ecm, haptic, pwm = [extra/(n+'.ko') for n in
        ('leds_qti_tri_led', 'qpnp_amoled_regulator', 'qti_amoled_ecm', 'qcom_hv_haptics', 'pwm_qti_lpg')]
    for module, offset, name in [(led, 0x146, 'pbs_sdam'), (regulator, 0x40a, 'ibb_spur_sqm_timer'),
                                 (ecm, 0x5da, 'amoled-ecm-sdam%d'), (haptic, 0x20b9, 'hap_cl_brake')]:
        diagnostics(module, {offset: name})
    def code(path):
        return command('objdump', '-dr', str(path))
    led_code, reg_code, ecm_code, hap_code, pwm_code = map(code, (led, regulator, ecm, haptic, pwm))
    check_sequence(function_body(led_code, 'qpnp_tri_led_probe'), '.rodata.str1.1+0x146 ',
                   'CALL26 devm_nvmem_device_get', 'str x0, [x19, #24]')
    check_sequence(function_body(led_code, 'qpnp_tri_led_set'), 'mov w1, #0x42', 'CALL26 nvmem_device_write',
                   'mov w1, #0xe6', 'ldr x0, [x8, #24]', 'CALL26 nvmem_device_write',
                   'mov w1, #0xe5', 'ldr x0, [x8, #24]', 'CALL26 nvmem_device_write')
    check_sequence(function_body(reg_code, 'qpnp_amoled_regulator_probe'), '.rodata.str1.1+0x40a ',
                   'CALL26 devm_nvmem_cell_get', 'str x0, [x19, #1088]', 'ldr x0, [x19, #1088]',
                   'mov w2, #0x2', 'CALL26 nvmem_cell_write')
    check_sequence(function_body(hap_code, 'haptics_probe'), '.rodata.str1.1+0x20b9 ',
                   'CALL26 devm_nvmem_cell_get', 'str x0, [x19, #480]')
    check_sequence(function_body(hap_code, 'haptics_hw_init'), 'ldr x0, [x19, #480]',
                   'mov w2, #0x1', 'CALL26 nvmem_cell_write')
    check_sequence(function_body(ecm_code, 'qti_amoled_ecm_probe'), '.rodata.str1.1+0x5da ',
                   'mov x2, x26', 'mov w3, w24', 'CALL26 scnprintf', 'add x1, sp, #0x8',
                   'CALL26 devm_nvmem_device_get', 'str x0, [x28]')
    check_sequence(function_body(charger, 'oplus_chg_vb_backup_soc'), 'orr w8, w19, #0x80',
                   'mov w2, #0x1', 'strb w8, [sp, #4]', 'CALL26 nvmem_cell_write')
    check_sequence(function_body(charger, 'oplus_virtual_buck_probe'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xb6b20 ', 'CALL26 devm_nvmem_cell_get',
                   'str x0, [x19, #352]')
    check_sequence(function_body(charger, 'oplus_chg_vb_backup_soc'), 'ldr x0, [x21, #352]',
                   'cbz x0, 109c40 ', 'and w8, w19, #0xff', 'cmp w8, #0x65', 'b.cc 109c88 ',
                   '109c88:', 'CALL26 nvmem_cell_write')
    sites = {}
    for module, groups in [(led_code, {'qpnp_tri_led_set': 3}),
                           (ecm_code, {'amoled_ecm_enable': 15, 'amoled_ecm_disable': 1, 'sdam_full_irq_handler': 3}),
                           (hap_code, {'haptics_boost_vreg_enable': 2, 'lra_calibration_store': 1}),
                           (pwm_code, {'qpnp_lpg_pwm_set_output_type': 7, 'qpnp_lpg_pwm_src_enable': 5,
                                       'qpnp_lpg_sdam_hw_init': 2, 'qpnp_lpg_set_lut_pattern': 1})]:
        for func, count in groups.items():
            require(function_body(module, func).count('CALL26 nvmem_device_write') == count, 'writer '+func)
            sites[func] = count
    return sites


def cell_writers(extra):
    reboot = extra/'qcom_reboot_reason.ko'
    gpu = extra/'gpu_dump_skip_cdev.ko'
    diagnostics(reboot, {0xfd: 'restart_reason'})
    diagnostics(gpu, {0x88: 'nvmem-cell-names'})
    table = pointer_table(command('readelf', '-Wr', str(gpu)))
    require([table.get(('.data', i)) for i in (0, 8, 0x108)] ==
            [('.text', i) for i in (4, 0x16c, 0x1d0)] and ('.data', 16) not in table,
            'GPU platform remove and cooling setter')
    code = command('objdump', '-dr', str(reboot))
    check_sequence(function_body(code, 'qcom_reboot_reason_probe'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xfd ', 'CALL26 devm_nvmem_cell_get',
                   'str x0, [x20, #32]', 'ADD_ABS_LO12_NC .text+0xec ', 'mov x0, x20',
                   'str x8, [x0, #8]!', 'CALL26 register_reboot_notifier')
    check_sequence(function_body(code, 'qcom_reboot_reason_reboot'),
                   'mov x19, x0', 'ldr x0, [x19, #24]', 'CALL26 nvmem_cell_write')
    code = command('objdump', '-dr', str(gpu))
    check_sequence(function_body(code, 'gpu_dump_skip_probe'), 'ADD_ABS_LO12_NC .rodata.str1.1+0x88 ',
                   'CALL26 of_property_read_string', 'ldr x1, [sp, #8]', 'CALL26 nvmem_cell_get',
                   'str x0, [x21, #24]', 'mov x3, x21', 'CALL26 devm_thermal_of_cooling_device_register')
    check_sequence(function_body(code, 'gpu_dump_skip_remove'), 'ldr x8, [x0, #168]',
                   'ldr x0, [x8, #24]', 'cbz x0, 190 ', 'CALL26 nvmem_cell_put')
    check_sequence(function_body(code, 'gpu_dump_skip_set_state'), 'ldr x19, [x0, #944]',
                   'ldr x0, [x19, #24]', 'strb w1, [x19]', 'cbz x0, 218 ', 'mov x1, x19',
                   'mov w2, #0x1', 'CALL26 nvmem_cell_write')
    # The calibration store uses the same offset as the OCP log, on a different bank.
    haptic = extra/'qcom_hv_haptics.ko'
    diagnostics(haptic, {0xe9a: 'hap_cfg_sdam'})
    code = command('objdump', '-dr', str(haptic))
    check_sequence(function_body(code, 'haptics_probe'), 'ADD_ABS_LO12_NC .rodata.str1.1+0xe9a ',
                   'CALL26 devm_nvmem_device_get', 'str x0, [x19, #488]',
                   'add x0, x19, #0x1f8', 'CALL26 __class_register')
    check_sequence(function_body(code, 'lra_calibration_store'), 'mov x20, x0', 'sub x22, x20, #0x1f8',
                   'b03c:', 'ldur x0, [x20, #-16]', 'mov w1, #0x76', 'mov w2, #0x1',
                   'CALL26 nvmem_device_write')
    check_sequence(function_body(code, 'haptics_boost_vreg_enable'), 'ldr x0, [x19, #488]',
                   'mov w1, #0x42', 'CALL26 nvmem_device_write', 'ldr x0, [x19, #488]',
                   'mov w1, #0xe5', 'CALL26 nvmem_device_write')
    pwm = extra/'pwm_qti_lpg.ko'
    diagnostics(pwm, {0xb8b: 'ppg_sdam', 0x866: 'lut_sdam', 0xecd: 'lpg_chan_sdam'})
    check_sequence(function_body(command('objdump', '-dr', str(pwm)), 'qpnp_lpg_probe'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xb8b ', 'CALL26 devm_nvmem_device_get', 'b.cc 1d20 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x866 ', 'CALL26 devm_nvmem_device_get', 'mov x20, x0',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xecd ', 'CALL26 devm_nvmem_device_get', 'b.cc 1f54 ',
                   '1d30:', 'str x20, [x19, x10]', 'str x0, [x19, x9]', '1f54:',
                   'mov w9, #0xa0', 'mov w10, #0xa8', 'b 1d30 ')
    require('thermal_cooling_device_unregister' not in code, 'review early cooling teardown')
    return dict(gpu_remove=0x16c, gpu_set=0x1d0, reboot='restart_reason', gpu='wr_thermal_flag', live_write_verified=False)


def ibus_monitor(path, code):
    # One slot uses a named symbol instead of a section-relative relocation.
    relocs = command('readelf', '-Wr', str(path))
    table = pointer_table(relocs)
    def at(address, name):
        # Several local symbols have identical names. Require both offset and name.
        pattern = rf'^0*{address:x} <{name}>:\n((?:[^\n]+\n)*)'
        blocks = re.findall(pattern, code, re.M)
        require(len(blocks) == 1, 'IBUS getter '+name)
        return ' '.join(blocks[0].split())

    check_sequence(at(0x206220, 'sc8547_slave_get_ichg'), '<sc8547_slave_update_data>',
                   '<__sc8547_slave_read_byte>', '2062ec:', 'ldr w0, [x19, #412]')
    check_sequence(at(0x20635c, 'sc8547_slave_update_data'), 'mov w1, #0x13 ', 'mov w2, #0x2 ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'tbz w0, #31, 2063f4 ',
                   '206470:', 'ldrh w8, [sp, #4]', 'mov w9, #0x753 ', 'rev16 w8, w8',
                   'mul w8, w8, w9', 'mov w9, #0x9375 ', 'movk w9, #0x418, lsl #16',
                   'umull x8, w8, w9', 'lsr x2, x8, #36', 'str w2, [x19, #412]', 'CALL26 vote')
    check_sequence(at(0x226bc0, 'sc8547_slave_get_ichg'), '226c2c:', 'bl 223cfc ')
    check_sequence(at(0x223cfc, 'sc8547_voocphy_get_cp_ichg'), 'mov w1, #0x11 ', 'mov w2, #0x20 ',
                   'mov w3, #0x20 ', '<sc8547_update_bits>', 'mov w1, #0x13 ', 'mov w2, #0x2 ',
                   'CALL26 i2c_smbus_read_i2c_block_data', 'mov w20, w0', 'mov w1, #0x11 ',
                   'mov w2, #0x20 ', 'mov w3, wzr', '<sc8547_update_bits>', 'tbnz w20, #31, 223e44 ',
                   '223e6c:', 'ldurb w8, [x29, #-20]', 'ldurb w9, [x29, #-19]', 'bfi w9, w8, #8, #4',
                   'mov w8, #0x753 ', 'mul w8, w9, w8', 'mov w9, #0x126f ', 'movk w9, #0x83, lsl #16',
                   'umull x9, w8, w9', 'lsr x20, x9, #33')
    for probe, base, reg, enabled, current in (
            ('sc8547_slave_charger_probe', 0x17e58, 'x22', 0x206524, 0x206220),
            ('sc8547d_driver_probe', 0x19330, 'x21', 0x2267e0, 0x226bc0)):
        check_sequence(function_body(code, probe), f'ADD_ABS_LO12_NC .data+0x{base:x} ',
                       f'str x8, [{reg}, #40]')
        require([table.get(('.data', base+i)) for i in (56, 120)] ==
                [('.text', enabled), ('sc8547_slave_get_ichg', 0) if base == 0x17e58 else ('.text', current)],
                'IBUS slave operations')
    # Match table name is 64 bytes into each of_device_id. Both consumers
    # on the local trees name the ADSP provider, not either slave candidate.
    data = rodata(path)
    row = re.search(r'\]\s+\.data\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)', command('readelf', '-WS', str(path)))
    require(row, 'driver data section')
    offset, size = (int(x, 16) for x in row.groups())
    writable = path.read_bytes()[offset:offset+size]
    for driver, section, match, label, probe in [
            (0x7da0, '.rodata', 0xbfc0, b'oplus,virtual_vphy', ('.text', 0x123650)),
            (0x177e0, '.rodata', 0x11058, b'oplus,adsp-voocphy', ('.text', 0x2028e0)),
            (0x17d48, '.data', 0x17bb0, b'slave_vphy_sc8547', ('.text.unlikely.', 0x47bc)),
            (0x190d8, '.rodata', 0x117d0, b'oplus,sc8547d', ('.text', 0x21d7e0))]:
        source = writable if section == '.data' else data
        require(table.get(('.data', driver)) == probe and table.get(('.data', driver+88)) == (section, match)
                and source.startswith(label+b'\0', match+64), 'VOOC PHY match '+label.decode())
    diagnostics(path, {0xb5a0: 'oplus,vphy_ic', 0xba973: 'oplus,use_slave_cp'})
    check_sequence(function_body(code, 'oplus_virtual_vphy_probe'), '.rodata.str1.1+0xb5a0 ',
                   'CALL26 of_property_count_elems_of_size')
    check_sequence(function_body(code, 'oplus_chg_vphy_init'), 'ADD_ABS_LO12_NC .rodata.str1.1+0xb5a0 ',
                   'mov x1, x23', 'mov w2, w22', 'CALL26 of_get_oplus_chg_ic', 'CALL26 oplus_chg_ic_set_parent')
    check_sequence(function_body(code, 'adsp_voocphy_probe'), 'ADD_ABS_LO12_NC .data+0x178d8 ',
                   'stp x20, x8, [x19, #8]', 'CALL26 oplus_chglib_register_vphy', 'str x0, [x19, #48]')
    for name, offset in [('bcc_max_current', 7712), ('bcc_min_current', 7716), ('atl_last_geat_current', 7732)]:
        check_sequence(function_body(code, 'oplus_adsp_voocphy_get_'+name), 'LDST64_ABS_LO12_NC g_bcdev ',
                       'cbz x8,', f'ldr w0, [x8, #{offset}]', 'ret')
    # Distinguish the AP smart charging buffer from the incoming ADSP buffer.
    check_sequence(function_body(code, 'oplus_smart_chg_bcc_set_buffer'), 'mov x19, x0',
                   'CALL26 oplus_gauge_get_real_time_current ', 'mov w20, w0', 'stp w20, w22, [x19, #32]')
    check_sequence(function_body(code, 'oplus_gauge_get_bcc_parameters'),
                   'mov w1, #0x1b7 ', 'CALL26 oplus_chg_ic_debug_get_func', '14c1d0:', 'blr x8')
    check_sequence(function_body(code, 'oplus_gauge_get_real_time_current'),
                   'mov w1, #0x1ea ', 'CALL26 oplus_chg_ic_debug_get_func', '14cb18:', 'blr x8',
                   'tbz w0, #31, 14cbb0 ', 'mov w1, #0x194 ', '14cb80:', 'blr x8',
                   '14cbb0:', 'ldr w8, [x9, #5988]', 'cbz w8, 14ccc4 ', 'mov w1, #0x1ea ',
                   'mov w1, #0x194 ', '14ccc4:', 'ldp w10, w9, [sp]', 'ldr w8, [x8, #5996]',
                   'cmp w8, #0x1', 'add w0, w10, w9', 'b.ne 14cce4 ', 'add w8, w0, w0, lsr #31',
                   'asr w0, w8, #1')
    check_sequence(function_body(code, 'oplus_gauge_register_work'), 'ADD_ABS_LO12_NC .text+0x1c3504 ',
                   'str x8, [sp, #232]', 'CALL26 devm_oplus_chg_ic_register')
    selector = function_body(code, 'oplus_chg_8350_gauge_get_func')
    check_sequence(selector, 'mov w3, w1', 'cmp w3, #0x1f3', 'mov w8, w3',
                   'ADD_ABS_LO12_NC .rodata+0xef82 ', 'adr x10, 1c3538 ', 'ldrb w11, [x9, x8]',
                   'add x10, x10, x11, lsl #2', 'br x10')
    for index, target in [(439, 0x1c526c), (490, 0x1c42ac), (404, 0x1c3fd0)]:
        selector_entry(selector, jump(data, 0xef82, 1, index, 0x1c3538), target)
    check_sequence(function_body(code, 'oplus_sm8350_get_batt_curr'), '1c4130:', 'ldr w8, [x20, #616]',
                   'ldr x9, [x20, #600]', 'cmp w10, #0x11', 'b.eq 1c4168 ', '1c4168:',
                   'mov w2, #0x18 ', 'stp w22, wzr, [sp, #16]', 'ldr w8, [x20, #620]',
                   '<battery_chg_write>', 'tbnz w0, #31, 1c41cc ', 'ldr x8, [x20, #608]',
                   'ldr w8, [x8, w22, sxtw #2]', 'mov w9, #0x1f4 ', 'asr x8, x8, #38',
                   'LDST32_ABS_LO12_NC .bss+0xc5b8 ', '1c41cc:', '1c41d8:',
                   'LDST32_ABS_LO12_NC .bss+0xc5b8 ', 'mov w0, wzr', 'str w8, [x19]')
    # The request contains four little-endian words. Formatting is reachable
    # after timeout, link loss and transport error as well as after completion.
    request = function_body(code, 'oplus_get_bcc_parameters_from_adsp')
    check_sequence(request, 'mov x9, #0x3 ', 'mov x8, #0x800a ', 'movk x9, #0x1, lsl #16',
                   'movk x8, #0x1, lsl #32', 'movk x9, #0x200, lsl #32', 'stp x8, x9, [sp, #8]',
                   'ldr w8, [x24, #776]', 'cbz w8, 1c534c ', 'mov w20, #0x1da0 ',
                   'CALL26 mutex_lock', 'ldr x0, [x24, #432]', 'add x1, sp, #0x8',
                   'mov w2, #0x10 ', 'str wzr, [x24, #7632]', 'CALL26 pmic_glink_write',
                   'mov w23, w0', 'cbnz w0, 1c5310 ', 'mov w8, #0x1dd0 ', 'mov w1, #0x7d ',
                   'add x0, x24, x8', 'CALL26 wait_for_completion_timeout', 'cbz w0, 1c54f8 ',
                   '1c5310:', 'CALL26 mutex_unlock', 'b 1c5360 ', '1c534c:', 'mov w23, #0xffffff95 ',
                   '1c5360:', 'CALL26 kmalloc_trace', 'mov w8, #0x1dfc ', 'mov x26, xzr',
                   'add x27, x24, x8', '1c5398:', 'ldr w3, [x27, x26]', 'CALL26 snprintf',
                   'add x26, x26, #0x4', 'CALL26 memcpy', 'cmp x26, #0x48', 'b.ne 1c5398 ',
                   'ldr w3, [x24, #7748]', 'CALL26 snprintf', '1c549c:', 'mov w0, w23',
                   '1c54f8:', '1c5508:', 'CALL26 mutex_unlock', 'mov w23, #0xffffff92 ', 'b 1c5360 ')
    # Current is at +32 in a variable-length cache update. The getter
    # itself copies the stored word without a transport or a timestamp.
    check_sequence(function_body(code, 'battery_chg_probe'), '1b8424:', 'mov w8, #0x800a ',
                   'str w8, [sp, #24]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x10324a ',
                   'ADD_ABS_LO12_NC .text+0x1bceb0 ', 'CALL26 pmic_glink_register_client')
    callback = function_body(code, 'battery_chg_callback')
    # This branch bounds the frame from above. Require a full envelope
    # separately in replay before accessing the length at byte 524.
    check_sequence(callback, 'ldr w9, [x1, #8]', 'cmp w9, #0x2ff', 'b.gt 1bcf64 ',
                   '1bcf64:', 'mov w8, #0x3 ', 'movk w8, #0x1, lsl #16', 'cmp w9, w8', 'b.le 1bd014 ',
                   '1bd014:', 'cmp w9, #0x10, lsl #12', 'b.ge 1bd074 ', '1bd074:', 'b.eq 1bd3a8 ',
                   'cmp w9, w8', 'b.ne 1bd4b4 ', 'cbz x0, 1bd6f4 ', 'cbz x1, 1bd6f4 ',
                   'cmp x2, #0x211', 'b.cc 1bd844 ', '1bd844:', 'ldr w3, [x1, #524]',
                   'cmp w3, #0x201', 'b.cc 1bd950 ', '1bd950:', 'cbz w3, 1bdeb0 ',
                   'mov w8, #0x1dfc', 'mov x20, x0', 'add x1, x1, #0xc', 'add x0, x0, x8',
                   'mov x2, x3', 'CALL26 memcpy', 'mov x19, x20', 'b.ne 1bdf84 ', 'b 1bdf88 ',
                   '1bdf8c:', 'ldr w10, [x19, #7708]', 'mov w9, #0x1f4 ', 'cmp w10, #0x0',
                   'cneg w9, w9, le', 'add w9, w9, w10', 'mov w10, #0x4dd3',
                   'movk w10, #0x1062, lsl #16', 'smull x9, w9, w10', 'asr x9, x9, #38',
                   'add w9, w9, w9, lsr #31', 'str w9, [x19, #7708]')
    check_sequence(callback, '1bd588:', 'CALL26 complete', '1bdfc8:', 'str w9, [x19, #7708]',
                   'mov x8, x19', '1bdff8:', 'mov w9, #0x1dd0 ', 'add x0, x8, x9', 'b 1bd588 ')
    check_sequence(callback, '1be724:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x15af2 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x15c54 ', 'ldr w13, [x8, #7708]',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x60024 ', 'str w13, [sp, #24]', 'CALL26 _printk')
    section = re.search(r'\]\s+\.rodata\.str1\.1\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                        command('readelf', '-WS', str(path)))
    require(section, 'BCC strings')
    start, length = (int(x, 16) for x in section.groups())
    strings = path.read_bytes()[start:start+length]
    require(strings.startswith(b'battery_charger\0', 0x10324a)
            and strings.startswith(b'handle_bcc_read_buffer\0', 0x60024), 'BCC source')
    for pos in (0x15af2, 0x15c54):
        fmt = strings[pos:pos+512].split(b'\0', 1)[0]
        require(fmt.partition(b'[%d], batt_current[%d], max_current[%d]')[0].count(b'%d') == 8
                and b'temperature[%d], batt_current[%d], max_current[%d]' in fmt, 'BCC current field')
    check_sequence(function_body(code, 'oplus_sm8350_get_real_time_current'), 'ldr x8, [x8, #8]',
                   'ldr x8, [x8, #152]', 'ldr w8, [x8, #7708]', 'str w8, [x1]', 'ret')
    check_sequence(function_body(code, 'sc8547d_driver_probe'), '.rodata.str1.1+0xba973 ',
                   'CALL26 of_find_property', 'cmp x0, #0x0', 'cset w9, ne', 'strb w9, [x19, #292]',
                   'ldrb w8, [x19, #292]', 'cmp w8, #0x1', 'b.eq 21e014 ', '21e014:',
                   'CALL26 .text.unlikely.+0x53d4 ', 'cmp w0, #0x0', 'b.le 21e0e8 ',
                   '<sc8547d_hw_version_check>', 'ADD_ABS_LO12_NC .data+0x19330 ', 'str x8, [x21, #40]')
    monitor = function_body(code, 'oplus_voocphy_ibus_check_event_handle')
    check_sequence(monitor, 'ldr x19, [x0, #152]', 'strb wzr, [sp, #4]', '1f8af8:',
                   'ldr x8, [x19, #40]', 'ldr x8, [x8, #56]', 'add x1, sp, #0x4', 'mov x0, x19',
                   '1f8b28:', 'blr x8', 'ldrb w8, [sp, #4]', 'cbnz w8, 1f8b98 ',
                   'ldr w20, [x19, #392]', 'ldr w8, [x19, #2244]', '.bss+0x19d6c ',
                   'cmp w20, w8', 'csinc w8, wzr, w10, le', 'cmp w8, #0x3',
                   '1f8b98:', 'cmp w8, #0x1', 'b.ne 1f8cf4 ', 'ldr w20, [x19, #392]',
                   'ldr x8, [x19, #40]', 'ldr x8, [x8, #120]', 'cbz x8, 1f8c74 ',
                   '1f8bd4:', 'blr x8', 'mov w21, w0', '1f8c74:', 'mov w21, wzr',
                   '1f8c98:', 'ldr w8, [x19, #2244]', '.bss+0x19d6c ', 'cmp w21, w8',
                   'ccmp w20, w8, #0x0, le', 'csinc w8, wzr, w10, le', 'cmp w8, #0x3',
                   'str w8, [x9]', 'b.lt 1f8cf4 ', '1f8ccc:', 'ldr w8, [x19, #312]',
                   'cmp w8, #0x1f', 'b.cc 1f8cf4 ', 'mov w9, #0x1e', 'str w9, [x19, #312]',
                   'cbnz w8, 1f8cf4 ', 'CALL26 oplus_voocphy_set_fastchg_current')
    return dict(bcc_current=dict(owner=0x800a, opcode=0x10003, field='batt_current',
                                 payload_offset=32, length_offset=524, input_verified=False),
                adsp_probe=0x2028e0, slave_matches=['slave_vphy_sc8547', 'oplus,sc8547d'],
                slave_tables=[0x17e58, 0x19330], slots=[56, 120], threshold_offset=2244,
                consecutive=3, selected_verified=False, units_verified=False)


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
    require('nvmem_cell_write' not in notifier and 'nvmem_device_write' not in notifier,
            'review OCP notifier writer')
    check_sequence(function_body(notifier, 'ocp_notifier_read_entry'), 'CALL26 nvmem_cell_read')
    check_sequence(function_body(notifier, 'ocp_notifier_handler'), '<ocp_notifier_read_entry>',
                   '<ocp_notifier_log_event>', 'CALL26 idr_find', 'mov w1, #0x2 ',
                   'CALL26 regulator_notifier_call_chain')
    trees = ['base2.dtb'] + [f'board{i}.dtbo' for i in range(3, 24, 4)]
    candidates = {name: sense_names((folder / name).read_bytes()) for name in trees}
    diagnostics(folder / 'oplus_chg_v2.ko', {0xb6b20: 'oplus_soc_backup'})
    return dict(ibus=ibus_monitor(folder/'oplus_chg_v2.ko', charger),
                dispatch=glink_dispatch(folder/'pmic_glink.ko'),
                device_write_sites=remaining_writes(extra, charger), cell_writers=cell_writers(extra), pmic=pmic_parent(parent), pps=pps_input(folder / "oplus_chg_v2.ko", charger),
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
    # The IBUS event handler can request a fast-charge current change.
    # Treat the monitor as policy code, never as an independent read-only sensor.
    check_sequence(function_body(charger, 'oplus_voocphy_monitor_start_work'),
                   '1f6954:', '<oplus_voocphy_ibus_check_event_handle>')
    check_sequence(function_body(charger, 'oplus_voocphy_ibus_check_event_handle'),
                   '<oplus_voocphy_check_fcl_curr>', 'CALL26 oplus_chg_strategy_set_process_data',
                   'CALL26 oplus_voocphy_set_fastchg_current', '1f8b28:', 'blr x8', '1f8bd4:', 'blr x8')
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
