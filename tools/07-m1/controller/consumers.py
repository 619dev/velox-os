"""Offline checks on the pinned GENI, ADC and charger binaries."""
import re

if __package__:
    from . import publication, registration
    from .charge import check_sequence, command, function_body, jump, pointer_table, require, rodata
    from . import lifecycle, async_paths
    from .protection import diagnostics
else:
    import publication, registration
    from charge import check_sequence, command, function_body, jump, pointer_table, require, rodata
    import lifecycle, async_paths
    from protection import diagnostics


def copyback(core, xfer):
    check_sequence(core, 'a6ee00:', 'ldrh w9, [x0, #4]', 'mov x0, xzr', 'cbz w9, 0xa6ee48',
                   'cmp w1, w9', 'b.hi 0xa6ee48', 'ldrh w10, [x8, #2]', 'tbnz w10, #9, 0xa6ee44',
                   'tbnz w10, #0, 0xa6ee4c', 'bl 0x2dcf44', 'a6ee44:', 'ldr x0, [x8, #8]',
                   'a6ee48:', 'ret', 'a6ee4c:', 'mov x0, x9', 'mov w1, #0xdc0 ', 'bl 0x2ece34',
                   'a6ee68:', 'cbz x0, 0xa6eec0', 'ldr x8, [x1, #8]', 'cmp x0, x8',
                   'b.eq 0xa6eec0', 'tbz w2, #0, 0xa6eeb0', 'ldrh w8, [x1, #2]',
                   'tbz w8, #0, 0xa6eeb0', 'ldrh w2, [x1, #4]', 'mov x19, x0',
                   'mov x1, x19', 'mov x0, x8', 'bl 0xf8a820', 'mov x0, x19',
                   'a6eeb0:', 'bl 0x2ed2c8', 'a6eec0:', 'ret')
    check_sequence(xfer, '3890:', 'mov w1, #0x1 ', 'CALL26 i2c_get_dma_safe_msg_buf',
                   '3d44:', 'CALL26 wait_for_completion_timeout', 'CALL26 mutex_lock',
                   'b.ne 3d68 ', '3d68:', 'CALL26 geni_se_rx_dma_unprep',
                   'CALL26 geni_se_tx_dma_unprep', '3da0:', 'ldr w8, [x19, #24]',
                   'cmp w8, #0x0', 'cset w2, eq', 'CALL26 i2c_put_dma_safe_msg_buf',
                   '3db8:', 'ldr w28, [x19, #24]')
    return dict(threshold=1, direct_flag=512, read_flag=1, reads_after_put=True,
                reset_timeout_alone_enables_copy=False, dma_idle_verified=False)


def mask(irq, arb, adc):
    code = command('objdump', '-dr', str(arb))
    slots = pointer_table(command('readelf', '-Wr', str(arb)))
    require(slots.get(('.data', 0xf8+48)) == ('.text', 0x273c)
            and slots.get(('.data', 0xf8+64)) == ('.text', 0x28b0)
            and all(('.data', 0xf8+i) not in slots for i in (16, 32)), 'IRQ chip slots')
    check_sequence(function_body(code, 'qpnpint_irq_domain_alloc'), 'ADD_ABS_LO12_NC .data+0xf8 ',
                   'mov x3, x23', 'CALL26 irq_domain_set_info')
    check_sequence(function_body(code, 'qpnpint_irq_mask'), '273c:', 'mov w8, #0x16 ',
                   'bfxil w22, w8, #0, #8', 'tbnz w0, #31, 285c ', 'ubfx x8, x25, #16, #3',
                   'mov w10, #0x1 ', 'lsl w27, w10, w8', 'str w27, [x8]', '<writel_relaxed>',
                   'mov w3, w22', '<pmic_arb_wait_for_done>', 'mov w21, w0',
                   'cbz w21, 2874 ', 'CALL26 ___ratelimit', 'ret', 'CALL26 _dev_err')
    check_sequence(function_body(code, 'qpnpint_irq_unmask'), '28b0:', 'mov w1, #0x15 ',
                   '<pmic_arb_wait_for_done>')
    check_sequence(irq, '13b324:', '13b420:', 'ldr x9, [x21, #24]', 'str x9, [x8]',
                   'ldr x8, [x19, #120]', 'cbnz x8, 0x13b450', 'bl 0x13edc0',
                   '13edc0:', 'tbz w9, #6, 0x13eeac', 'ldr x9, [x0, #72]',
                   'ldr x10, [x9, #16]', 'cbz x10, 0x13ee28', '13ee28:',
                   'tbnz w10, #16, 0x13ee54', 'ldr x8, [x9, #32]', 'cbnz x8, 0x13ee60',
                   'tbz w8, #1, 0x13ee58', '13ee54:', 'tbnz w10, #17, 0x13ee90',
                   '13ee58:', 'ldr x8, [x9, #48]', 'cbz x8, 0x13ee90', 'blr x8',
                   'ldr x8, [x19, #64]', 'ldr w9, [x8]', 'orr w9, w9, #0x20000', 'str w9, [x8]')
    probe = function_body(adc, 'adc5_gen3_probe')
    check_sequence(probe, 'ADD_ABS_LO12_NC .text+0x1dc8 ', 'mov x1, x24', 'mov x2, xzr',
                   'mov x3, xzr', 'CALL26 request_threaded_irq', 'str x8, [x19, #192]')
    check_sequence(function_body(adc, 'adc5_gen3_isr'), '1dc8:', 'CALL26 queue_work_on')
    remove = function_body(adc, 'adc5_gen3_remove')
    check_sequence(remove, 'CALL26 cancel_work_sync', 'CALL26 free_irq')
    for body in (probe, remove):
        require(not re.search(r'CALL26 (?:disable_irq|synchronize_irq)', body), 'review explicit IRQ drain')
    return dict(tasklet=registration.tasklet(irq), replay=publication.replay_path(irq, code, slots),
                pending=lifecycle.pending(code, adc), recovery=async_paths.recovery(code), mask_offset=22, unmask_offset=21, mask_slot=48, physical_mask_verified=False,
                request_flags=0, before_cancel_verified=False)


def message(path, code):
    diagnostics(path, {0x9a19e: 'error', 0x2e986: 'track'})
    table = pointer_table(command('readelf', '-Wr', str(path)))
    require(table.get(('.rodata', 0xdf88)) == ('.rodata.str1.1', 0x9a19e), 'error topic descriptor')
    check_sequence(function_body(code, 'oplus_monitor_probe'), 'ADD_ABS_LO12_NC .rodata+0xdf88 ',
                   'CALL26 devm_oplus_mms_register', 'str x0, [x19, #8]', 'CALL26 oplus_mms_stop_publish',
                   'mov x0, x19', 'CALL26 oplus_chg_track_driver_init')
    check_sequence(function_body(code, 'oplus_chg_track_driver_init'), 'mov x20, x0',
                   'mov x19, x0', 'str x20, [x19, #8]', '198490:', 'ldr x8, [x19, #8]',
                   'ADD_ABS_LO12_NC .text+0x1a2c7c ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x2e986 ',
                   'ldr x0, [x8, #8]', 'mov x1, x19', 'CALL26 oplus_mms_subscribe', 'str x0, [x19, #24]')
    check_sequence(function_body(code, 'oplus_mms_stop_publish'), 'str wzr, [x0, #12]',
                   'add x0, x0, #0x98', 'CALL26 cancel_delayed_work')
    check_sequence(function_body(code, 'oplus_monitor_charge_info_update_work'),
                   'tbnz w8, #0, 1886fc ', 'b.ne 188708 ', '1886fc:', 'ldur x0, [x19, #-216]',
                   'CALL26 oplus_mms_restore_publish', 'b 188710 ', '188708:', 'CALL26 oplus_mms_stop_publish')
    # Bound the negative finding to these named callbacks. Other modules may also subscribe.
    for driver, end in [('buck', '1107c0'), ('gauge', '12318c'), ('ls', '141f14')]:
        check_sequence(function_body(code, 'oplus_virtual_'+driver+'_error_subs_callback'),
                       'cmp w2, #0x13', 'b.eq ', 'cmp w2, #0x12', 'b.ne '+end+' ', end+':', 'ret')
    for driver, item, end in [('oplus_pps_error', '14', 'a1b3c'), ('sc2201_err', 'b', '212d64'),
                              ('sc8547a_err', 'b', '21d7c0')]:
        check_sequence(function_body(code, driver+'_subs_callback'), 'cmp w2, #0x'+item+' ',
                       'b.ne '+end+' ', end+':', 'ret')
    check_sequence(function_body(code, 'sc8547d_err_subs_callback'), '22a170:', 'ret')
    callback = function_body(code, 'oplus_chg_track_err_subs_callback')
    data = rodata(path)
    require(jump(data, 0xdfd8, 1, 34, 0x1a2ce4) == 0x1a2eb0, 'error item 34 dispatch')
    check_sequence(callback, '1a2c7c:', 'cmp w1, #0x1', 'b.ne 1a2f54 ', 'cmp w2, #0x24',
                   'b.hi 1a2f54 ', 'mov w8, w2', 'ADD_ABS_LO12_NC .rodata+0xdfd8 ',
                   'adr x10, 1a2ce4 ', 'ldrb w11, [x9, x8]', 'add x10, x10, x11, lsl #2',
                   'br x10', '1a2eb0:', '<oplus_chg_track_upload_usbin_abnormal>', 'b 1a2f54 ')
    check_sequence(function_body(code, 'oplus_chg_track_upload_usbin_abnormal'),
                   'CALL26 mutex_lock', 'CALL26 kmalloc_trace', 'cbz x0, 1a6444 ',
                   'mov x8, #0x7 ', 'movk x8, #0x64, lsl #32', '<oplus_chg_track_obtain_power_info>',
                   'mov x3, xzr', 'add x8, x19, #0x11, lsl #12', 'add x2, x8, #0x8',
                   'CALL26 queue_delayed_work_on', 'CALL26 mutex_unlock')
    return dict(teardown=registration.teardown(code), attribute=publication.attribute(path, code, table), cancellation=publication.cancellation(code),
                tracking=lifecycle.tracking(path, code), report=async_paths.report(code, data), topic='error', subscriber='track', item=34, type=1, queued_work_offset=0x11008,
                delivery_verified=False, persistence_excluded=False)


def output(path, code):
    check_sequence(function_body(code, 'oplus_chg_vb_output_is_suspend'), 'mov w8, #0x1 ',
                   'strb w8, [sp, #4]', 'strb w8, [x1]', 'mov x20, x1', 'mov w1, #0xcc ',
                   'CALL26 oplus_chg_ic_debug_get_func', 'add x1, sp, #0x4', 'blr x8',
                   'tbnz w0, #31, 105510 ', 'ldrb w8, [sp, #4]', 'ldrb w9, [x20]',
                   'and w8, w9, w8', 'strb w8, [x20]', 'mov w1, #0xcc ', 'mov x1, x20',
                   'blr x8', 'tbnz w0, #31, 10549c ', 'ldrb w8, [x20]', 'tbz w8, #0, 105338 ')
    check_sequence(function_body(code, 'oplus_wired_output_is_enable'), 'strb wzr, [sp, #4]',
                   'mov w1, #0xcc ', 'CALL26 oplus_chg_ic_debug_get_func', 'add x1, sp, #0x4',
                   'blr x8', 'tbnz w0, #31, 15e5a0 ', 'ldrb w8, [sp, #4]',
                   'eor w8, w8, #0x1', 'b 15e574 ', '15e574:', 'and w0, w8, #0x1')
    usb = ['oplus_chg_8350_otg_boost_enable', 'oplus_chg_wls_boost_enable']
    for name in usb:
        check_sequence(function_body(code, name), 'mov x9, #0x1800000000 ', 'stur x9, [sp, #12]',
                       '#672]', 'str w8, [sp, #8]', 'mov w2, #0x18 ', '<battery_chg_write>')
    return dict(callers=async_paths.wired(path, code), battery_index=24, wired_selector=204, wrapper_inverts=True,
                usb_setters_same_index=usb, physical_polarity_verified=False)


def replay_copyback(flags, original, dma_bytes, before, after):
    """Nonempty, successfully mapped transfer at the 3da0 branch. Inject final DMA contents.

    'after' models the second field read, not the eventual I2C return. In direct mode
    the injected bytes are already in the caller's storage regardless of copyback.
    """
    require(type(flags) is int and 0 <= flags <= 0xffff, 'bad message flags')
    require(type(original) is bytes and type(dma_bytes) is bytes and
            0 < len(original) == len(dma_bytes) <= 65535, 'bad message length')
    require(all(type(v) is int and -4095 <= v <= 0 for v in (before, after)), 'bad status')
    direct = bool(flags & 512)
    read = bool(flags & 1)
    copied = read and not direct and before == 0
    return dict(copied=copied, caller=dma_bytes if copied or (read and direct) else original,
                freed_temporary=not direct, subsequent_error=after, dma_idle_verified=False)


def replay_mask(last_action, started, already_masked, write_status):
    """Only the pinned fallback chip path. A successful call does not model physical readback."""
    require(all(type(x) is bool for x in (last_action, started, already_masked)), 'invalid flags')
    attempt = last_action and started and not already_masked
    require((type(write_status) is int and -4095 <= write_status <= 0) if attempt else write_status is None,
            'unexpected mask outcome')
    return dict(attempted=attempt, software_masked=already_masked or attempt,
                failed=attempt and write_status < 0, hardware_verified=False, pending_work_drained=False)


def replay_output_chain(words):
    """Successful virtual buck AND branch followed by wired output enable query."""
    require(isinstance(words, (list, tuple)) and words and
            all(type(v) is int and 0 <= v <= 0xffffffff for v in words), 'invalid property words')
    suspended = all(v != 0 for v in words)
    return dict(aggregate=suspended, reported_enabled=not suspended, fresh_verified=False,
                hardware_verified=False)
