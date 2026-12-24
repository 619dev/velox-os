"""Pinned OnePlus 12 control flow. Static evidence only, no module or device access."""
import hashlib
import json

if __package__:
    from . import lifecycle, async_paths, cleanup, consumers
    from .charge import command, function_body, check_sequence, pointer_table, require
    from .protection import diagnostics
else:
    import lifecycle, async_paths, cleanup, consumers
    from charge import command, function_body, check_sequence, pointer_table, require
    from protection import diagnostics


def window(path, address):
    return ' '.join(command('objdump', '-D', '-b', 'binary', '-m', 'aarch64',
                            '--adjust-vma='+hex(address), str(path)).split())


def bus_errors(folder):
    module = folder / 'i2c_msm_geni.ko'
    require('of:N*T*Cqcom,i2c-geni' in command('modinfo', '-F', 'alias', str(module)).splitlines(),
            'GENI adapter match')
    slots = pointer_table(command('readelf', '-Wr', str(module)))
    require(slots.get(('.rodata', 0x260)) == ('.text', 0x30b8), 'GENI transfer slot')
    code = command('objdump', '-dr', str(module))
    check_sequence(function_body(code, 'geni_i2c_probe'), 'ADD_ABS_LO12_NC .rodata+0x260 ',
                   'str x8, [x19, #48]')
    xfer = function_body(code, 'geni_i2c_xfer')
    check_sequence(xfer, '30b8:', 'CALL26 __pm_runtime_resume', 'tbnz w0, #31, 57bc ',
                   '57bc:', 'mov w28, w0', '<pm_runtime_put_noidle>', 'CALL26 __pm_runtime_set_status',
                   'CALL26 mutex_unlock', 'cbnz x0, 5990 ', 'b 59a0 ', '5990:', 'CALL26 _dev_err',
                   '59a0:', 'cbz x0, 5bfc ', 'b 5bfc ', '5bfc:', 'mov w0, w28', 'ret')
    resume = function_body(code, 'geni_i2c_runtime_resume')
    check_sequence(resume, 'CALL26 clk_prepare', 'mov w21, w0', 'cbnz w0, 827c ',
                   'CALL26 clk_enable', 'cbz w0, 82ec ', 'mov w21, w0', 'CALL26 clk_unprepare',
                   'cbz x0, 8438 ', 'CALL26 geni_icc_enable', 'cbz w0, 846c ', 'mov w21, w0',
                   'cbz x0, 8438 ', '82ec:', 'CALL26 geni_se_resources_on', 'mov w21, w0',
                   'cbnz w0, 8438 ', '8438:', 'mov w0, w21', 'ret',
                   '846c:', 'CALL26 geni_icc_set_bw', 'mov w21, w0', 'cbnz w21, 8524 ')
    irq = function_body(code, 'geni_i2c_irq')
    statuses = [-71, -16, -5, -84, -110]
    check_sequence(irq, 'tbnz w27, #12, 2af0 ', 'tbnz w27, #13, 2b44 ',
                   'tbnz w27, #1, 2b98 ', 'tbnz w27, #2, 2bec ', 'tbnz w27, #5, 2c40 ',
                   '2af0:', '2b3c:', 'str w8, [x19, #24]', 'tbz w27, #13, 2ac4 ',
                   '2b44:', '2b90:', 'str w8, [x19, #24]', 'tbz w27, #1, 2ac8 ',
                   '2b98:', '2be4:', 'str w8, [x19, #24]', 'tbz w27, #2, 2acc ',
                   '2bec:', '2c38:', 'str w8, [x19, #24]', 'tbz w27, #5, 2ad0 ',
                   '2c40:', '2c78:', 'str w8, [x19, #24]')
    check_sequence(irq, 'mov w9, #0xffffffea ', 'str w9, [x19, #24]',
                   *(token for status in statuses for token in
                     (f'mov w8, #{status & 0xffffffff:#x} ', 'str w8, [x19, #24]')),
                   'add x0, x19, #0x4e0', 'CALL26 complete', 'add x0, x19, #0x500', 'CALL26 complete')
    check_sequence(xfer, '3164:', 'str wzr, [x19, #24]', '3b18:', 'add x0, x19, #0x4e0',
                   'CALL26 wait_for_completion_timeout', '3bac:', 'ldr w8, [x19, #24]',
                   'cbz w8, 3d60 ', '3cf8:', 'ldr w28, [x19, #24]')
    check_sequence(irq, '28b0:', 'add x0, x8, #0x610', '<readl_relaxed>', 'mov w23, w0',
                   '2ed0:', 'cbz w23, 2ee4 ', 'mov w0, w23', 'add x1, x8, #0x618', '<writel_relaxed>')
    check_sequence(xfer, '3b1c:', 'CALL26 wait_for_completion_timeout', 'mov x20, x0',
                   'cbz w20, 3e94 ', '3bac:', 'ldr w8, [x19, #24]', 'b.ne 3cd4 ',
                   '3cd4:', 'CALL26 mutex_unlock', '3ce0:', '<geni_i2c_stop_with_cancel>',
                   '3ce4:', 'add x0, x19, x27', 'CALL26 mutex_lock', 'ldr w28, [x19, #24]',
                   'tbz w26, #0, 3dbc ', 'cbz w28, 3d68 ', 'str wzr, [x19, #1248]',
                   'mov w10, #0xd58 ', 'mov w8, #0xc58 ', 'csel x8, x10, x8, eq',
                   '<writel_relaxed>', 'add x0, x19, #0x4e0', 'mov w1, #0xfa ',
                   'CALL26 wait_for_completion_timeout', 'CALL26 mutex_lock',
                   '3e94:', 'add x0, x8, #0x610', '<readl_relaxed>', 'mov w20, w0',
                   'mov w0, wzr', 'add x1, x8, #0x80c', '<writel_relaxed>', 'cbz w20, 3ec8 ',
                   'mov w0, w20', 'add x1, x8, #0x618', '<writel_relaxed>',
                   'mov w9, #0xffffff92 ', 'str w9, [x19, #24]', 'b.eq 3bac ')
    stop = function_body(code, 'geni_i2c_stop_with_cancel')
    check_sequence(stop, '6928:', 'mov w0, #0x4 ', 'str wzr, [x19, #1280]',
                   'add x1, x8, #0x604', '<writel_relaxed>', 'add x0, x19, #0x500',
                   'mov w1, #0xfa ', 'CALL26 wait_for_completion_timeout', 'cbnz w0, 69a4 ',
                   '6980:', 'mov w0, #0x2 ', 'str wzr, [x19, #1248]', 'add x1, x8, #0x604',
                   '<writel_relaxed>', 'add x0, x19, #0x4e0', 'mov w1, #0xfa ',
                   'CALL26 wait_for_completion_timeout', 'cbz w0, 69bc ', '69a4:', 'mov w0, wzr',
                   '69a8:', 'ret', '69bc:', '69f0:', 'mov w0, #0x1 ', 'b 69a8 ')
    require('synchronize_irq' not in xfer + stop, 'review IRQ synchronization')
    core = window(folder / 'i2c.bin', 0xa6d000)
    check_sequence(core, 'a6dff4:', 'ldr x8, [x19, #16]', 'ldr x8, [x8]', 'a6e384:', 'blr x8',
                   'cmn w0, #0xb ', 'b.ne 0xa6e3c0', 'b.le 0xa6e32c', 'mov w0, #0xfffffff5 ',
                   'a6e3c0:', 'b 0xa6e468', 'a6e464:', 'mov w0, #0xffffffa1 ', 'a6e468:', 'ret',
                   'a6e7bc:', 'bl 0xa6dff4', 'mov w20, w0', 'blr x8', 'mov w0, w20', 'ret')
    # Presence of a direct literal and propagation of a callee result are different evidence.
    for block in (resume, irq, xfer, core.split('a6dff4:')[1].split('a6e8f4:')[0]):
        require(all(token not in block for token in ('#0xfffffdf4 ', '#0xfffffffffffffdf4 ', '#-524 ')),
                'review literal ENOTSUPP')
    check_sequence(xfer, '378c:', 'str wzr, [x19, #1248]', '3b18:', 'add x0, x19, #0x4e0',
                   'CALL26 wait_for_completion_timeout', '3d0c:', 'str wzr, [x19, #1248]',
                   'mov w10, #0xd58 ', 'mov w0, #0x1 ', 'ldrh w8, [x8, #2]', 'cmp w8, #0x1',
                   'mov w8, #0xc58 ', 'csel x8, x10, x8, eq', 'add x1, x9, x8', '<writel_relaxed>',
                   'CALL26 mutex_unlock', 'add x0, x19, #0x4e0', 'mov w1, #0xfa ',
                   'CALL26 wait_for_completion_timeout', 'add x0, x19, x27', 'CALL26 mutex_lock')
    check_sequence(irq, 'add x0, x8, #0xc40', '<readl_relaxed>', 'mov w21, w0',
                   'add x0, x8, #0xd40', '<readl_relaxed>', 'mov w22, w0',
                   '2e58:', 'mov w9, #0x1 ', 'strb w9, [x25, #812]', 'b.ne 2eb4 ',
                   'add x0, x19, #0x4e0', 'CALL26 complete', '2ee4:', 'cbz w24, 2fcc ',
                   'mov w0, w21', 'add x1, x8, #0xc44', '<writel_relaxed>',
                   'mov w0, w22', 'add x1, x8, #0xd44', '<writel_relaxed>', 'dsb st',
                   'orr w8, w21, w22', 'tbz w8, #0, 2f24 ', 'mov w8, #0x1 ',
                   'strb w8, [x25, #812]', '2f24:', 'ldrb w8, [x25, #812]', 'cmp w8, #0x1',
                   'b.ne 2f4c ', 'add x0, x19, #0x4e0', 'strb wzr, [x25, #812]', 'CALL26 complete',
                   '2fcc:', 'tbnz w23, #0, 2f1c ', 'b 2f24 ')
    return dict(gpi=lifecycle.dma(folder, code), concurrent=async_paths.geni(code), copyback=consumers.copyback(core, xfer),
                dma=cleanup.dma(window(folder / 'geni.bin', 0x7d8000), code), shared_completion=0x4e0, reset_commands=[0xc58, 0xd58], reset_wait_ticks=250,
                reset_wait_result_checked=False, stop_wait_ticks=[250, 250], double_timeout_status=1, stop_result_checked_at_3ce0=False,
                irq_status_literals=[-22, *statuses], irq_generation_verified=False,
                resume_checks=['clk_prepare', 'clk_enable', 'geni_icc_enable', 'geni_icc_set_bw',
                               'geni_se_resources_on'], core_retry_status=-11, core_rejection_status=-95, resume_error_propagated=True,
                direct_fallback_literal_seen=False, actual_fallback_source_verified=False)


def thermal_registration(folder, adc):
    kernel = window(folder / 'thermal.bin', 0xada000)
    check_sequence(kernel, 'adb6f4:', 'adbb3c:', 'adrp x23, 0x2166000', 'add x23, x23, #0xde0',
                   'add x22, x19, #0x4b0', 'str x22, [x23, #8]', 'str x22, [x21]',
                   'adc138:', 'adrp x22, 0x2166000', 'add x22, x22, #0xde0', 'mov w21, wzr',
                   'mov w2, #0x14 ', 'bl 0xfa97bc', 'cinc w21, w21, eq', 'b.ne 0xadc180',
                   'cmp w21, #0x1 ', 'b.eq 0xadc1ec', 'cbnz w21, 0xadc1e8',
                   'mov x19, #0xffffffffffffffed ', 'adc1e8:', 'mov x19, #0xffffffffffffffef ',
                   'adc1ec:', 'mov x0, x19', 'ret')
    check_sequence(kernel, 'ae0b04:', 'bl 0xbf14e8', 'cmp x24, x8', 'b.ne 0xae0be8',
                   'cmp w23, w8', 'b.ne 0xae0be8', 'bl 0xadb6f4', 'ae13c0:', 'bl 0xae0b04')
    check_sequence(kernel, 'adb7f0:', 'bl 0xf92c40', 'tbnz w0, #31, 0xadb8e4',
                   'str w0, [x8], #4', 'adb8e4:', 'mov x20, x0', 'b 0xadbae4',
                   'adrp x1, 0x151c000', 'add x1, x1, #0xe ', 'ldr w2, [x19]', 'bl 0x8a56b4',
                   'cbz w0, 0xadb958', 'mov w20, w0', 'adb990:', 'bl 0x8a5730',
                   'mov w20, w0', 'cbnz w0, 0xadbac8', 'adbac8:', 'bl 0x8a5764', 'adbae4:',
                   'sxtw x19, w20', 'adbb04:', 'mov x0, x19', 'ret', 'adbbf8:', 'b 0xadbaf0')
    check_sequence(kernel, 'ae0c70:', 'sxtw x0, w21', 'ae0c84:', 'ret',
                   'ae10e0:', 'bl 0xadb6f4', 'cmn x0, #0xfff', 'b.cs 0xae111c',
                   'mov x20, x0', 'bl 0xada3b4', 'cbnz w0, 0xae1150', 'mov x0, x20', 'b 0xae0c84',
                   'ae111c:', 'mov x23, x0', 'mov w21, w23', 'b 0xae11b4', 'ae1150:',
                   'mov w19, w0', 'mov x0, x20', 'bl 0xae0aa4', 'sxtw x0, w19', 'b 0xae0c84',
                   'ae11b4:', 'b 0xae0c70', 'ae1420:', 'bl 0xae0b04', 'mov x20, x0',
                   'cmn x0, #0xfff', 'b.cc 0xae1444', 'bl 0x8b38cc', 'b 0xae1454',
                   'ae143c:', 'mov x20, #0xfffffffffffffff4 ', 'ae1444:', 'str x20, [x21]',
                   'ae1454:', 'mov x0, x20', 'ret')
    adc_code = command('objdump', '-dr', str(adc))
    probe = function_body(adc_code, 'adc5_gen3_probe')
    diagnostics(adc, {0x6f: 'reg', 0x615: 'qcom,adc-tm-type'})
    check_sequence(probe, 'ADD_ABS_LO12_NC .rodata.str1.1+0x6f ', 'mov w2, #0x4 ',
                   'CALL26 of_property_count_elems_of_size', 'mov w27, w0', 'str w27, [x19, #28]',
                   'str wzr, [x19, #136]', 'CALL26 of_get_next_available_child', 'add x28, x25, #0xd0',
                   '1260:', 'add w22, w22, #0x1 ', 'CALL26 of_get_next_available_child',
                   'add x28, x28, #0xd8', 'ADD_ABS_LO12_NC .rodata.str1.1+0x615 ',
                   'stur wzr, [x28, #-136]', 'CALL26 of_property_read_variable_u32_array',
                   'tbnz w0, #31, 159c ', 'cmp w8, #0x3', 'b.hi 159c ', 'stur w8, [x28, #-136]',
                   '15d0:', 'ldur w8, [x28, #-136]', 'orr w9, w8, #0x2', 'cmp w9, #0x2',
                   'b.eq 1664 ', 'ldr w9, [x19, #28]', 'ldr w10, [x19, #136]', 'lsl w9, w9, #3',
                   'add w1, w10, #0x1 ', 'str w1, [x19, #136]', 'sub w2, w9, #0x1 ',
                   'cmp w1, w2', 'b.hi 1ab4 ', 'lsr w9, w1, #3', 'and w10, w1, #0x7',
                   '1664:', 'b 1260 ', '187c:', 'mov x27, xzr', '18a4:', 'ldr w1, [x2, #72]',
                   'cmp w1, #0x1', 'b.gt 18cc ', 'cbz w1, 188c ', 'b.eq 18e0 ', '18cc:',
                   'cmp w1, #0x3', 'b.eq 187c ', 'cmp w1, #0x2', 'b.ne 1b0c ', 'mov x3, x24',
                   '18e0:', 'CALL26 devm_thermal_of_zone_register')
    check_sequence(probe, '17c8:', 'mov w0, w27', 'ret', '1880:', 'str x27, [x8, #88]',
                   '188c:', 'add x21, x21, #0x1 ', 'add x20, x20, #0xd8 ', 'b.cs 1918 ',
                   'ldr w1, [x2, #72]', 'cbz w1, 188c ', 'b.eq 18e0 ', '18e0:',
                   'CALL26 devm_thermal_of_zone_register', 'mov x27, x0', 'b.ls 1880 ',
                   'CALL26 _printk', 'tbnz w27, #31, 19dc ', '1918:', 'CALL26 __devm_iio_device_register',
                   '19dc:', 'cbz w8, 1ad0 ', 'CALL26 free_irq', 'b 1ad0 ', '1ad0:',
                   'cbz w8, 17c8 ', 'b.cs 17c8 ', 'CALL26 destroy_workqueue')
    check_sequence(kernel, 'ada3b4:', 'ldr w8, [x19, #1000]', 'cmp w8, #0x1', 'b.ne 0xada3ec',
                   'mov w20, wzr', 'b 0xada44c', 'ada3ec:', 'ldr x8, [x8, #32]', 'cbz x8, 0xada424',
                   'mov w1, #0x1 ', 'blr x8', 'mov w20, w0', 'cbnz w0, 0xada430',
                   'str w8, [x19, #1000]', 'ada430:', 'bl 0xada520', 'ada44c:', 'mov w0, w20',
                   'ada464:', 'ldr w8, [x19, #1000]', 'cbz w8, 0xada4e8', 'cbz x8, 0xada4c0',
                   'mov w1, wzr', 'blr x8', 'mov w20, w0', 'cbnz w0, 0xada4c8',
                   'str wzr, [x19, #1000]', 'ada4c8:', 'bl 0xada520', 'ada4f4:', 'mov w0, w20',
                   'ada520:', 'ldr w8, [x19, #1000]', 'cmp w8, #0x1', 'b.ne 0xada8c4',
                   'adbf08:', 'cmp x10, x19', 'b.eq 0xadbf80', 'b 0xadc114', 'adbf80:',
                   'ldr x8, [x19, #1208]', 'ldr x9, [x19, #1200]', 'str x8, [x9, #8]',
                   'str x9, [x8]', 'adc0b0:', 'add x0, x19, #0x4c0', 'bl 0xcf348')
    for start, zone in [('ae0aa4:', 'x0'), ('ae1474:', 'x19')]:
        check_sequence(kernel, start, f'ldr x20, [{zone}, #1016]', f'ldr x21, [{zone}, #1096]',
                       f'ldr x22, [{zone}, #1088]', 'bl 0xada464', 'mov x0, x19', 'bl 0xadbf08',
                       'mov x0, x20', 'bl 0x2ed2c8', 'mov x0, x21', 'bl 0x2ed2c8',
                       'mov x0, x22', 'bl 0x2ed2c8', 'ret')
    return dict(mask=consumers.mask(window(folder/'irq.bin', 0x13a000), folder/'spmi_pmic_arb.ko', adc_code),
                removal=cleanup.removal(adc_code), mode_update_after_error=True, unregister_checks_disable_result=False,
                cancel_zone_work_sync=True, adc_callbacks_drained_verified=False, device_name='thermal_zone%d', unregister_on_enable_error=True,
                counted_modes=[1, 3], registration_modes=[1, 2], slots_per_bank=8, reserved_slots=1,
                per_entry_registration=True, error_can_abort_probe=True,
                missing_name=-19, ambiguous_name=-17, duplicate_registration_verified=False)


def vbus_votes(path, code):
    diagnostics(path, {0xbb251: 'WIRED_CHARGING_DISABLE', 0x7da7: 'WIRED_CHARGE_SUSPEND',
                       0xbb279: 'FASTCHG_VOTER', 0xf498d: 'DEF_VOTER', 0x11b: 'CHG_DISABLE',
                       0x4668f: '3[INFO]: OPLUS_CHG[ADSP]([%s][%d]): BC_VOOC_VBUS_ADC_ENABLE'})
    check_sequence(function_body(code, 'battery_chg_probe'), 'str x23, [x19, #2456]',
                   'ADD_ABS_LO12_NC .text+0x1bacc0 ', 'str x8, [x19, #2480]',
                   'str x23, [x19, #5248]', 'ADD_ABS_LO12_NC .text+0x1baed0 ', 'str x9, [x19, #5272]')
    check_sequence(function_body(code, 'battery_chg_callback'), '1be218:', 'mov w22, #0x1480 ',
                   'CALL26 cancel_delayed_work_sync', 'add x2, x23, x22', 'mov w3, #0x84d ',
                   'CALL26 queue_delayed_work_on', 'ldrb w8, [x21, #3]', 'cmp w8, #0x1 ',
                   'b.ne 1be680 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0xbb279 ', 'mov w0, #0x1 ',
                   '<oplus_chg_disable_charger>', 'mov w0, #0x1 ', '<oplus_chg_suspend_charger>',
                   '1be680:', 'add x2, x19, #0x998', 'mov x3, xzr', 'CALL26 queue_delayed_work_on',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x4668e ', 'b 1beaa8 ', '1beaa8:',
                   'CALL26 _printk', 'mov x0, x19', 'b 1be218 ')
    check_sequence(function_body(code, 'oplus_vbus_enable_adc_work'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xbb279 ', 'mov w0, #0x1 ',
                   '<oplus_chg_disable_charger>', 'mov w0, #0x1 ', '<oplus_chg_suspend_charger>')
    for name, offset in [('disable', 'bb251'), ('suspend', '7da7')]:
        check_sequence(function_body(code, 'oplus_chg_'+name+'_charger'), 'mov w19, w0',
                       'ADD_ABS_LO12_NC .rodata.str1.1+0x'+offset+' ', 'mov x20, x1',
                       'CALL26 find_votable', 'cbz x0,', 'and w2, w19, #0x1 ', 'mov x1, x20',
                       'mov w3, #0x1 ', 'mov w4, wzr', 'CALL26 vote')
    check_sequence(function_body(code, 'oplus_voocphy_err_work'), '1baed0:', '<oplus_vooc_get_fastchg_ing>',
                   'tbnz w0, #0, 1bafb0 ', 'ldrb w8, [x19, #564]', 'b.ne 1bafb0 ',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xf498d ', 'mov w0, #0x1 ',
                   '<oplus_chg_suspend_charger>', 'CALL26 usleep_range_state',
                   'CALL26 get_client_vote', 'cbnz w0, 1bafb0 ', 'mov w0, wzr',
                   '<oplus_chg_suspend_charger>', 'mov w0, wzr', '<oplus_chg_disable_charger>',
                   'CALL26 oplus_adsp_voocphy_reset_again')
    check_sequence(function_body(code, 'oplus_wired_probe'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x7da7 ', 'ADD_ABS_LO12_NC .text+0xcc78 ',
                   'mov w1, #0x2 ', 'CALL26 create_votable',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xbb251 ', 'ADD_ABS_LO12_NC .text+0xd05c ',
                   'mov w1, #0x2 ', 'CALL26 create_votable')
    check_sequence(function_body(code, 'vote'), 'ldrb w8, [x28]', 'cmp w8, w27', 'b.ne 5d84 ',
                   'ldr w8, [x28, #4]', 'cmp w8, w23', 'b.ne 5d84 ', 'ldrb w8, [x19, #632]',
                   'tbz w8, #0, 5d84 ', 'mov w20, wzr', 'b 5cec ', '5d84:',
                   'cmp w8, #0x2', 'strb w9, [x28]', 'b.eq 5fe0 ',
                   '5fe0:', 'mov w2, wzr', 'ldrb w11, [x10, #32]', 'orr w2, w2, w11',
                   'cbnz x8, 5ffc ', '6050:', 'ldrb w8, [x19, #632]', 'b.ne 607c ',
                   'ldr w8, [x19, #300]', 'cmp w2, w8', 'b.ne 607c ', 'b.eq 60e4 ', 'b 60e4 ',
                   '607c:', 'ldr x8, [x19, #368]', 'str w2, [x19, #300]', 'cbz x8, 60e4 ',
                   'tbnz w9, #0, 60e4 ', 'b.ne 60e4 ', '60e0:', 'blr x8', 'mov w20, w0',
                   'mov w8, #0x1 ', 'strb w8, [x19, #632]')
    for side, offset, selector in [('input', 'cc78', 'c9'), ('output', 'd05c', 'cb')]:
        check_sequence(function_body(code, 'oplus_wired_'+side+'_suspend_vote_callback'),
                       offset+':', 'CALL26 oplus_wired_'+side+'_enable')
        check_sequence(function_body(code, 'oplus_wired_'+side+'_enable'),
                       'mov w1, #0x'+selector+' ', 'CALL26 oplus_chg_ic_debug_get_func',
                       'cbz x0,', 'mov x8, x0', 'blr x8')
    check_sequence(function_body(code, 'oplus_vooc_fastchg_exit'), 'mov w20, w1',
                   'tbz w20, #0, 3d91c ', 'ADD_ABS_LO12_NC .rodata.str1.1+0xbb251 ',
                   'CALL26 find_votable', 'cbz x0, 3d8c8 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0xbb279 ',
                   'mov w2, wzr', 'mov w3, wzr', 'mov w4, wzr', 'CALL26 vote',
                   '3d8c8:', 'ADD_ABS_LO12_NC .rodata.str1.1+0x7da7 ', 'CALL26 find_votable',
                   'cbz x0, 3d8fc ', 'ADD_ABS_LO12_NC .rodata.str1.1+0xbb279 ',
                   'mov w2, wzr', 'mov w3, wzr', 'mov w4, wzr', 'CALL26 vote')
    work = function_body(code, 'oplus_vooc_fastchg_work')
    check_sequence(work, '32e1c:', 'mov w1, #0x8 ', '<oplus_vooc_push_break_code>',
                   'mov w1, #0x1 ', '32e30:', '<oplus_vooc_fastchg_exit>',
                   '339d0:', 'mov w1, wzr', '<oplus_vooc_fastchg_exit>',
                   '33ec4:', 'mov w1, #0x5 ', '<oplus_vooc_push_break_code>',
                   'mov w1, wzr', '33ed4:', '<oplus_vooc_fastchg_exit>',
                   'cbnz x0, 33ef4 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x7da7 ',
                   'CALL26 find_votable', 'cbz x0, 33f0c ', '33ef4:',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0xbb279 ', 'mov w2, wzr', 'mov w3, wzr',
                   'mov w4, wzr', 'CALL26 vote', '33f0c:', 'CALL26 oplus_comm_switch_ffc')
    check_sequence(function_body(code, 'rerun_election'), 'cbz x0, 62bc ', 'CALL26 mutex_lock',
                   'ldrb w8, [x19, #672]', 'cmp w8, #0x1', 'b.ne 62c4 ', 'ldr x8, [x19, #368]',
                   'cbz x8, 62f4 ', 'ldr w2, [x19, #656]', 'mov w4, wzr', 'b 6314 ',
                   '62bc:', 'mov w20, #0xffffffea ', 'b 633c ', '62c4:', 'ldr w2, [x19, #304]',
                   'cmn w2, #0x16', 'b.ne 62d4 ', 'ldr w2, [x19, #300]', '62d4:',
                   'ldr x8, [x19, #368]', 'cbz x8, 62f4 ', '62f4:', 'mov w20, wzr', 'b 6334 ',
                   '630c:', 'and w4, w20, #0x1', '6314:', '632c:', 'blr x8', 'mov w20, w0',
                   '6334:', 'CALL26 mutex_unlock', '633c:', 'mov w0, w20', 'ret')
    check_sequence(function_body(code, 'oplus_mms_wired_plugin_handler_work'),
                   '168648:', 'mov w1, #0xc8 ', 'CALL26 oplus_chg_ic_debug_get_func',
                   'cbz x0, 168694 ', 'sub x1, x29, #0xc', 'blr x8', 'tbnz w0, #31, 168b4c ',
                   'ldurb w8, [x29, #-12]', 'tbz w8, #0, 1686cc ', 'mov w20, #0x1 ', 'b 168744 ',
                   '168694:', 'mov w3, #0xfffffdf4 ', 'CALL26 _printk', '168740:', 'mov w20, wzr',
                   '16887c:', 'cbz w20, 168a3c ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x7da7 ',
                   'CALL26 find_votable', 'cbz x0, 1688a8 ', 'mov w1, wzr', 'CALL26 rerun_election',
                   '1688a8:', 'sub x21, x19, #0x4c8', 'ADD_ABS_LO12_NC .rodata.str1.1+0xbb251 ',
                   'CALL26 find_votable', 'cbz x0, 168a3c ', 'mov w1, wzr', 'CALL26 rerun_election',
                   '1688d0:', 'b 168a3c ')
    return dict(message=consumers.message(path, code),
                abnormal=cleanup.abnormal(path, code), exit_clear_flag_after_break_8=True, exit_clear_flag_after_break_5=False, separate_suspend_clear_after_5=True,
                rerun_order=['WIRED_CHARGE_SUSPEND', 'WIRED_CHARGING_DISABLE'],
                rerun_recomputes_votes=False, automatic_failure_retry_verified=False,
                conditional_exit_release=True, election='OR', input_selector=201, output_selector=203,
                client='FASTCHG_VOTER', requests=['WIRED_CHARGING_DISABLE', 'WIRED_CHARGE_SUSPEND'],
                queued_delay_ticks=0, error_work_delay_ticks=2125, error_work_client='DEF_VOTER',
                hardware_cutoff_verified=False, automatic_release_verified=False)


def feedback(code, path):
    present = function_body(code, 'oplus_chg_8350_input_present')
    check_sequence(present, 'mov w21, #0x16b7 ', 'mov x19, x1', 'ldrb w8, [x20, x21]',
                   'b.ne 1c96b8 ', 'ldr w10, [x20, #268]', 'mov x8, #0x2d00000000 ',
                   'stur x8, [sp, #12]', 'str w10, [sp, #8]', '1c96b8:', 'mov x8, #0x3200000000 ',
                   'stur x8, [sp, #12]', 'ldr w8, [x20, #668]', 'str w8, [sp, #8]',
                   'mov w2, #0x18 ', '<battery_chg_write>', 'tbnz w0, #31, 1c9744 ',
                   'mov w9, #0x100 ', 'mov w10, #0xb4 ', 'mov w8, #0x290 ', 'csel x8, x9, x8, ne',
                   'mov w9, #0xc8 ', 'ldr x8, [x20, x8]', 'csel x9, x10, x9, ne',
                   'ldr w8, [x8, x9]', 'cbz w8, 1c973c ', '<oplus_chg_wls_is_present>',
                   'tbz w0, #0, 1c9780 ', '1c973c:', 'mov w0, wzr', 'b 1c9784 ',
                   '1c9780:', 'mov w0, #0x1 ', 'strb w0, [x19]', 'mov w8, #0x2b95 ',
                   'and w8, w0, w8', 'ldr w8, [x20, #772]', 'strb wzr, [x19]',
                   'CALL26 work_busy', 'mov w3, #0x7d ', 'CALL26 queue_delayed_work_on')
    for side, setter in [('input', 'c9'), ('output', 'cb')]:
        enable = function_body(code, 'oplus_wired_'+side+'_enable')
        check_sequence(enable, 'mov w1, #0x'+setter+' ', 'CALL26 oplus_chg_ic_debug_get_func', 'blr x8')
        require(all('mov w1, #0x'+key+' ' not in enable for key in ('ca', 'cc')),
                'review direct wired readback')
    check_sequence(function_body(code, 'oplus_chg_8350_input_suspend'), 'mov w9, #0x16b7 ',
                   'sub w9, w10, #0x1 ', 'str w9, [sp, #20]', 'mov w2, #0x18 ', '<battery_chg_write>')
    stub = function_body(code, 'oplus_chg_8350_input_is_suspend')
    require(stub.startswith('1ccd58: 2a1f03e0 mov w0, wzr 1ccd5c: d65f03c0 ret'), 'review input getter')
    check_sequence(function_body(code, 'oplus_chg_8350_output_suspend'), 'mov w8, #0x16b7 ',
                   'eor w22, w21, #0x1', 'mov x9, #0x4600000000 ', 'mov x9, #0x1800000000 ',
                   '1cce58:', '<battery_chg_write>', 'mov w20, w0', 'CALL26 mutex_lock',
                   'ldrb w23, [x19, #224]', 'and w24, w22, #0x1', 'strb w24, [x19, #224]',
                   'CALL26 mutex_unlock', '1ccf00:', '<battery_chg_write>', 'mov w20, w0',
                   'CALL26 mutex_lock', 'strb wzr, [x19, #224]', 'CALL26 mutex_unlock',
                   'mov w0, w20', 'ret')
    check_sequence(function_body(code, 'oplus_chg_8350_output_is_suspend'), 'mov w21, #0x16b7 ',
                   'mov x19, x1', 'b.ne 1c2f0c ', 'ldr w10, [x20, #268]', 'mov x8, #0x4600000000 ',
                   '1c2f0c:', 'ldr w10, [x20, #620]', 'mov x8, #0x1800000000 ',
                   '<battery_chg_write>', 'cbz w0, 1c2f7c ', '1c2f7c:', 'mov w10, #0x118 ',
                   'mov w9, #0x60 ', 'ldr w8, [x8, x9]', 'cset w8, ne', 'strb w8, [x19]')
    return dict(output=consumers.output(path, code), presence_properties=dict(soccp=45, alternate=50), wireless_filter=True,
                input_getter_writes_result=False, output_properties=dict(soccp=70, alternate=24),
                output_local_update_can_follow_error=True, replay_hardware_verified=False)


def audit(folder, charger):
    extra = folder / 'protection'
    return dict(ramdisks=json.loads((extra/'scope.json').read_text()),
                bus=bus_errors(extra), thermal=thermal_registration(extra, folder/'adc/qcom_spmi_adc5_gen3.ko'),
                feedback=feedback(charger, folder/'oplus_chg_v2.ko'), charging=vbus_votes(folder/'oplus_chg_v2.ko', charger), load_permitted=False,
                sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in
                        [extra/'msm_gpi.ko', extra/'i2c_msm_geni.ko', extra/'thermal.bin', extra/'i2c.bin', extra/'geni.bin', extra/'irq.bin']})


def replay_registration(results):
    """Two eligible records for one name, no other matches. Stop at probe failure."""
    require(isinstance(results, (list, tuple)) and 1 <= len(results) <= 2, 'bad record count')
    for index, status in enumerate(results):
        require(type(status) is int and -4095 <= status <= 0, 'bad registration result')
        if status:
            require(index == len(results)-1, 'registration after abort')
            return dict(probe_error=status, lookup_error=None)
    require(len(results) == 2, 'missing second registration')
    return dict(probe_error=0, lookup_error=-17)


def replay_votes(disable, suspend, *, default_suspend=False, clear_default=False):
    """Inject vote results after direct dispatch or work execution. None means missing votable.

    Track acknowledged calls only. An error leaves actual voter and hardware state unknown.
    """
    require(type(default_suspend) is bool and type(clear_default) is bool, 'bad cleanup flag')
    acknowledged = {('WIRED_CHARGE_SUSPEND', 'DEF_VOTER')} if default_suspend else set()
    for name, status in [('WIRED_CHARGING_DISABLE', disable), ('WIRED_CHARGE_SUSPEND', suspend)]:
        require(status is None or (type(status) is int and -4095 <= status <= 0), 'bad vote result')
        if status == 0:
            acknowledged.add((name, 'FASTCHG_VOTER'))
    if clear_default:
        for name in ('WIRED_CHARGE_SUSPEND', 'WIRED_CHARGING_DISABLE'):
            acknowledged.discard((name, 'DEF_VOTER'))
    return dict(acknowledged=acknowledged, hardware_cutoff_verified=False, release_allowed=False)


def replay_irq(flags):
    """Only the five traced GENI IRQ branches, in handler order, without later cleanup."""
    branches = ((12, -71), (13, -16), (1, -5), (2, -84), (5, -110))
    mask = sum(1 << bit for bit, _ in branches)
    require(type(flags) is int and flags > 0 and not flags & ~mask, 'unmodelled IRQ')
    return [error for bit, error in branches if flags & (1 << bit)]


def replay_monitors(modes, banks):
    """Available ADC children in parse order. Other child properties assumed valid."""
    require(type(banks) is int and banks > 0, 'bad bank count')
    slots, eligible = {}, []
    for index, mode in enumerate(modes):
        require(type(mode) is int and 0 <= mode <= 3, 'invalid mode')
        if mode in (1, 3):
            number = len(slots) + 1
            require(number < 8*banks, 'monitor overflow before registration')
            slots[index] = divmod(number, 8)
        if mode in (1, 2):
            eligible.append(index)
    return slots, eligible


def replay_election(events):
    """One OR votable with no override, no intervening rerun and a present callback.

    Each event supplies a client, enabled flag and callback outcome (None if skipped).
    An unchanged request can return zero even after callback failure.
    """
    active = set()
    history = []
    for client, enabled, result in events:
        require(isinstance(client, str) and client and type(enabled) is bool, 'bad vote')
        previous = bool(active)
        if enabled:
            active.add(client)
        else:
            active.discard(client)
        called = not history or previous != bool(active)
        if called:
            require(type(result) is int and -4095 <= result <= 0, 'missing callback result')
        else:
            require(result is None, 'unexpected callback')
        history.append(dict(effective=bool(active), callback=called, status=result if called else 0,
                            hardware_verified=False))
    return history


def replay_stop(cancel_completed, abort_completed=None, *, late_irq=None):
    """Inject completion outcomes at 0x3ce0, assuming the normal path back to the error field.

    A late IRQ, if supplied, writes after the initial timeout and before the final load.
    No assertion about interrupt origin, clearing semantics or eventual transfer return.
    """
    require(type(cancel_completed) is bool, 'missing cancel outcome')
    require(abort_completed is None if cancel_completed else type(abort_completed) is bool,
            'unexpected abort outcome')
    history = [-110]
    if late_irq is not None:
        history.extend(replay_irq(late_irq))
    return dict(wait_offsets=[0x500] if cancel_completed else [0x500, 0x4e0],
                stop_status=0 if cancel_completed or abort_completed else 1,
                status_history=history, sampled_error=history[-1], irq_drain_verified=False)


def replay_zone(register, enable):
    """One OF registration after devres allocation, with zero standing for success."""
    require(type(register) is int and -4095 <= register <= 0, 'bad device registration outcome')
    if register:
        require(enable is None, 'enable after registration error')
        return dict(status=register, unregister=False, attached=False)
    require(type(enable) is int and -4095 <= enable <= 0, 'bad zone enable outcome')
    return dict(status=enable, unregister=enable != 0, attached=enable == 0)


def replay_rerun(saved, result, *, alternate=-22, forced=None):
    """One existing votable. None as result means no callback installed."""
    require(type(saved) is int and saved in (0, 1), 'bad stored OR result')
    require(type(alternate) is int and alternate in (-22, 0, 1), 'bad alternate result')
    require(forced is None or (type(forced) is int and forced in (0, 1)), 'bad forced result')
    require(result is None or (type(result) is int and -4095 <= result <= 0), 'bad callback status')
    value = saved if alternate == -22 else alternate
    if forced is not None:
        value = forced
    return dict(dispatched=value if result is not None else None, status=result if result is not None else 0,
                hardware_verified=False)


def replay_reset(before_clear, after_clear):
    """One reset wait. Origin labels are known to the test only, not the completion."""
    for events in (before_clear, after_clear):
        require(isinstance(events, (list, tuple)) and
                all(event in ('transfer', 'abort', 'reset') for event in events), 'bad completion')
    require('reset' not in before_clear, 'current reset before issue')
    first = after_clear[0] if after_clear else None
    return dict(discarded=len(before_clear), awakened=first is not None, injected_origin=first,
                unconsumed=max(0, len(after_clear)-1), reset_verified=False)


def replay_teardown(enable, disable):
    """Registered disabled zone, normal list removal, optional failed mode callbacks."""
    require(type(enable) is int and -4095 <= enable <= 0, 'bad enable status')
    if enable:
        require(disable is None, 'already disabled')
    else:
        require(type(disable) is int and -4095 <= disable <= 0, 'bad disable status')
    # Update is attempted even on callback failure. The mode gate may skip sampling.
    return dict(enable_update_gate=not enable, disable_update_gate=bool(disable),
                unregistered=True, zone_work_cancelled=True, adc_quiescence_verified=False)


def replay_feedback(set_status, suspend, output_read=None):
    """Normal output setter, no debug override. Optional independent invocation of getter 204.

    Inject a returned cache word, without assuming it followed this write. Getter 202
    leaves the caller's byte untouched and cannot populate the input observation.
    """
    require(type(set_status) is int and -4095 <= set_status <= 0 and type(suspend) is bool,
            'invalid suspend request')
    require(output_read is None or (type(output_read) is int and 0 <= output_read <= 0xffffffff),
            'invalid output cache')
    return dict(status=set_status, local_enabled=not suspend, input_sample=None,
                output_sample=None if output_read is None else bool(output_read),
                hardware_verified=False, release_allowed=False)
