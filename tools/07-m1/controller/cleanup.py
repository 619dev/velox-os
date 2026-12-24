"""Pinned offline checks for completion reuse, removal and charger feedback."""
if __package__:
    from .charge import check_sequence, function_body, require
    from .protection import diagnostics
else:
    from charge import check_sequence, function_body, require
    from protection import diagnostics


def dma(kernel, code):
    check_sequence(kernel, '7d8efc:', 'mov w9, #0x7 ', 'add x8, x8, #0xc4c', 'str w9, [x8]',
                   '7d8f50:', 'mov w10, #0x7 ', 'add x9, x9, #0xc4c', 'str w10, [x9]',
                   '7d90a8:', 'mov w10, #0x7 ', 'add x9, x9, #0xd4c', 'str w10, [x9]',
                   '7d90fc:', 'mov w10, #0x7 ', 'add x9, x9, #0xd4c', 'str w10, [x9]',
                   '7d9250:', 'mov w3, #0x1 ', 'bl 0x1654a8',
                   '7d9288:', 'mov w3, #0x2 ', 'bl 0x1654a8')
    check_sequence(function_body(code, 'geni_i2c_irq'), 'add x0, x8, #0x258', '<readl_relaxed>',
                   'mov w24, w0', 'mov w27, w23', 'mov w8, #0x3438 ', 'tst x27, x8',
                   'b.ne 2ab8 ', 'mov w8, #0x340 ', 'and w8, w22, w8', 'cbnz w8, 2ab8 ',
                   '2ee4:', 'cbz w24, 2fcc ', 'orr w8, w21, w22', 'tbz w8, #0, 2f24 ',
                   '2f1c:', 'mov w8, #0x1 ', 'strb w8, [x25, #812]', '2f24:',
                   'add x0, x19, #0x4e0', 'CALL26 complete', '2fcc:', 'tbnz w23, #0, 2f1c ')
    check_sequence(function_body(code, 'geni_i2c_xfer'), 'CALL26 geni_se_tx_dma_prep',
                   'CALL26 geni_se_rx_dma_prep', '3d44:', 'CALL26 wait_for_completion_timeout',
                   '3d48:', 'add x0, x19, x27', 'CALL26 mutex_lock', 'cmp w8, #0x1',
                   'b.ne 3d68 ', '3d68:', 'cbz x1, 3d84 ', 'CALL26 geni_se_rx_dma_unprep',
                   '3d84:', 'cbz x1, 3da0 ', 'CALL26 geni_se_tx_dma_unprep', '3da0:',
                   'ldr w8, [x19, #24]', 'cmp w8, #0x0', 'cset w2, eq',
                   'CALL26 i2c_put_dma_safe_msg_buf', 'ldr w28, [x19, #24]')
    return dict(init_mask=7, status_selector=0x258, combined_completion_bit=0,
                reset_only_irq_verified=False, idle_before_unprep_verified=False)


def removal(code):
    check_sequence(function_body(code, 'adc5_gen3_probe'), 'CALL26 request_threaded_irq',
                   'CALL26 thermal_minidump_register', 'cbz w8, 1950 ', 'str x8, [x19, #168]',
                   'ADD_ABS_LO12_NC .text+0x20a0 ', 'str x8, [x19, #192]', 'CALL26 __devm_iio_device_register')
    check_sequence(function_body(code, 'adc5_gen3_isr'), 'add w1, w8, #0x48',
                   'CALL26 regmap_bulk_read', 'orr w8, w9, w8', 'cbz w8, 1eb4 ',
                   'add x2, x19, #0xa8', 'CALL26 queue_work_on')
    check_sequence(function_body(code, 'tm_handler_work'), '20a0:', 'CALL26 thermal_zone_device_update',
                   'CALL26 mutex_lock', 'CALL26 mutex_unlock', 'CALL26 queue_work_on')
    remove = function_body(code, 'adc5_gen3_remove')
    check_sequence(remove, 'cbz w8, 1bb4 ', 'add x0, x19, #0xa8', 'CALL26 cancel_work_sync',
                   '1bb4:', 'ldr w8, [x19, #28]', 'mov x1, x19', 'CALL26 free_irq', 'b.cc 1bc4 ',
                   'CALL26 mutex_lock', 'mov w21, #0xd8 ', 'str wzr, [x8, #80]',
                   'ldr x0, [x9, #136]', 'cbz x0, 1c04 ', 'CALL26 destroy_workqueue',
                   'mov w22, wzr', 'mov w24, #0x1 ', '1c5c:', 'cmp w22, w8, lsl #3',
                   'asr w21, w8, #3', '<adc5_gen3_poll_wait_hs>', '1c88:', 'umull x8, w21, w23',
                   'strb wzr, [sp, #4]', 'add w1, w8, #0x51', 'CALL26 regmap_bulk_write',
                   'tbnz w0, #31, 1d20 ', '1cb0:', 'orr w8, w8, #0x80', 'strb w8, [sp, #4]',
                   'add w1, w8, #0x50', 'CALL26 regmap_bulk_write', 'tbnz w0, #31, 1d38 ',
                   '1ce0:', 'strb w24, [sp, #4]', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_write',
                   'tbz w0, #31, 1c5c ', 'b 1c5c ', '1d20:', 'b 1cb0 ', '1d38:', 'b 1ce0 ',
                   'CALL26 mutex_unlock', 'CALL26 __list_del_entry_valid',
                   'CALL26 thermal_minidump_unregister', 'mov w0, wzr', 'ret')
    require(remove.count('CALL26 cancel_work_sync') == 1, 'review ADC work drainage')
    return dict(shared_work=168, cancel_before_free_irq=True, slots_per_bank=8,
                writes_per_slot=[0x51, 0x50, 0xe5], removal_is_read_only=False, requeue_excluded=False)


def abnormal(path, code):
    diagnostics(path, {0x9a19e: 'error', 0x273: 'PD_PDO_ICL_VOTER'})
    check_sequence(function_body(code, 'battery_chg_probe'), 'str x23, [x19, #2592]',
                   'ADD_ABS_LO12_NC .text+0x1bb030 ', 'str x8, [x19, #2616]',
                   'str x23, [x19, #4680]', 'ADD_ABS_LO12_NC .text+0x1bcb34 ', 'str x9, [x19, #4704]')
    check_sequence(function_body(code, 'oplus_chg_8350_input_present'), 'cmp w9, w0',
                   'b.eq 1c97b8 ', 'strb w0, [x8]', 'tbz w0, #0, 1c985c ', '1c985c:',
                   'ldr w8, [x20, #10416]', 'cbz w8, 1c988c ', 'mov w19, #0x1248 ',
                   'CALL26 work_busy', 'cbnz w0, 1c988c ', 'add x2, x20, x19',
                   'mov w3, #0x7d ', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_check_abnormal_usbin_status_work'),
                   '1bcb34:', 'ldr w8, [x0, #5736]', 'cbz w8, 1bcc50 ', 'strb wzr, [sp, #4]',
                   '<oplus_chg_8350_input_present>', '1bcb78:', 'ldrb w3, [sp, #4]',
                   'tbnz w3, #0, 1bcc2c ', 'ldr w8, [x19, #5736]', 'cbz w8, 1bcc2c ',
                   'ldr w8, [x19, #272]', 'add w3, w8, #0x1 ', 'str w3, [x19, #272]',
                   'cmp w3, #0xa', 'b.lt 1bcd64 ', 'ADD_ABS_LO12_NC .rodata.str1.1+0x9a19e ',
                   'CALL26 oplus_mms_get_by_name', 'mov w2, #0x22 ', 'mov w3, #0x1 ',
                   'CALL26 oplus_mms_alloc_int_msg', 'CALL26 oplus_mms_publish_msg',
                   '1bcc68:', 'str wzr, [x19, #272]', '1bcd14:', 'sub x2, x19, #0x828',
                   'mov x3, xzr', 'CALL26 queue_delayed_work_on', 'str wzr, [x19, #272]',
                   '1bcd64:', 'mov x2, x19', 'mov w3, #0x7d ', 'CALL26 queue_delayed_work_on')
    check_sequence(function_body(code, 'oplus_plugin_irq_work'), '1bb030:', '<battery_chg_write>',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x273 ', 'mov w0, wzr', '<oplus_chg_suspend_charger>',
                   'mov w1, #0x2 ', 'CALL26 oplus_chg_ic_virq_trigger')
    return dict(check_delay_ticks=125, threshold=10, error_item=34, check_status_consumed=False,
                next_work='oplus_plugin_irq_work', load_permitted=False)


def replay_dma(selector, master, tx, rx, *, pending=False):
    """Normal IRQ tail only, after earlier error checks and before clearing the shared flag."""
    require(all(type(x) is int and 0 <= x <= 0xffffffff for x in (selector, master, tx, rx))
            and type(pending) is bool, 'invalid status')
    bits = (tx | rx) if selector else master
    return dict(signal=pending or bool(bits & 1), reset_verified=False)


def replay_remove(irq_phase, failed_writes=()):
    """Two banks. Model an accepted system queue submission with no subsequent execution."""
    require(irq_phase in ('before_cancel', 'after_cancel', 'after_free'), 'unknown IRQ phase')
    attempts = [(bank, slot, register) for bank in range(2) for slot in range(8)
                for register in (0x51, 0x50, 0xe5)]
    require(all(event in attempts for event in failed_writes), 'invalid write location')
    return dict(attempts=attempts, errors=len(failed_writes), status=0,
                possible_pending=irq_phase == 'after_cancel', read_only=False)


def replay_presence(count, enabled, status, output):
    """One worker invocation with a stable guard and the normal message allocation path.

    None means the zero-initialized output was left untouched on error.
    """
    require(type(count) is int and 0 <= count < 10 and type(enabled) is bool, 'invalid worker state')
    if not enabled:
        require(status is None and output is None, 'query with guard off')
    else:
        require(type(status) is int and -4095 <= status <= 0, 'missing query status')
        require((status == 0 and type(output) is bool) or (status < 0 and output is None),
                'invalid presence output')
    misses = count+1 if enabled and not output else 0
    return dict(count=misses % 10, retry_ticks=125 if 0 < misses < 10 else None,
                attempt_error_message=misses == 10, attempt_plugin_work=misses == 10,
                query_failed=enabled and status < 0, physical_absence_verified=False)


def replay_output(suspend, previous, event, reply=None):
    """One synthetic property-24 read, with a zero-return skip or a successful completion.

    The normal setter's bit is shown for comparison only. The firmware may encode
    the response differently. No sample establishes physical state or request identity.
    """
    def word(value):
        return type(value) is int and 0 <= value <= 0xffffffff

    require(type(suspend) is bool and word(previous), 'invalid output state')
    require(event in ('skip', 'ack', 'string', 'other_property', 'property24', 'timeout'), 'unknown event')
    require(word(reply) if event == 'property24' else reply is None, 'unexpected cache word')
    cached = reply if event == 'property24' else previous
    return dict(set_bit=int(not suspend), get_status=-110 if event == 'timeout' else 0,
                returned_bit=None if event == 'timeout' else bool(cached),
                updated=event == 'property24', fresh_verified=False, cutoff_verified=False)
