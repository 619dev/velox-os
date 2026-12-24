"""Pinned waffle module checks. No module loading or hardware access."""
import re
import struct

if __package__:
    from .charge import check_sequence as seq, command, function_body as body, require
else:
    from charge import check_sequence as seq, command, function_body as body, require


def geni(code):
    seq(body(code, 'geni_i2c_xfer'), 'ldr x19, [x0, #264]', '315c:', 'mov w27, #0x2410 ',
        'str wzr, [x19, #24]', 'add x0, x19, x27', 'CALL26 mutex_lock', '3d38:',
        'CALL26 mutex_unlock', 'CALL26 wait_for_completion_timeout', 'CALL26 mutex_lock',
        '3da0:', 'ldr w8, [x19, #24]', 'cset w2, eq', 'CALL26 i2c_put_dma_safe_msg_buf',
        'ldr w28, [x19, #24]', '5b64:', 'str xzr, [x19, #1312]', 'str wzr, [x19, #24]',
        'CALL26 mutex_unlock')
    seq(body(code, 'geni_i2c_resources_init'), 'ADD_ABS_LO12_NC .text+0x27f8 ',
        'mov x6, x20', 'CALL26 devm_request_threaded_irq')
    irq = body(code, 'geni_i2c_irq')
    seq(irq, '27f8:', 'mov x19, x1')
    require(len(re.findall(r'\bstr w\d+, \[x19, #24\]', irq)) == 8, 'IRQ error stores')
    seq(body(code, 'geni_i2c_prep_desc'), 'ADD_ABS_LO12_NC .text+0x23a8 ', 'mov w9, #0x22c8 ',
        'b 22d8 ', 'ADD_ABS_LO12_NC .text+0x2498 ', 'mov w9, #0x22f8 ',
        'str x8, [x0, #40]', 'add x8, x19, x9', 'str x8, [x0, #56]')
    seq(body(code, 'geni_i2c_gsi_request_channel'), 'ADD_ABS_LO12_NC .text+0x7168 ',
        'str x20, [x19, #8808]', 'str x19, [x19, #8816]', 'str x19, [x19, #8936]',
        'str x19, [x19, #8984]')
    rx = body(code, 'gi2c_gsi_rx_cb')
    tx = body(code, 'gi2c_gsi_tx_cb')
    error = body(code, 'gi2c_gsi_cb_err')
    event = body(code, 'gi2c_ev_cb')
    seq(tx, '23a8:', '<gi2c_gsi_cb_err>')
    seq(rx, '2498:', 'ldr x19, [x0, #32]', 'ldr x8, [x19, #1312]', 'cbz x8, 24d4 ',
        '<gi2c_gsi_cb_err>', 'b 2524 ', 'mov w8, #0xffffffea ', 'str w8, [x19, #24]',
        '2524:', 'add x0, x19, #0x4e0', 'CALL26 complete')
    seq(error, 'ldr x19, [x0, #32]', 'ldr x8, [x19, #1312]', 'tbnz w8, #6, 265c ',
        'tbnz w8, #8, 2674 ', 'tbnz w8, #9, 26cc ', 'mov w8, #0xffffffea ',
        'str w8, [x19, #24]', '<geni_i2c_check_addr_data_nack>', 'mov w8, #0xffffffb9 ',
        'str w8, [x19, #24]', 'mov w8, #0xfffffff0 ', 'str w8, [x19, #24]')
    seq(event, '7168:', 'mov x19, x2', 'tbnz w21, #10, 71b0 ', 'tbnz w21, #12, 71c4 ',
        'tbnz w21, #13, 7218 ', 'ldr x8, [x19, #1312]', 'ldrh w1, [x8, #2]',
        '<geni_i2c_check_addr_data_nack>', 'mov w8, #0xffffffb9 ', 'str w8, [x19, #24]',
        'tbz w21, #13, 7268 ', 'mov w8, #0xfffffff0 ', 'str w8, [x19, #24]',
        'add x0, x19, #0x4e0', 'CALL26 complete')
    require(all('CALL26 mutex_lock' not in fn for fn in (irq, rx, tx, error, event)),
            'callback locking changed')
    return dict(error_offset=24, irq_stores=8, gsi_null_rx=-22, event_12_then_13=[-71, -16],
                clear_before_lock=True, callback_drain_verified=False)


def recovery(code):
    seq(body(code, 'pmic_arb_wait_for_done'), 'mov w25, #0xfffffc18 ', '14a0:', '<readl_relaxed>',
        'tbnz w0, #0, 14ec ', 'CALL26 __const_udelay', 'adds w25, w25, #0x1 ', 'b.cc 14a0 ',
        'mov w0, #0xffffff92 ', '14ec:', 'tbnz w22, #2, 1518 ', 'tbnz w22, #1, 1544 ',
        'tbnz w22, #3, 1574 ', 'mov w0, wzr', 'ret', 'mov w0, #0xffffffff ',
        'mov w0, #0xfffffffb ', 'mov w0, #0xfffffffb ')
    require(body(code, 'qpnpint_irq_mask').count('<pmic_arb_wait_for_done>') == 1, 'mask wait')
    seq(body(code, 'qpnpint_spmi_read'), 'tbnz w0, #31, 2f94 ', '<pmic_arb_wait_for_done>',
        'cbz w0, 2fc4 ', 'CALL26 _raw_spin_unlock_irqrestore', '2f94:', 'CALL26 ___ratelimit',
        'b 2fe8 ', '2fc4:', 'strb w8, [x9]', '2fe8:', 'ret')
    seq(body(code, 'qpnpint_irq_unmask'), 'strh wzr, [sp, #4]', 'mov w1, #0x15 ',
        '<qpnpint_spmi_read>', '293c:', 'ldrb w9, [sp, #4]', 'lsl x8, x21, x20', 'tst x8, x9',
        'b.ne 2a60 ', 'mov w11, #0x14 ', 'strb w8, [sp, #4]', 'strb w8, [sp, #5]',
        'bfxil w22, w11, #0, #8', 'ldrh w10, [sp, #4]', 'str w10, [x8]', '<writel_relaxed>',
        '<pmic_arb_wait_for_done>', 'cbz w21, 2a60 ', 'CALL26 ___ratelimit')
    return dict(poll_limit=1000, mask_wait_sites=1, timeout=-110, unmask_read=21,
                unmask_write_start=20, failed_read_default=0, mask_recovery_verified=False)


def report(code, data):
    seq(body(code, 'oplus_chg_track_driver_init'), '196310:', 'add x8, x19, #0x10, lsl #12',
        'add x27, x8, #0xd60', 'str x23, [x27, #680]', 'ADD_ABS_LO12_NC .text+0x1a1130 ',
        'str x8, [x27, #704]')
    seq(body(code, 'oplus_chg_track_upload_usbin_abnormal'), 'mov w20, #0x1448 ',
        'movk w20, #0x1, lsl #16', 'CALL26 mutex_lock', 'mov w21, #0x778 ',
        'movk w21, #0x1, lsl #16', 'CALL26 kmalloc_trace', 'str x0, [x19, x21]',
        'mov x8, #0x7 ', 'movk x8, #0x64, lsl #32', '<oplus_chg_track_obtain_power_info>',
        'CALL26 queue_delayed_work_on', '1a6420:', 'adrp x8,', 'b.lt 1a645c ',
        '1a6454:', 'add x0, x19, x20', 'CALL26 mutex_unlock', '1a645c:', 'ret')
    seq(body(code, 'oplus_chg_track_usbin_abnormal_trigger_work'), '1a1130:',
        'sub x20, x0, #0x890', 'mov x19, x0', 'ldr x0, [x20]', 'cbz x0, 1a1160 ',
        '<oplus_chg_track_upload_trigger_data>', 'CALL26 kfree', 'str xzr, [x20]',
        'add x0, x19, #0x440', 'CALL26 mutex_unlock')
    seq(body(code, 'oplus_chg_track_upload_trigger_data'), 'CALL26 memcpy',
        'ldp w23, w22, [x19]', 'CALL26 strnlen', 'cbz x0, 19f110 ', 'cmp w23, #0x4',
        'b.gt 19f138 ', '19f138:', 'cmp w23, #0x6', 'b.gt 19f180 ', '19f180:',
        'cmp w23, #0x9', 'cmp w23, #0x7', 'sub w8, w22, #0x53 ', 'cmp w8, #0x12',
        'b.cs 19f1cc ', 'b 19f1e4 ', '19f1e4:', 'CALL26 mutex_lock', 'CALL26 mutex_lock',
        'ldr w8, [x19]', 'str w8, [x21, #192]', 'ldr w8, [x19, #4]', 'str w8, [x21, #196]',
        'ldr w19, [x21, #196]', 'ldr w1, [x21, #192]', 'mov w8, #0x38d8',
        'add x0, x21, x8', 'mov w2, w19', '<chg_exception_report>', 'CALL26 mutex_unlock', 'str wzr, [x21, #2056]',
        'CALL26 __wake_up', 'add x0, x21, #0x808', 'mov w1, #0x2ee ',
        'CALL26 wait_for_completion_timeout', 'cbz w0, 19f2e0 ', '19f2e0:',
        'tbz w8, #0, 19f2f0 ', 'CALL26 cancel_delayed_work_sync')
    seq(body(code, 'chg_exception_report'), 'sub w22, w1, #0x1', 'cmp w22, #0x8',
        'ADD_ABS_LO12_NC .rodata+0xe264 ', 'ldr w9, [x9, w22, uxtw #2]', 'add w20, w9, w2',
        'cmp w20, #0x41', 'b.cc 1a8974 ', 'ADD_ABS_LO12_NC .rodata+0xe21c ',
        'mov w9, #0x1 ', 'add x8, x8, w22, uxtw #3', 'lsl w9, w9, w20',
        'ldrsw x8, [x8, #4]', 'sxtw x9, w9', 'ldr x8, [x0, x8, lsl #3]', 'tst x8, x9',
        'b.eq 1a8bf4 ', 'CALL26 sched_clock', 'CALL26 olc_raise_exception')
    # Type 7 indexes the seventh signed adjustment and the seventh mapping pair.
    adjustment, = struct.unpack_from('<i', data, 0xe264 + 6*4)
    kind, slot = struct.unpack_from('<ii', data, 0xe21c + 6*8)
    require((adjustment, kind, slot) == (-83, 7, 6), 'OLC type 7 mapping')
    return dict(trigger=[7, 100], payload_offset=0x10778, mutex_offset=0x11448,
                wait_ticks=750, olc_mask_offset=0x38d8 + slot*8, olc_bit=100 + adjustment,
                olc_call_site=True, olc_delivery_verified=False,
                mutex_ownership_verified=False)


def branches(data, target):
    """Same-section AArch64 B and BL, including negative displacements."""
    for i, (word,) in enumerate(struct.iter_unpack('<I', data)):
        if word & 0x7c000000 == 0x14000000:
            delta = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
            if (i + delta) * 4 == target:
                yield i * 4


def wired(path, code):
    name = 'oplus_wired_output_is_enable'
    seq(body(code, name), '15e4b4:')
    sections = command('readelf', '-WS', str(path))
    match = re.search(r'\]\s+\.text\s+PROGBITS\s+0+\s+(\w+)\s+(\w+)', sections)
    require(match, 'charger text section')
    start, size = (int(x, 16) for x in match.groups())
    data = path.read_bytes()[start:start+size]
    require(len(data) == size > 0x15e4b4 and not list(branches(data, 0x15e4b4)), 'wired direct callers')
    refs = []
    section = None
    for line in command('readelf', '-Wr', str(path)).splitlines():
        if line.startswith('Relocation section'):
            section = line.split("'")[1]
        elif re.search(r'\b' + name + r'\b|\.text\s+\+\s+0*15e4b4\b', line):
            refs.append((section, line.split()[2]))
    require(refs == [('.rela.init.eh_frame', 'R_AARCH64_PREL32')], 'wired references ' + str(refs[:4]))
    return dict(text_direct_branches=0, unwind_refs=1, indirect_call_excluded=False)


def replay_gsi(initial, events):
    """Injected stores only. Event masks cover bits 12 and 13 in event class 0."""
    history = [initial]
    for event in events:
        if event == 'clear':
            history.append(0)
        elif event == 'null_rx':
            history.append(-22)
        else:
            require(type(event) is int and not event & ~0x3000, 'unsupported GSI event')
            if event & 0x1000:
                history.append(-71)
            if event & 0x2000:
                history.append(-16)
    return history


def replay_wait(samples):
    """Status reads for one submitted SPMI command, after address resolution."""
    for i, word in enumerate(samples, 1):
        if word & 1:
            if word & 4:
                return -1
            return -5 if word & 10 else 0
        if i == 1000:
            return -110
    raise ValueError('incomplete poll trace')


def unmask_pair(bit, read):
    """None injects a failed read that left the two-byte scratch buffer zero."""
    require(type(bit) is int and 0 <= bit < 8, 'IRQ bit')
    mask = 1 << bit
    if read is not None and read & mask:
        return None
    return (0x14, bytes([mask, mask]))


def replay_type7(code, payload, *, worker_ran, timed_out, cancel_flag):
    """Assume allocation succeeded. A queue request alone does not imply execution."""
    accepted = worker_ran and bool(payload.split(b'\0', 1)[0]) and 83 <= code <= 100
    return dict(wait_ticks=750 if accepted else None, cancel=accepted and timed_out and cancel_flag,
                delivered_verified=False)
