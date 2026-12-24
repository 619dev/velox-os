"""OnePlus 12 callback registration, IRQ resend and subscriber lifetime evidence."""
import re

if __package__:
    from .charge import function_body as body, check_sequence as seq, require
else:
    from charge import function_body as body, check_sequence as seq, require


def event31(gpi, geni):
    seq(body(geni, 'geni_i2c_gsi_request_channel'), 'mov w9, #0x13e8 ', 'add x21, x19, x9',
        'ldr x0, [x21]', 'mov w8, #0x2260 ', 'ADD_ABS_LO12_NC .text+0x7168 ',
        'mov w9, #0x1 ', 'add x8, x19, x8', 'str x20, [x19, #8808]', 'str x19, [x19, #8816]',
        'str w9, [x19, #8800]', 'str x8, [x0, #104]', 'ldr x0, [x19, #5096]',
        'ldr x8, [x8, #304]', 'cbz x8, 6fa4 ', 'blr x8', 'cbnz w0, 6fac ',
        'mov w8, #0x2278 ', 'ldr x10, [x19, #5104]', 'mov w9, #0x1 ', 'add x8, x19, x8',
        'str x19, [x19, #8840]', 'str x20, [x19, #8832]', 'str w9, [x19, #8824]',
        'str x8, [x10, #104]', 'ldr x0, [x19, #5104]', 'ldr x8, [x8, #304]',
        'cbz x8, 700c ', 'blr x8', 'cbnz w0, 7014 ')
    seq(body(gpi, 'gpi_probe'), 'ADD_ABS_LO12_NC .text+0x5660 ', 'stp x9, x8, [x19, #304]',
        'CALL26 dma_async_device_register')
    seq(body(gpi, 'gpi_config'), '5660:', 'ldr x21, [x0, #104]', 'mov x20, x0',
        'cbz x21, 5734 ', 'ldr w4, [x21]', 'cmp w4, #0x1', 'b.eq 5808 ', '5808:',
        'cbz x0, 583c ', '583c:', 'ldr x8, [x21, #8]', 'str x8, [x20, #368]',
        'ldr x8, [x21, #16]', 'str w9, [x20, #292]', 'str x8, [x20, #376]')
    seq(body(gpi, 'gpi_process_events'), '7734:', 'umaddl x0, w21, w20, x24',
        'add x1, sp, #0x28', 'stp xzr, xzr, [sp, #40]', 'ldr w8, [x22]', 'str x8, [sp, #48]',
        'ldp x9, x2, [x0, #368]', 'blr x9', 'ldrb w21, [x22, #15]', 'ldrb w19, [x22, #14]',
        'cmp w21, #0x2', 'b.cs 84b0 ', 'cmp w19, #0x31', 'b.eq 7734 ')
    seq(body(geni, 'geni_i2c_xfer'), '378c:', 'str wzr, [x19, #1248]',
        'adds x8, x26, x21', 'str x8, [x19, #1312]')
    seq(body(geni, 'gi2c_ev_cb'), '7168:', 'mov x19, x2', 'ldr w4, [x1]', 'ldr x21, [x1, #8]',
        'orr w8, w4, #0x2', 'cmp w8, #0x2', 'b.ne 7278 ', 'tbnz w21, #10, 71b0 ',
        'tbnz w21, #12, 71c4 ', 'tbnz w21, #13, 7218 ', 'b 7268 ', '71b0:', 'ldr x8, [x19, #1312]',
        'ldrh w1, [x8, #2]', 'bl 2748 <geni_i2c_check_addr_data_nack>', '7268:',
        'add x0, x19, #0x4e0', 'CALL26 complete')
    seq(body(gpi, 'gpi_free_chan_resources'), '537c:', 'ldr w20, [x19, #944]',
        'CALL26 _raw_write_lock_irq', 'mov w8, #0x4 ', 'str w8, [x19, #944]',
        'CALL26 _raw_write_unlock_irq', 'add x0, x19, #0x3d0', 'CALL26 tasklet_kill',
        'cmp w20, #0x3', 'b.ne 53f4 ', 'CALL26 dma_free_attrs', '<gpi_disable_interrupts>')
    require(len(re.findall(r'R_AARCH64_CALL26\s+tasklet_kill\b', gpi)) == 1 and
            'tasklet_kill' not in body(gpi, 'gpi_terminate_all'), 'review GPI tasklet shutdown')
    return dict(release_tasklet_offset=0x3d0, terminate_kills_tasklet=False, channels=['tx', 'rx'], config_slot=304, callback_slot=368, context_slot=376,
                callback='gi2c_ev_cb', event_class=0, completion_offset=0x4e0,
                current_message_offset=1312, nack_uses_current_message=True, generation_verified=False)


def tasklet(irq):
    seq(irq, '13e390:', '13e398:', 'adrp x10, 0x222f000', 'add x10, x10, #0x4c8',
        'stset x8, [x9]', '13e3c0:', 'adrp x8, 0x20a8000', 'add x8, x8, #0x850',
        'bl 0xb3a8c', '13e434:', 'adrp x19, 0x222f000', 'add x19, x19, #0x4c8',
        '13e460:', 'ldr w20, [x21, #1568]', 'bl 0x6bd884', 'cmp x0, x20', 'b.eq 0x13e500',
        'bl 0x6bd884', 'lsr w9, w0, #6', 'lsl x8, x22, x0', 'b 0x13e4d4',
        'stclr x8, [x9]', 'bl 0x138278', 'cbz x0, 0x13e460', '13e4a0:',
        'ldr x8, [x0, #112]', 'blr x8', 'b 0x13e460', '13e4d4:', 'ldxr x10, [x9]',
        'bic x10, x10, x8', 'stxr w11, x10, [x9]', 'cbnz w11, 0x13e4dc',
        'bl 0x138278', 'cbnz x0, 0x13e4a0', 'b 0x13e460')
    return dict(callback=0x13e434, bitmap=0x222f4c8, handler_offset=112,
                clear_before_lookup=True, empty_after_teardown_verified=False)


def teardown(code):
    seq(body(code, 'oplus_chg_track_driver_init'), 'ADD_ABS_LO12_NC .text+0x1a2334 ',
        'mov x1, x19', 'CALL26 kthread_create_on_node', 'b.cc 198488 ', '198488:',
        'mov x21, x0', 'CALL26 wake_up_process', 'str x21, [x19, #16]')
    seq(body(code, 'oplus_chg_track_thread'), '1a2334:', 'mov x19, x0',
        'CALL26 kthread_should_stop', 'add x2, x19, #0x850', 'CALL26 queue_delayed_work_on',
        'add x0, x19, #0x60', 'CALL26 mutex_unlock', 'CALL26 kthread_should_stop',
        'tbnz w0, #0, 1a2370 ', 'add x0, x19, #0x30', 'CALL26 mutex_lock',
        'ldrb w8, [x19, #40]', 'add x0, x19, #0x828',
        'CALL26 prepare_to_wait_event', 'ldrb w8, [x19, #40]', 'tbnz w8, #0, 1a2484 ',
        '1a2460:', 'cbnz x0, 1a2874 ', 'CALL26 schedule', 'CALL26 prepare_to_wait_event',
        'ldrb w8, [x19, #40]', 'cmp w8, #0x1', 'b.ne 1a2460 ', '1a2484:',
        'CALL26 finish_wait', '1a2490:', 'CALL26 mutex_unlock', 'ldrb w8, [x19, #40]',
        'add x0, x19, #0x60', 'CALL26 mutex_lock', 'strb wzr, [x19, #40]', '1a2874:', 'mov x21, x0', 'CALL26 mutex_unlock',
        'mov x0, x21', 'cbz w0, 1a2498 ', 'b 1a2374 ')
    wait = body(code, 'oplus_chg_track_thread').split('1a2454:')[1].split('1a2484:')[0]
    require('kthread_should_stop' not in wait, 'review inner stop predicate')
    stops = [('oplus_comm_driver_probe', 4088), ('oplus_comm_driver_remove', 4088),
             ('oplus_chg_reverse_remove', 2080)]
    require(len(re.findall(r'R_AARCH64_CALL26\s+kthread_stop\b', code)) == len(stops),
            'review changed thread stops')
    for name, offset in stops:
        seq(body(code, name), f'ldr x0, [x19, #{offset}]', 'CALL26 kthread_stop')
    seq(body(code, 'oplus_chg_track_driver_exit'), '<oplus_chg_unreg_mutual_notifier>',
        'ldr x0, [x20, #24]', '<oplus_mms_unsubscribe>', 'mov x1, x20', 'CALL26 devm_kfree')
    seq(body(code, 'oplus_chg_unreg_mutual_notifier'), 'CALL26 mutex_unlock',
        'CALL26 atomic_notifier_chain_unregister')
    seq(body(code, 'oplus_mms_subscribe'), 'mov x23, x2', 'str x23, [x20, #192]',
        'stp x21, x23, [x20, #144]')
    seq(body(code, 'oplus_mms_msg_work'), 'CALL26 __rcu_read_lock', 'CALL26 __rcu_read_unlock',
        '<oplus_mms_notify_caller>')
    seq(body(code, 'oplus_mms_notify_caller'), 'CALL26 __rcu_read_lock', 'ldr x8, [x26, #48]',
        'add x22, x26, #0x20', 'add x22, x26, #0x10', 'CALL26 __rcu_read_unlock',
        'ldr x8, [x20, #16]', 'sub x0, x20, #0xb0', 'blr x8', 'ldr x8, [x20, #32]',
        'sub x0, x20, #0xa0', 'blr x8')
    seq(body(code, 'oplus_mms_unsubscribe'), 'add x0, x19, #0x90', 'CALL26 _raw_spin_unlock',
        'CALL26 synchronize_rcu', 'mov x0, x19', 'CALL26 kfree')
    return dict(thread_offset=16, other_stop_sites=len(stops), notifier_unregister=True,
                dispatch_after_rcu_unlock=True, subscriber_drain_verified=False,
                wait_mutex=48, processing_mutex=96, queue_before_stop=True, wait_flag_offset=40, wait_error_unlock=True, inner_stop_check=False,
                track_thread_stopped=False)


def replay_event31(entry, configured):
    """Model only the 16-byte 0x31 entry and the common callback arguments."""
    require(type(entry) is bytes and len(entry) == 16 and entry[14] == 0x31, 'event format')
    channel = entry[15]
    require(channel < 2, 'unknown channel')
    if configured[channel] is not True:
        return None
    return dict(channel=('tx', 'rx')[channel], event_class=0,
                flags=int.from_bytes(entry[:4], 'little'), completion_offset=0x4e0,
                generation_verified=False)


def replay_tasklet(pending, *, arrivals, descriptors):
    """Each arrival set is injected between bit clear and descriptor lookup.

    Input is a bounded sequence, with no claim about runtime IRQ ordering.
    """
    bits = set(pending)
    seen, dispatched = [], []
    for batch in arrivals:
        require(bits, 'no clear before arrival')
        current = min(bits)
        bits.remove(current)
        bits.update(batch)
        seen.append(current)
        if current in descriptors:
            dispatched.append(current)
    return dict(cleared=seen, dispatched=dispatched, remaining=sorted(bits))
