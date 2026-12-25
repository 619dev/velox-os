"""OnePlus 12 callback registration, IRQ resend and subscriber lifetime evidence."""
import re
import struct

if __package__:
    from .charge import function_body as body, check_sequence as seq, require
else:
    from charge import function_body as body, check_sequence as seq, require


def reset_masks(gpi):
    seq(body(gpi, 'gpi_config'), 'mov w8, #0x2 ', 'str w8, [x19, #944]',
        'CALL26 _raw_write_unlock_irq', 'mov w1, wzr', 'mov w2, wzr', '<gpi_config_interrupts>',
        'cbz w0, 5b40 ', '<gpi_alloc_ev_chan>')
    seq(body(gpi, 'gpi_alloc_ev_chan'), '9824:', 'mov w8, #0x3 ', 'str w8, [x19, #944]')
    seq(body(gpi, 'gpi_config_interrupts'), 'mov w22, #0x3088 ', 'mov w9, #0x7f ',
        'movk w22, #0x2, lsl #16', 'mov w20, w2', 'mov w21, w1', 'mov w10, #0x4f ',
        'ldrb w8, [x0, #940]', 'CALL26 request_threaded_irq', '86bc:', 'cbz w21, 8700 ',
        'ldr w8, [x19, #1052]', 'tst w20, #0x1', 'mov w9, #0x8 ', 'add w22, w22, w10, lsl #14',
        'and w8, w8, #0xfffffff7', 'csel w9, w9, wzr, ne', 'orr w20, w8, w9',
        'str w20, [x19, #1052]', '<readl_relaxed>', 'bfxil w0, w20, #0, #7', '<writel_relaxed>',
        '8700:', 'cbz w22, 8750 ', '<readl_relaxed>', 'bic w9, w0, w24', '<writel_relaxed>',
        '8750:', 'mov w8, #0x4f ', 'str w8, [x19, #1052]')
    for name in ('gpi_terminate_all', 'gpi_reset_chan', 'gpi_alloc_chan', 'gpi_start_chan'):
        path = body(gpi, name)
        require(not any(token in path for token in ('<gpi_config_interrupts>', '<gpi_disable_interrupts>',
                '#944]', '#1052]', 'CALL26 disable_irq', 'CALL26 synchronize_irq')), 'review reset masking')
    return dict(config_state=2, allocated_state=3, initial_shadow=0x4f, mask_bits=7,
                event_bit=3, reset_mask_verified=False)


def scheduling(gpi):
    # of_phandle_args.args[4] supplies both the requested index and the mode bit.
    seq(body(gpi, 'gpi_of_dma_xlate'), 'ldr w3, [x0, #8]', 'cmp w3, #0x4', 'b.gt 70e8 ',
        '70e8:', 'ldr w19, [x0, #12]', '7130:', 'mov x20, x0', 'ldr w8, [x20, #28]',
        'mov x9, x20', 'ubfx w10, w8, #1, #4', 'mov w11, #0x188 ',
        'umaddl x22, w19, w11, x10', '7244:', 'ldr w9, [x9, #28]', 'and w6, w9, #0x1',
        'str w6, [x22, #280]')
    seq(body(gpi, 'gpi_config'), 'ldr w8, [x19, #300]', 'cmp w8, #0x1', 'b.ne 5950 ',
        'ldr w8, [x19, #692]', 'cmp w8, #0x1', 'b.ne 5950 ', 'ldr w8, [x19, #280]',
        'ldr w9, [x19, #672]', 'cmp w8, w9', 'csel w8, w8, w9, cc', 'str w8, [x19, #800]')
    terminate = body(gpi, 'gpi_terminate_all')
    seq(terminate, 'mov w20, #0x4 ', 'add x28, x8, #0x108', 'sub x23, x28, #0x100',
        'CALL26 _raw_write_lock_irq', 'str w20, [x28, #36]', 'CALL26 _raw_write_unlock_irq',
        'mov w2, #0x2 ', '<gpi_send_cmd>')
    require(not re.search(r'str w\w+, \[x19, #944\]', terminate), 'review controller state change')
    seq(body(gpi, 'gpi_ev_tasklet'), 'CALL26 _raw_read_lock_bh', 'ldr w8, [x19, #944]',
        'cmp w8, #0x1', 'b.ls 4e54 ', '<gpi_process_events>', 'mov w1, #0x1 ', 'mov w2, #0x1 ',
        '<gpi_config_interrupts>', 'CALL26 _raw_read_unlock_bh', '4e54:', 'CALL26 _raw_read_unlock_bh')
    return dict(reset_masks=reset_masks(gpi), mode_offset=800, channel_offsets=[280, 672], controller_state_offset=944,
                channel_stop_state=4, dispatch_min_state=2, direct_when_zero=True,
                post_reset_delivery_verified=False)


def reset_command(gpi, data):
    require(struct.unpack_from('<4I', data, 0x660+3*16) == (3, 9, 1, 250), 'GPI reset table')
    seq(body(gpi, 'gpi_reset_chan'), 'mov w22, w1', 'mov w2, w22', '<gpi_send_cmd>')
    send = body(gpi, 'gpi_send_cmd')
    seq(send, 'mov w22, w2', 'mov x21, x1', 'cmp w2, #0x9', 'ldr w23, [x21, #256]',
        'str w22, [x19, #1048]', 'add x9, x21, #0x150', 'add x10, x19, #0x360',
        'cmp w22, #0xa', 'ldr w8, [x8, #4]', 'csel x9, x9, x10, cc', 'ldr x1, [x9]',
        'orr w0, w23, w8, lsl #24', '<writel_relaxed>', 'CALL26 wait_for_completion_timeout')
    require(send.count('<writel_relaxed>') == 1 and 'blr ' not in send and
            '<gpi_config_interrupts>' not in send, 'review GPI command side effects')
    seq(body(gpi, 'gpi_probe'), 'mov w27, wzr', 'mov w10, #0x2100 ', 'movk w10, #0x2, lsl #16',
        'add w25, w27, w10', 'add w9, w25, #0xf08', 'sxtw x25, w9', 'ldr x8, [x19, #408]',
        'add x8, x8, x25', 'str x8, [x26, #344]', 'add x8, x8, x25', 'str x8, [x26, #736]',
        'add w27, w27, #0x4, lsl #12')
    seq(body(gpi, 'writel_relaxed'), 'mov x19, x1', 'mov w21, w0', 'CALL26 log_write_mmio',
        'str w21, [x19]', 'CALL26 log_post_write_mmio')
    return dict(opcode=9, offset=0x23008, stride=0x4000, indirect_mask_verified=False)


def stop_command(gpi, data):
    require(struct.unpack_from('<4I', data, 0x660+2*16) == (2, 2, 3, 250), 'GPI stop table')
    seq(body(gpi, 'gpi_free_chan_resources'), 'mov w2, #0x2 ', '<gpi_send_cmd>', 'cbz w0, 5124 ',
        'cbz x8, 5124 ', '5124:', 'mov w2, #0x3 ', '<gpi_send_cmd>', 'cbz w0, 5178 ',
        '5178:', 'mov w1, #0x4 ', '<gpi_reset_chan>', '5184:', 'CALL26 dma_free_attrs')
    seq(body(gpi, 'gpi_send_cmd'), 'mov w22, w2', 'ldr w23, [x21, #256]',
        'ADD_ABS_LO12_NC .rodata+0x660 ', 'str wzr, [x19, #1016]', 'add x8, x24, w22, uxtw #4',
        'str w22, [x19, #1048]', 'ldr w8, [x8, #4]', 'orr w0, w23, w8, lsl #24',
        '<writel_relaxed>', 'add x0, x19, #0x3f8', 'mov w1, #0x3f ', 'CALL26 wait_for_completion_timeout',
        'cbz x0, 284c ', 'sub w8, w22, #0x5', 'cmp w8, #0x3', 'b.cc 28c4 ',
        'ldr w8, [x8, #8]', 'b.hi 28b8 ', 'ldr w9, [x21, #288]', 'cmp w9, w8',
        'b.eq 28c4 ', 'b 2934 ', '284c:', '<readl_relaxed>', 'cbz x0, 2934 ',
        '28c4:', 'mov w0, wzr', '2934:', 'mov w0, #0xfffffffb ')
    irq = body(gpi, 'gpi_handle_irq')
    seq(irq, '8d30:', 'add x0, x19, #0x3f8', 'CALL26 complete_all')
    for bit, reg, state in [(0, 304, 296), (1, 696, 688)]:
        seq(irq, f'tbz w25, #{bit},', f'ldr x0, [x19, #{reg}]', '<readl_relaxed>',
            'ldr w8, [x19, #1048]', 'cmp w8, #0x4', 'ubfx w8, w0, #20, #4',
            'add x0, x19, #0x3f8', f'str w8, [x19, #{state}]', 'CALL26 complete_all')
    # Terminate can consume a stop error and still report success after a restart.
    seq(body(gpi, 'gpi_terminate_all'), '2fb8:', 'subs w24, w24, #0x1', 'b.eq 3068 ',
        'mov w2, #0x2 ', '<gpi_send_cmd>', 'cbz w0, 2fb8 ', 'cbz x8, 2fb8 ',
        'CALL26 ipc_log_string', 'b 2fb8 ', '3068:', 'mov w1, #0x3 ', '<gpi_reset_chan>',
        'cbnz w0, 3128 ', '<gpi_alloc_chan>', 'cbnz w0, 3184 ', '<gpi_start_chan>',
        'cbnz w0, 31c4 ', 'mov w20, wzr', '30f8:', 'CALL26 mutex_unlock', 'mov w0, w20',
        '3128:', 'mov w20, w0', 'tbnz w8, #0, 30f8 ')
    seq(body(gpi, 'gpi_reset_chan'), '<gpi_send_cmd>', 'mov w21, w0', 'cbz w0, 33a4 ',
        '3358:', 'cmp w8, #0x2', '355c <', 'cbz x0, 3500 ', '336c:', 'cmp w8, #0x2',
        '3500 <', 'CALL26 ipc_log_string', 'b 3500 ', '33a4:', 'stp x8, x8, [x23, #40]',
        '<gpi_mark_stale_events>', 'CALL26 vchan_dma_desc_free_list', '3500:', 'mov w0, w21',
        '355c:', '358c:', 'cbnz x0, 336c ', 'b 3500 ')
    # Both diagnostic branches converge on the return without marking or freeing.
    reset = body(gpi, 'gpi_reset_chan')
    require(reset.count('<gpi_mark_stale_events>') == reset.count('CALL26 vchan_dma_desc_free_list') == 1,
            'review additional reset cleanup')
    process = body(gpi, 'gpi_process_events')
    seq(process, '76a4:', 'ldr x27, [x0, #960]', '<readl_relaxed>', 'ldr x22, [x27, #48]',
        'mov w20, #0x188 ', 'b 7724 ', '76dc:', 'ldr x1, [x19, #832]', '<writel_relaxed>',
        'ldr x1, [x19, #880]', '<writel_relaxed>', '<readl_relaxed>', '7724:', 'cmp x23, x22',
        'b.eq 76dc ', 'b 77c8 ', '7734:', 'ldp x9, x2, [x0, #368]', 'cmp w16, w17',
        'b.eq 7788 ', 'brk', '7788:', 'blr x9', '778c:', 'stp x8, x9, [x27, #40]',
        'dmb ishst', 'ldr x22, [x27, #48]', 'b.eq 76d4 ', '77c8:', 'ldrb w21, [x22, #15]',
        'ldrb w19, [x22, #14]', 'cmp w21, #0x2', '84b0 <', 'cmp w19, #0x31', 'b.eq 7734 ',
        'cmp w19, #0x36', 'b.ne 778c ')
    require('#292]' not in process.split('7734:')[1].split('77e8:')[0], 'review channel state gate')
    return dict(reset=reset_command(gpi, data), event31_state_gate=False, callback_before_advance=True, cursor_offset=48,
                reset_error_skips_mark_and_free=True, residual_events_excluded=False,
                restart_can_hide_stop_error=True, timeout_recovery_verified=False, command=2, expected_state=3, timeout_ticks=63, completion_offset=1016,
                channel_states=[296, 688], error_can_continue=True, generation_verified=False)


def release_irq(gpi):
    # These are observed bit clears, not a hardware specification or a readback.
    disable = body(gpi, 'gpi_disable_interrupts')
    masks = [0x7f, 1, 3, 1, 15, 15, 1]
    steps = ['mov w9, #0x3088 ', 'ldr x24, [x0, #816]', 'movk w9, #0x2, lsl #16',
             'add w23, w9, w8, lsl #14']
    for mask in masks:
        steps.extend(['<readl_relaxed>', f'and w0, w0, #{0xffffffff ^ mask:#x}', '<writel_relaxed>'])
    seq(disable, *steps, 'ldr w0, [x19, #808]', 'mov x1, x19', 'str wzr, [x19, #1052]',
        'CALL26 free_irq', 'strb wzr, [x19, #940]')
    require(disable.count('<readl_relaxed>') == disable.count('<writel_relaxed>') == len(masks),
            'review interrupt mask readback')
    release = body(gpi, 'gpi_free_chan_resources')
    seq(release, 'ldr x8, [x19, #360]', 'ldrb w8, [x8, #68]', 'tbnz w8, #0, 5438 ',
        'ldr x8, [x19, #752]', 'ldrb w8, [x8, #68]', 'tbnz w8, #0, 5438 ',
        '537c:', 'ldr w20, [x19, #944]', 'CALL26 tasklet_kill', 'cmp w20, #0x3',
        'b.ne 53f4 ', '<gpi_send_cmd>', 'ldr x20, [x19, #960]', 'CALL26 dma_free_attrs',
        'str xzr, [x20]', '<gpi_disable_interrupts>', 'b 5424 ', '53f4:', 'ldr x20, [x19, #960]',
        'CALL26 dma_free_attrs', 'str xzr, [x20]', '5424:', 'CALL26 _raw_write_lock_irq',
        'str wzr, [x19, #944]', 'CALL26 _raw_write_unlock_irq', '5438:', 'CALL26 mutex_unlock')
    require(release.count('<gpi_disable_interrupts>') == 1 and
            not re.search(r'CALL26 (?:disable_irq|synchronize_irq|free_irq)\b', release),
            'review earlier IRQ shutdown')
    return dict(clear_masks=masks, disable_previous_state=3, ring_free_before_disable=True,
                prior_mask_verified=False)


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
    seq(body(gpi, 'gpi_handle_irq'), 'CALL26 _raw_read_lock_irqsave', 'ldr w8, [x19, #944]',
        'cmp w8, #0x1', 'b.ls 9080 ', 'tbz w22, #3, 8a08 ', 'ldr x1, [x19, #880]',
        '<writel_relaxed>', 'ldr w8, [x19, #800]', 'cbz w8, 8fe8 ', '<gpi_config_interrupts>',
        'b 905c ', 'add x8, x19, #0x3d8', 'ldsetal x9, x8, [x8]', 'tbnz w8, #0, 8c6c ',
        '8c64:', 'add x0, x19, #0x3d0', 'CALL26 __tasklet_schedule', '8fe8:', '<gpi_process_events>',
        '905c:', 'add x9, x19, #0x3d8', 'ldxr x8, [x9]', 'orr x10, x8, #0x1',
        'stlxr w11, x10, [x9]', 'cbnz w11, 9064 ', 'dmb ish', 'tbz w8, #0, 8c64 ')
    seq(body(gpi, 'gpi_free_chan_resources'), '537c:', 'ldr w20, [x19, #944]',
        'CALL26 _raw_write_lock_irq', 'mov w8, #0x4 ', 'str w8, [x19, #944]',
        'CALL26 _raw_write_unlock_irq', 'add x0, x19, #0x3d0', 'CALL26 tasklet_kill',
        'cmp w20, #0x3', 'b.ne 53f4 ', 'CALL26 dma_free_attrs', '<gpi_disable_interrupts>')
    require(len(re.findall(r'R_AARCH64_CALL26\s+tasklet_kill\b', gpi)) == 1 and
            'tasklet_kill' not in body(gpi, 'gpi_terminate_all'), 'review GPI tasklet shutdown')
    return dict(scheduling=scheduling(gpi), release=release_irq(gpi), irq_schedule_bit=3, tasklet_state_offset=0x3d8, irq_reschedule_excluded=False,
                release_tasklet_offset=0x3d0, terminate_kills_tasklet=False, channels=['tx', 'rx'], config_slot=304, callback_slot=368, context_slot=376,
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
