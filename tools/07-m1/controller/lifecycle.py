"""Static checks against the staged waffle vendor_boot modules."""
if __package__:
    from . import publication, registration
    from .charge import function_body as body, check_sequence as seq, command, require, rodata
    from .protection import diagnostics
else:
    import publication, registration
    from charge import function_body as body, check_sequence as seq, command, require, rodata
    from protection import diagnostics


def dma(folder, geni):
    diagnostics(folder/'i2c_msm_geni.ko', {0xfff: 'tx', 0x537: 'rx'})
    seq(body(geni, 'geni_i2c_gsi_request_channel'), 'ADD_ABS_LO12_NC .rodata.str1.1+0xfff ',
        'CALL26 dma_request_chan', 'str x8, [x19, #5096]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x537 ',
        'CALL26 dma_request_chan', 'str x8, [x19, #5104]')
    seq(body(geni, 'geni_i2c_xfer'), '50cc:', 'ldr x0, [x23, #5096]', 'ldr x8, [x0]',
        'ldr x8, [x8, #328]', 'cbz x8, 5110 ', '50f4:', 'blr x8', 'mov w28, w0', 'cbnz w0, 5124 ')
    code = command('objdump', '-dr', str(folder/'msm_gpi.ko'))
    seq(body(code, 'gpi_probe'), '4994:', 'adrp x9, 2ee4 <gpi_terminate_all>',
        'stp x8, x9, [x19, #320]', 'CALL26 dma_async_device_register')
    seq(body(code, 'gpi_terminate_all'), '2ee4:', 'CALL26 mutex_lock', '<gpi_send_cmd>',
        '<gpi_reset_chan>', 'cbnz w0, 3128 ', '<gpi_alloc_chan>', '<gpi_start_chan>', 'CALL26 mutex_unlock')
    seq(body(code, 'gpi_reset_chan'), '<gpi_send_cmd>', 'cbz w0, 33a4 ', 'cbz x0, 3500 ',
        '33a4:', 'add x0, x20, #0x3b4', 'dmb ishst', 'CALL26 _raw_write_lock_irq',
        '<gpi_mark_stale_events>', 'CALL26 _raw_spin_lock_irqsave', 'CALL26 _raw_spin_unlock_irqrestore',
        'CALL26 _raw_write_unlock_irq', 'CALL26 vchan_dma_desc_free_list', '3500:')
    seq(body(code, 'gpi_mark_stale_events'), 'mov w23, #0xff ', '<readl_relaxed>', 'cmp w0, w9',
        'b.eq 2e48 ', 'ldrb w9, [x22, #15]', 'ldr w10, [x19, #256]', 'cmp w10, w9',
        'b.ne 2e68 ', 'strb w23, [x22, #14]')
    seq(body(code, 'gpi_ev_tasklet'), 'add x0, x0, #0x3b4', 'CALL26 _raw_read_lock_bh',
        '<gpi_process_events>', 'CALL26 _raw_read_unlock_bh')
    seq(body(code, 'gpi_handle_irq'), 'add x0, x1, #0x3b4', 'CALL26 _raw_read_lock_irqsave',
        '<gpi_process_events>', 'CALL26 _raw_read_unlock_irqrestore')
    seq(body(code, 'gpi_process_events'), '7788:', 'blr x9', '778c:', 'ldp x9, x8, [x27, #32]',
        'ldrb w19, [x22, #14]', 'cmp w19, #0x30', 'b.le 78fc ', 'cmp w19, #0x31',
        'cmp w19, #0x35', 'cmp w19, #0x36', 'b.ne 778c ')
    return dict(stop=registration.stop_command(code, rodata(folder/'msm_gpi.ko')),
                event31=registration.event31(code, geni), publication=publication.events(code), terminate_slot=328, event_lock=0x3b4, stale_tag=255, reset_can_skip_mark=True,
                restart_path=True, all_callbacks_drained=False)


def pending(arb, adc):
    # IRQ-domain activation is distinct from a later chip unmask.
    seq(body(arb, 'qpnpint_irq_domain_activate'), '2028:', 'ubfx x9, x26, #16, #3',
        'lsl x26, x10, x9', 'mov w9, #0x16 ', 'str w26, [x8]', '<pmic_arb_wait_for_done>',
        'cbz w21, 2294 ', 'CALL26 ___ratelimit', 'cbnz w0, 23f8 ', '2294:',
        'mov w10, #0x14 ', 'str w26, [x8]', '<pmic_arb_wait_for_done>', 'cbz w21, 23b0 ',
        'CALL26 ___ratelimit', 'cbz w0, 23b4 ', 'CALL26 _dev_err', '23b0:', 'mov w0, wzr',
        '23b4:', 'ret', '23f8:', 'CALL26 _dev_err', 'b 2294 ')
    seq(body(arb, 'qpnpint_get_irqchip_state'), 'cmp w1, #0x3', 'strb wzr, [sp, #4]',
        'b.ne 2e58 ', 'mov w1, #0x10 ', '<qpnpint_spmi_read>', 'ldrb w8, [sp, #4]',
        'mov w0, wzr', 'lsr x8, x8, x20', 'and w8, w8, #0x1', 'strb w8, [x19]',
        '2e58:', 'mov w0, #0xffffffea ')
    seq(body(arb, 'qpnpint_irq_unmask'), 'strh wzr, [sp, #4]', 'ubfx x20, x9, #16, #3',
        'mov w0, #0x1 ', '<writel_relaxed>', 'mov w1, #0x15 ', '<qpnpint_spmi_read>',
        'tst x8, x9', 'b.ne 2a60 ', 'mov w11, #0x14 ', 'strb w8, [sp, #4]', 'strb w8, [sp, #5]',
        '<pmic_arb_wait_for_done>', 'cbz w21, 2a60 ', '2a60:')
    seq(body(arb, 'qpnpint_irq_ack'), 'mov w10, #0x14 ', '<pmic_arb_wait_for_done>')
    seq(body(adc, 'adc5_gen3_isr'), 'add w1, w8, #0x4a', 'CALL26 regmap_bulk_read',
        'tbz w8, #0, 1e6c ', 'CALL26 complete', 'add w1, w8, #0x4e', 'CALL26 regmap_bulk_write')
    return dict(arb_write_before_read=True, enabled_skips_pair=True,
                eoc_before_clear=True, residual_excluded=False)


def tracking(path, code):
    diagnostics(path, {0x1028e0: 'track,olc_config', 0x1d129: '&chip->usbin_abnormal_lock'})
    seq(body(code, 'oplus_chg_track_driver_init'), 'mov w8, #0x38d8 ', 'mov w1, wzr',
        'mov w2, #0x3080 ', 'add x22, x19, x8', 'mov x0, x22', 'CALL26 memset',
        'ADD_ABS_LO12_NC .rodata.str1.1+0x1028e0 ', 'mov w2, #0x8 ',
        'CALL26 of_property_count_elems_of_size', 'tbnz w0, #31, 196a9c ',
        'cmp w24, #0x10', 'csel w23, w24, w9, cc', 'mov x2, x22', 'mov x3, x23',
        'CALL26 of_property_read_variable_u64_array', '196a9c:', 'CALL26 get_eng_version',
        'cmp w0, #0x4', 'b.ne 196b28 ', '196ac4:', 'str x8, [x19, #14552]',
        'str x8, [x19, #14584]', 'str x8, [x19, #14592]', 'str x8, [x19, #14608]',
        'str x9, [x19, #14568]', 'str x8, [x19, #14616]', 'b 196b28 ',
        '197244:', 'add x8, x19, #0x11, lsl #12', 'ADD_ABS_LO12_NC .rodata.str1.1+0x1d129 ',
        'add x0, x8, #0x448', 'CALL26 __mutex_init')
    seq(body(code, 'chg_olc_config_store'), '<oplus_chg_olc_config_set>')
    seq(body(code, 'oplus_chg_olc_config_set'), '<oplus_chg_track_olc_config_set>')
    seq(body(code, 'oplus_chg_track_olc_config_set'), 'mov w8, #0x38d8 ', 'add x21, x21, x8',
        'mov w1, #0x10 ', 'mov x2, x21', 'CALL26 kstrtoull', 'CALL26 strsep', 'add x21, x21, #0x8')
    seq(body(code, 'oplus_chg_track_upload_usbin_abnormal'), 'add x0, x0, x20', 'CALL26 mutex_lock',
        'cbz x0, 1a6444 ', 'ADR_PREL_PG_HI21 system_wq', 'mov x3, xzr', 'ldr x1, [x8]',
        'CALL26 queue_delayed_work_on', 'b.lt 1a645c ', '1a6444:', 'CALL26 mutex_unlock', '1a645c:')
    worker = body(code, 'oplus_chg_track_usbin_abnormal_trigger_work')
    seq(worker, 'cbz x0, 1a1160 ', '1a1160:', 'add x0, x19, #0x440', 'CALL26 mutex_unlock')
    require('CALL26 mutex_lock' not in worker, 'worker locking changed')
    return dict(no_property_slot6=0, runtime_hex_setter=True, queue='system_wq',
                lock_offset=0x11448, worker_unlocks=True, same_task_verified=False)


def replay_ring(channel, visible, late, *, reset_ok):
    """Ordered (channel, event type) pairs. Late arrivals are outside the scanned prefix."""
    marked = [(owner, 255 if reset_ok and channel == owner else tag) for owner, tag in visible]
    return marked + list(late)


def replay_reactivation(bit, enabled, eoc_at_isr, *, delivered):
    """Inject an IRQ and its ADC status independently of the SPMI write outcome."""
    if __package__:
        from .async_paths import unmask_pair
    else:
        from async_paths import unmask_pair
    pair = unmask_pair(bit, enabled)
    return dict(pair=pair, completion=delivered and bool(eoc_at_isr & 1), fresh_verified=False)


def replay_tracking(producer, worker, *, allocated, slot6):
    """A worker ID means that execution was observed. Missing execution proves no release."""
    require(type(slot6) is int and 0 <= slot6 < 2**64, 'bad mask')
    require(producer is not None and (allocated or worker is None), 'invalid worker trace')
    unlocker = worker if allocated else producer
    return dict(unlocker=unlocker, owner_matches=producer == unlocker,
                mask_allows=worker is not None and bool(slot6 & (1 << 17)))
