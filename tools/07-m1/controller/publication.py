"""Pinned ARM64 paths. No sysfs, device, worker or interrupt operations."""
import re
import struct

if __package__:
    from .charge import check_sequence as seq, command, function_body as body, require
    from .protection import diagnostics
else:
    from charge import check_sequence as seq, command, function_body as body, require
    from protection import diagnostics


def events(code):
    seq(body(code, 'gpi_mark_stale_events'), 'ldr x21, [x20, #960]', 'ldr x0, [x20, #848]',
        '<readl_relaxed>', 'ldr x22, [x21, #48]', 'mov w23, #0xff ', 'ldr x0, [x20, #848]',
        'csel x22, x9, x8, cc', '<readl_relaxed>', 'cmp w0, w9', 'b.eq 2e48 ')
    seq(body(code, 'gpi_start_chan'), 'mov w2, #0x1 ', '<gpi_send_cmd>', 'cbz w0, 256c ',
        '256c:', 'add x0, x20, #0x3b4', 'CALL26 _raw_write_lock_irq', 'mov w8, #0x3 ',
        'str w8, [x19, #292]', 'CALL26 _raw_write_unlock_irq')
    process = body(code, 'gpi_process_events')
    seq(process, '7734:', 'umaddl x0, w21, w20, x24', 'ldp x9, x2, [x0, #368]', 'blr x9',
        'cmp w19, #0x31', 'b.eq 7734 ', 'cmp w19, #0x35', 'b.eq 79c0 ',
        'cmp w19, #0x36', 'b.ne 778c ', 'blr x10', '78fc:', 'cmp w19, #0x22',
        'b.eq 7ad4 ', 'cmp w19, #0x30', 'b.ne 778c ', 'ldr w8, [x21, #292]',
        'cmp w8, #0x3', 'b.ne 7b88 ', '79c0:', 'ldr w8, [x21, #292]', 'cmp w8, #0x3',
        'b.ne 8358 ', '7ad4:', 'ldr w8, [x28, #292]', 'cmp w8, #0x3', 'b.ne 83c0 ')
    seq(process, 'ldr x27, [x0, #960]', 'ldr x0, [x0, #848]', '<readl_relaxed>', '76d4:', 'ldr x9, [x27, #16]', 'ldr x8, [x27, #32]',
        'ldr w10, [x27, #40]', 'add w9, w9, w10', 'ldr x1, [x19, #832]', 'sub w0, w9, w8',
        '<writel_relaxed>', 'ldr x1, [x19, #880]', 'mov w0, #0x1 ', '<writel_relaxed>',
        'ldr x0, [x19, #848]', '<readl_relaxed>', 'ldr x22, [x27, #48]', 'add x23, x10, w0, uxtw',
        'cmp x23, x22', 'b.eq 8524 ', '7724:', 'cmp x23, x22', 'b.eq 76dc ',
        '778c:', 'csel x8, x8, x9, cc', 'csel x9, x10, x9, cc', 'stp x8, x9, [x27, #40]',
        'dmb ishst', 'ldr x22, [x27, #48]', 'cmp x23, x22', 'b.eq 76d4 ',
        'ldrb w21, [x22, #15]', 'ldrb w19, [x22, #14]', '8524:')
    seq(body(code, 'gpi_ev_tasklet'), 'CALL26 _raw_read_lock_bh', 'ldr w8, [x19, #944]',
        'cmp w8, #0x1', 'b.ls 4e54 ', '<gpi_process_events>', 'mov w1, #0x1 ',
        'mov w2, #0x1 ', '<gpi_config_interrupts>', 'CALL26 _raw_read_unlock_bh')
    return dict(pointer_offsets=[40, 48], io_offsets=[832, 880, 848], rechecks_producer=True,
                late_publication_excluded=False)


def replay_path(irq, arb, slots):
    seq(body(arb, 'qpnpint_irq_domain_alloc'), 'handle_edge_irq', 'handle_level_irq',
        'tst w9, #0x3', 'csel x5, x26, x25, eq', 'CALL26 irq_domain_set_info')
    require(slots.get(('.data', 0xf8+40)) == ('.text', 0x258c)
            and ('.data', 0xf8+88) not in slots, 'ack or retrigger slot changed')
    seq(irq, '13acd0:', '13ad38:', 'mov w1, #0x1 ', 'bl 0x13e91c', '13e91c:',
        'mov w20, w1', '13ebf0:', 'tbz w20, #0, 0x13ec00', 'mov w1, wzr', 'bl 0x13e2a4')
    seq(irq, '13e2a4:', 'ldr w8, [x0, #132]', 'tbnz w8, #6, 0x13e2e4',
        'tbnz w1, #0, 0x13e2fc', 'tbnz w8, #9, 0x13e2fc', '13e2fc:', 'mov w9, #0xfffffdbf ',
        'and w8, w8, w9', 'str w8, [x0, #132]', 'ldr x8, [x9, #88]', 'cbz x8, 0x13e33c',
        'blr x8', '13e33c:', 'bl 0x141440', 'cbz w8, 0x13e364', '13e354:',
        'orr w9, w9, #0x40', '13e364:', 'tbnz w8, #3, 0x13e3dc',
        'stset x8, [x9]', 'ldsetal x8, x8, [x9]', 'tbnz w8, #0, 0x13e354',
        'bl 0xb3a8c', 'b 0x13e354')
    seq(irq, '13fc98:', 'and w8, w8, #0xffffff3f', 'str w8, [x19, #132]',
        '13fcf4:', 'orr w9, w8, #0x200', 'str w9, [x19, #132]', '13fd8c:',
        'ldr x8, [x9, #40]', 'blr x8', '13fdac:', 'ldr x8, [x19, #120]',
        'cbz x8, 0x13ff04', 'tbnz w8, #1, 0x13fddc', '13fdbc:', 'bl 0x1399c8',
        'ldrb w8, [x19, #133]', 'tbz w8, #1, 0x13feec', 'tbz w8, #0, 0x13fdac',
        'ldr x8, [x8, #64]', 'blr x8', 'b 0x13fdbc')
    return dict(pending_bit=9, replay_bit=6, hierarchy_fallback=True,
                software_tasklet_path=True, replay_excluded=False)


def wired_attributes(path, code, slots):
    attrs = [(0x32a8, 0x11e7, 'otg_online'), (0x32c8, 0xed37d, 'otg_switch'),
             (0x32e8, 0x11f2, 'usb_status'), (0x3308, 0x9b1f3, 'typec_cc_orientation'),
             (0x3328, 0xcc489, 'fast_chg_type'), (0x3350, 0x728d7, 'usbtemp_volt_l'),
             (0x3370, 0xaba4c, 'usbtemp_volt_r'), (0x3390, 0x8af7, 'reverse_chg_type'),
             (0x33b0, 0xb3f09, 'power_role')]
    fn = body(code, 'oplus_configfs_subscribe_wired_topic')
    diagnostics(path, {offset: name for _, offset, name in attrs})
    require(path.read_bytes()[0x2bfaa8+0xf687:0x2bfaa8+0xf68b] == b'usb\0', 'wired device name')
    steps = ['CALL26 oplus_mms_subscribe', 'CALL26 alloc_chrdev_region',
             'ADD_ABS_LO12_NC .rodata.str1.1+0xf687 ', 'CALL26 device_create ']
    for slot, offset, name in attrs:
        require(slots.get(('.data', slot)) == ('.rodata.str1.1', offset), 'wired attribute '+name)
        steps.extend([f'ADD_ABS_LO12_NC .data+{slot:#x} ', 'CALL26 device_create_file'])
    require(fn.count('CALL26 device_create_file') == len(attrs), 'review additional wired file')
    seq(fn, *steps, 'CALL26 device_destroy', 'CALL26 oplus_mms_unsubscribe')
    seq(body(code, 'oplus_usb_node_add'), 'LDST64_ABS_LO12_NC .bss+0x3978 ', 'cbz x19, 3fa40 ',
        'ldr x8, [x19, #8]', 'cbz x8, 3fa40 ', 'ldr x1, [x0]', 'cbz x1, 3fa38 ',
        '3fa24:', 'ldr x0, [x19, #8]', 'CALL26 device_create_file', 'cbnz w0, 3fa54 ',
        'ldr x1, [x20], #8', 'cbnz x1, 3fa24 ', '3fa54:', 'CALL26 device_destroy')
    seq(body(code, 'oplus_usb_node_delete'), 'LDST64_ABS_LO12_NC .bss+0x3978 ',
        'ldr x8, [x19, #8]', 'ldr x1, [x0]', 'cbz x1, 3fae0 ', '3fad0:',
        'ldr x0, [x19, #8]', 'CALL26 device_remove_file', 'ldr x1, [x20], #8', 'cbnz x1, 3fad0 ')
    exports = command('readelf', '-p', '__ksymtab_strings', str(path))
    require('__ksymtab_strings' in exports, 'missing exported names')
    for name, address in [('oplus_usb_node_add', 0x3f9f4), ('oplus_usb_node_delete', 0x3faa0)]:
        require(name not in exports and ('.text', address) not in slots.values() and
                not any(target[0] == name for target in slots.values()) and
                not re.search(r'\b(?:bl?|adrp?)\s+[^\n]*<' + name + r'>|R_AARCH64_\w+\s+(?:' +
                              name + r'|\.text\+' + hex(address) + r')\b', code),
                'review external attribute source '+name)
    require(slots.get(('.data', 0x158)) == ('.rodata.str1.1', 0xf687) and
            slots.get(('.data', 0x188)) == ('.text', 0x2bec), 'USB power supply descriptor')
    seq(body(code, 'oplus_gki_subscribe_wired_topic'), 'CALL26 oplus_mms_subscribe',
        'ADD_ABS_LO12_NC .data+0x158 ', 'CALL26 devm_power_supply_register')
    return [name for _, _, name in attrs]


def usb_descriptor(path, code, slots, data):
    for offset, target in [(0x178, ('.data', 0x138)), (0x190, ('.text', 0x2ed8)),
                           (0x198, ('.text', 0x3050))]:
        require(slots.get(('.data', offset)) == target, 'USB indirect property table')
    count, = struct.unpack_from('<Q', data, 0x180)
    props = struct.unpack_from('<8I', data, 0x138)
    require(count == len(props) and props == (4, 12, 8, 17, 16, 38, 65, 52), 'USB properties')
    seq(body(code, 'usb_psy_prop_is_writeable'), '3050:', 'cmp w1, #0x26', 'cset w0, eq', 'ret')
    # Relative references at both helper entries are unwind records, not attribute arrays.
    refs = []
    section = None
    for line in command('readelf', '-Wr', str(path)).splitlines():
        if line.startswith('Relocation section '):
            section = line.split("'")[1]
        elif line.endswith(('.text + 3f9f4', '.text + 3faa0')):
            refs.append((section, line.split()[2], line.split()[-1]))
    require(refs == [('.rela.init.eh_frame', 'R_AARCH64_PREL32', pc) for pc in ('3f9f4', '3faa0')],
            'review USB helper relocation')
    return dict(property_ids=list(props), writable_id=38, helper_unwind_refs=len(refs),
                visibility_callback=0xad83ac, always_visible_id=64, runtime_access_verified=False)


def proc_attributes(path, code):
    entries = {0xbb6bc: 'charger_factorymode_test', 0xf4d2c: 'integrate_gauge_fcc_flag',
               0x81fb: 'hmac', 0xbb6d5: 'reserve_soc_debug', 0xd3d5f: 'dec_cv_cc'}
    diagnostics(path, {0x79a0d: 'charger', **entries})
    steps = ['ADD_ABS_LO12_NC .rodata.str1.1+0x79a0d ', 'mov x1, xzr', 'CALL26 proc_mkdir',
             'cbz x0, 11988 ', 'mov x21, x0']
    for offset in entries:
        steps.extend([f'ADD_ABS_LO12_NC .rodata.str1.1+{offset:#x} ', 'mov x2, x21', 'CALL26 proc_create_data'])
    seq(body(code, 'oplus_comm_driver_probe'), *steps)
    return list(entries.values())


def attribute(path, code, slots):
    diagnostics(path, {0x8a783: 'chg_olc_config'})
    for key, expected in [(('.rodata', 0x2d20), ('.data', 0x33f0)),
                          (('.rodata', 0x2d28), ('.data', 0x3410)),
                          (('.data', 0x3410), ('.rodata.str1.1', 0x8a783)),
                          (('.data', 0x3420), ('.text', 0x47ba0)),
                          (('.data', 0x3428), ('.text', 0x47c04))]:
        require(slots.get(key) == expected, 'OLC attribute slot ' + str(key))
    section = re.search(r'\]\s+\.data\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                        command('readelf', '-WS', str(path)))
    require(section and int(section[2], 16) >= 0x3430, 'charger attribute section')
    data = path.read_bytes()[int(section[1], 16):][:int(section[2], 16)]
    mode, = struct.unpack_from('<H', data, 0x3418)
    require(mode == 0o644, 'OLC mode changed')
    seq(body(code, 'oplus_configfs_subscribe_comm_topic'), 'ADD_ABS_LO12_NC .data+0x33d0 ',
        'ADD_ABS_LO12_NC .rodata+0x2d20 ', 'str x19, [x8, #152]', '41010:',
        'CALL26 device_create_file', 'cbnz w0, 4107c ', 'ldr x1, [x21], #8', 'cbnz x1, 41010 ')
    seq(body(code, 'chg_olc_config_show'), '47ba0:', '<oplus_chg_olc_config_get>')
    seq(body(code, 'chg_olc_config_store'), '47c04:', 'ldr x8, [x0, #152]', 'cbz x8, 47c2c ',
        'mov x0, x2', 'mov x19, x3', '<oplus_chg_olc_config_set>', 'b 47c40 ',
        '47c40:', 'mov x0, x19', 'ret')
    seq(body(code, 'oplus_configfs_exit'), 'ADD_ABS_LO12_NC .data+0x3410 ', 'CALL26 device_remove_file')
    return dict(descriptor=usb_descriptor(path, code, slots, data), wired_files=wired_attributes(path, code, slots), proc_candidates=proc_attributes(path, code),
                dynamic_usb_add=True, dynamic_table_provider_verified=False, usb_get_property=0x2bec, declared_mode=format(mode, '04o'), store_returns_count=True,
                effective_access_verified=False, runtime_mask_immutable=False)


def cancellation(code):
    seq(body(code, 'oplus_chg_track_driver_init'), 'str x19, [x20, #216]',
        'str x21, [x19, #2128]', 'ADD_ABS_LO12_NC .text+0x199188 ', 'str x8, [x19, #2152]',
        '198a1c:', 'str x19, [x9]', '.bss+0xc0c0 ')
    seq(body(code, 'oplus_chg_track_thread'), 'ldr x1, [x19, #2112]', 'mov w8, #0x3 ',
        'add x2, x19, #0x850', 'mov x3, xzr', 'str w8, [x19, #2312]', 'CALL26 queue_delayed_work_on')
    seq(body(code, 'oplus_chg_track_upload_info_dwork'), '199188:', 'mov x19, x0',
        'add x0, x0, #0x88', 'CALL26 mutex_lock', 'ldur x0, [x19, #-8]',
        'CALL26 fb_kevent_send_to_user', 'mov w20, w0', 'CALL26 mutex_unlock', 'cbz w20, 1991e8 ',
        'ldr w8, [x19, #184]', 'cmp w8, #0x1', 'b.lt 1991f0 ', 'ldur x1, [x19, #-16]', 'mov x2, x19',
        'mov w3, #0x7d ', 'CALL26 queue_delayed_work_on', '1991e8:', 'sub x0, x19, #0x48',
        'CALL26 complete', '199208:', 'ldr w8, [x19, #184]', 'sub w8, w8, #0x1', 'str w8, [x19, #184]')
    seq(body(code, 'oplus_chg_track_upload_trigger_data'), 'ldr x21, [x8]', '.bss+0xc0c0 ',
        'add x0, x21, #0x90', 'CALL26 mutex_lock', 'add x0, x21, #0x60', 'CALL26 mutex_lock',
        'strb w8, [x21, #40]', 'add x0, x21, #0x60', 'CALL26 mutex_unlock',
        'add x0, x21, #0x828', 'str wzr, [x21, #2056]', 'CALL26 __wake_up',
        'add x0, x21, #0x808', 'mov w1, #0x2ee ', 'CALL26 wait_for_completion_timeout', 'cbz w0, 19f2e0 ',
        '19f2e0:', 'ldr x8, [x21, #2128]', 'tbz w8, #0, 19f2f0 ', 'add x0, x21, #0x850',
        'CALL26 cancel_delayed_work_sync', '19f2f0:', 'ldr w8, [x20]', '19f390:',
        'add x0, x21, #0x90', 'CALL26 mutex_unlock')
    monitor = body(code, 'oplus_monitor_remove')
    teardown = body(code, 'oplus_chg_track_driver_exit')
    unsubscribe = body(code, 'oplus_mms_unsubscribe')
    seq(monitor, '<oplus_chg_track_driver_exit>', 'CALL26 devm_kfree')
    seq(teardown, 'ldr x20, [x0, #216]', '<oplus_mms_unsubscribe>', '<oplus_mms_unsubscribe>',
        'CALL26 debugfs_remove', 'mov x1, x20', 'CALL26 devm_kfree')
    seq(unsubscribe, 'CALL26 _raw_spin_unlock', 'CALL26 synchronize_rcu', 'CALL26 kfree')
    require(not any(re.search(r'CALL26 (cancel_|flush_|drain_|destroy_workqueue|kthread_stop)', fn)
                    for fn in (monitor, teardown, unsubscribe)), 'review new direct drain')
    return dict(timeout_ticks=750, cancel_test_bit=0, reset_after_processing_unlock=True,
                retry_quiescence_verified=False, timeout_target=0x850, completion_offset=0x808, retry_ticks=125,
                initial_retries=3, retry_after_unlock=True, counter_write_after_complete=True,
                rcu_wait_site=True, abnormal_work_drained=False)


def replay_batches(batches, channel_state):
    """Inject visible batches through the first equal-pointer recheck.

    A batch contains one channel's types. An empty batch represents equality.
    Reaching a dispatch branch does not prove execution of an external callback.
    """
    dispatched = []
    for batch in batches:
        if not batch:
            return dispatched
        for tag in batch:
            require(tag in (0xff, 0x22, 0x30, 0x31, 0x35), 'unsupported event type')
            if tag == 0x31 or (channel_state == 3 and tag != 0xff):
                dispatched.append(tag)
    raise ValueError('missing equal-pointer observation')


def replay_pending(*, pending, replaying, hierarchy_result, software_allowed, scheduled):
    """Edge, non-forced resend path with no intervening arrival."""
    if replaying or not pending:
        return dict(route='busy' if replaying else 'idle', pending=pending, replaying=replaying)
    if hierarchy_result:
        route = 'hierarchy'
    elif not software_allowed:
        route = 'rejected'
    else:
        route = 'coalesced' if scheduled else 'tasklet'
    return dict(route=route, pending=False, replaying=route != 'rejected')


def replay_upload(results, *, timeout, pending):
    """Assume accepted requeues and a serialized worker. No delivery is performed."""
    retries = 3
    waits = []
    complete = False
    for result in results:
        require(not complete and retries >= 0, 'upload already finished')
        if result == 0:
            complete = True
        elif retries > 0:
            waits.append(125)
        retries -= 1
    require(not (complete and pending), 'completed upload still pending')
    return dict(waits=waits, complete=complete, cancel_target=0x850 if timeout and pending else None,
                abnormal_work_drained=False)
