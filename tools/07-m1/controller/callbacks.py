"""Trace only pinned ARM64 disassembly. No register access or module execution."""
import re

if __package__:
    from .charge import check_sequence, function_body, require
else:
    from charge import check_sequence, function_body, require


def locked_calls(instructions, targets):
    """Explore both edges of direct branches. Calls return to the next instruction."""
    pending = [(min(instructions), False)]
    seen, sites = set(), set()
    while pending:
        pc, held = pending.pop()
        if (pc, held) in seen:
            continue
        seen.add((pc, held))
        require(pc in instructions, 'branch outside mode setter')
        ins = instructions[pc]
        op = ins.split()[0]
        if op == 'ret':
            require(not held, 'return with mode lock held')
            continue
        require(op not in ('br', 'blr', 'brk'), 'unresolved control flow')
        if op == 'bl':
            if ins in ('bl 0 <mutex_lock>', 'bl 0 <mutex_unlock>'):
                acquire = ins == 'bl 0 <mutex_lock>'
                require(instructions.get(pc-4) == 'add x0, x21, #0x60' and
                        (pc-4, held) in seen and acquire != held, 'unexpected mode lock')
                held = acquire
            if ins in targets:
                require(held, 'unlocked status call')
                sites.add(pc)
        if op.startswith('b.') or op in ('b', 'cbz', 'cbnz', 'tbz', 'tbnz'):
            dest = re.search(r' ([0-9a-f]+) <', ins)
            require(dest, 'missing branch target')
            target = int(dest[1], 16)
            require(instructions.get(target) not in ('bl 0 <mutex_lock>', 'bl 0 <mutex_unlock>'),
                    'branch bypasses mutex argument')
            pending.append((target, held))
            if op == 'b':
                continue
        pending.append((pc+4, held))
    require(sites == {pc for pc, ins in instructions.items() if ins in targets}, 'unvisited call')
    return len(sites)


def mode_lock(charger, getter, setter):
    name = 'oplus_dpdm_switch_set_switch_mode'
    targets = ['bl %x <oplus_%s_audio_switch_status>' % (pc, verb)
               for pc, verb in [(getter, 'get'), (setter, 'set')]]
    body = function_body(charger, name)
    check_sequence(body, 'ldr x21, [x8, #152]', 'add x0, x21, #0x60', 'CALL26 mutex_lock')
    rows = re.findall(r'([a-f0-9]+): [0-9a-f]{8} (.*?)(?= [a-f0-9]+: |$)', body)
    instructions = {int(pc, 16): ins.split(' //')[0] for pc, ins in rows}
    for target, count in zip(targets, [14, 9]):
        require(body.count(target) == count and len(re.findall(r'\bbl\s+' +
                r'\s+'.join(map(re.escape, target.split()[1:])), charger)) == count, 'unexpected caller')
    require(locked_calls(instructions, targets) == 23, 'mode call count')
    check_sequence(function_body(charger, 'oplus_virtual_dpdm_switch_probe'),
                   'ADD_ABS_LO12_NC .bss+0xbb30 ', 'mov w1, #0x2 ', 'CALL26 raw_notifier_call_chain',
                   'cmp w0, #0x200 ', 'b.eq 138730 ', 'ADD_ABS_LO12_NC .bss+0xbb40 ',
                   'CALL26 mutex_lock', 'str w21, [x23]', 'str x8, [x23, #16]', 'CALL26 mutex_unlock',
                   'add x0, x0, #0x60', 'CALL26 __mutex_init')
    return dict(instance_mutex=96, guarded_getters=14, guarded_setters=9,
                probe_updates_query_cache=True, runtime_binding_verified=False)


def switch_callbacks(charger, switch, getter, setter):
    check_sequence(function_body(charger, 'oplus_chg_adsp_dpdm_switch_set_switch_mode'),
                   '<oplus_adsp_voocphy_enable>', 'str w19, [x20, #10420]')
    check_sequence(function_body(charger, 'oplus_adsp_voocphy_enable'),
                   'mov w2, #0x18 ', '<battery_chg_write>')
    check_sequence(function_body(switch, 'typec_switch_get_status'),
                   'add x0, x0, #0x2f0', 'CALL26 mutex_lock', 'ldr w9, [x20, #572]',
                   'ldr w10, [x20, #432]', 'CALL26 mutex_unlock')
    check_sequence(function_body(switch, 'wcd_usbss_switch_update'),
                   'add x0, x8, #0x1d8', 'CALL26 mutex_lock', 'str w8, [x0, #432]',
                   'str wzr, [x8, #572]', 'add x0, x8, #0x1d8', 'CALL26 mutex_unlock')
    check_sequence(function_body(switch, 'wcd_usbss_sdam_registration'),
                   'ADD_ABS_LO12_NC .text.unlikely.+0x144 ', 'mov x2, xzr', 'CALL26 devm_request_threaded_irq')
    check_sequence(function_body(switch, 'wcd_usbss_sdam_notifier_handler'),
                   'CALL26 nvmem_cell_read', 'add x0, x8, #0x1d8', 'CALL26 mutex_lock',
                   'cbz w0, 300 ', '244:', 'add x0, x8, #0x1d8', 'CALL26 mutex_unlock',
                   '300:', 'ldrb w8, [x19]', 'str w8, [x20, #572]', 'b 360 ', '360:', 'b 244 ')
    check_sequence(function_body(switch, 'wcd_usbss_probe'),
                   'ADD_ABS_LO12_NC .text+0x3ab4 ', 'str x8, [x19, #80]')
    check_sequence(function_body(switch, 'wcd_usbss_usbc_event_changed'),
                   'str w19, [x20, #24]', 'CALL26 pm_stay_awake', 'add x2, x20, #0x20', 'CALL26 queue_work_on')
    check_sequence(function_body(switch, 'wcd_usbss_usbc_analog_work_fn'),
                   '<wcd_usbss_usbc_analog_setup_switches>', 'CALL26 pm_relax')
    check_sequence(function_body(switch, 'wcd_usbss_usbc_analog_setup_switches'),
                   'add x0, x0, #0xb0', 'CALL26 mutex_lock', 'CALL26 blocking_notifier_call_chain',
                   'CALL26 mutex_unlock')
    return dict(virtual_mode=mode_lock(charger, getter, setter), status_mutex=752,
                switch_and_sdam_mutex=472, analog_notifier_mutex=176,
                adsp_setter_calls_battery_write=True, atomic_snapshot_verified=False)


def adc_callbacks(code):
    probe = function_body(code, 'adc5_gen3_probe')
    check_sequence(probe, 'ADD_ABS_LO12_NC .text+0x1dc8 ', 'mov x1, x24 ', 'mov x2, xzr',
                   'CALL26 request_threaded_irq', 'str x8, [x19, #168]',
                   'ADD_ABS_LO12_NC .text+0x20a0 ', 'str x8, [x19, #192]')
    irq = function_body(code, 'adc5_gen3_isr')
    check_sequence(irq, 'cmp w12, w1', 'b.eq 1e3c ', 'add w1, w8, #0x4a', 'CALL26 regmap_bulk_read',
                   'tbnz w0, #31, 1f94 ', 'tbz w8, #0, 1e6c ', 'add x0, x19, #0x38', 'CALL26 complete',
                   '1e6c:', 'mov w3, #0x2 ', 'add w1, w8, #0x48', 'CALL26 regmap_bulk_read',
                   'tbnz w0, #31, 1fc0 ', 'orr w8, w9, w8', 'cbz w8, 1eb4 ',
                   'add x2, x19, #0xa8', 'CALL26 queue_work_on',
                   '1eb4:', 'add w1, w8, #0x46', 'CALL26 regmap_bulk_read', 'tbnz w0, #31, 1fec ',
                   'ldrsb w8, [sp, #16]', 'tbnz w8, #31, 1ee4 ', 'b 2068 ', '1ee4:',
                   'mov w8, #0x1 ', 'strb w8, [sp, #8]', 'add w1, w8, #0x4e', 'CALL26 regmap_bulk_write',
                   'tbnz w0, #31, 2038 ', 'strb wzr, [sp, #8]', 'mov w20, #0x1 ',
                   'add w1, w8, #0x50', 'CALL26 regmap_bulk_write', 'tbnz w0, #31, 204c ',
                   'strb w20, [sp, #8]', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_write',
                   'tbz w0, #31, 2068 ', 'b 205c ', '2038:', 'b 205c ', '204c:', '205c:', '2068:')
    require('CALL26 mutex_lock' not in irq and irq.count('CALL26 regmap_bulk_write') == 3,
            'IRQ synchronization or writes changed')
    worker = function_body(code, 'tm_handler_work')
    check_sequence(worker, 'sub x19, x0, #0x50', 'mov w25, #0x1 ', 'mov x0, x19 ', 'CALL26 mutex_lock',
                   'add x2, sp, #0x14', 'mov w3, #0x2 ', 'add w1, w8, #0x48', 'CALL26 regmap_bulk_read',
                   'add x2, sp, #0x14', 'mov w3, #0x2 ', 'add w1, w8, #0x4c', 'CALL26 regmap_bulk_write',
                   'strb wzr, [sp, #16]', 'add w1, w8, #0x50', 'CALL26 regmap_bulk_write',
                   'strb w25, [sp, #16]', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_write',
                   'add w1, w8, #0x5c', 'CALL26 regmap_bulk_read', 'CALL26 mutex_unlock')
    check_sequence(function_body(code, 'adc5_gen3_do_conversion'),
                   'add x0, x0, #0x58', 'CALL26 mutex_lock', 'str wzr, [x22, #56]!',
                   'mov x0, x22 ', 'CALL26 wait_for_completion_timeout',
                   'mov w9, #0x1 ', 'strb w9, [sp, #8]', 'add w1, w8, #0x4b',
                   'tbnz w0, #31, 43c ', 'strb wzr, [sp, #8]', 'add w1, w8, #0x50',
                   'tbnz w0, #31, 454 ', 'strb w20, [sp, #8]', 'add w1, w8, #0xe5',
                   '43c:', 'b 468 ', '454:', '468:', '474:', 'add x0, x19, #0x58', 'CALL26 mutex_unlock')
    raw = function_body(code, 'adc5_gen3_read_raw')
    require(raw.count('tbnz w0, #31, 2500 ') == 2 and 'regmap_' not in raw, 'read error handling')
    restore = function_body(code, 'adc5_gen3_restore')
    check_sequence(restore, 'ADD_ABS_LO12_NC .text+0x1dc8 ', 'CALL26 request_threaded_irq')
    require('regmap_' not in restore, 'restore now accesses regmap')
    check_sequence(function_body(code, 'adc5_gen3_remove'), 'CALL26 cancel_work_sync', 'CALL26 free_irq',
                   'add w1, w8, #0x51', 'CALL26 regmap_bulk_write', 'add w1, w8, #0x50',
                   'CALL26 regmap_bulk_write', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_write')
    return dict(completion_offset=56, conversion_and_worker_mutex=88, irq_reads=[74, 72, 70],
                fault_bit=7, fault_writes=[[78, 1], [80, 0], [229, 1]],
                worker_write_offsets=[76, 80, 229], remove_write_offsets=[81, 80, 229],
                restore_registers_irq=True, original_window_restored_verified=False,
                completion_identity_verified=False)


def replay_irq(done, thermal, fault, fail_at=None):
    """Replay a single matched IRQ. Return attempted operations, never perform I/O."""
    for value, limit in ((done, 256), (thermal, 65536), (fault, 256)):
        require(type(value) is int and 0 <= value < limit, 'invalid IRQ status')
    events = []
    for offset, condition, action in ((0x4a, done & 1, 'complete'), (0x48, thermal, 'queue'),
                                      (0x46, fault & 128, None)):
        events.append(('read', offset))
        if fail_at == offset:
            return events
        if condition and action:
            events.append((action,))
    if fault & 128:
        for offset, value in ((0x4e, 1), (0x50, 0), (0xe5, 1)):
            events.append(('write', offset, value))
            if fail_at == offset:
                return events
    require(fail_at is None, 'unreachable failure')
    return events
