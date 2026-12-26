"""Pinned vendor control flow and host-only interleaving models. No hardware I/O."""
import re

if __package__:
    from .charge import check_sequence, command, function_body, require
else:
    from charge import check_sequence, command, function_body, require


def completion_path(code):
    poll = function_body(code, 'adc5_gen3_poll_wait_hs')
    check_sequence(poll, 'mov w23, #0x96 ', 'b ec4 ', 'eac:', 'mov w0, #0x64 ', 'mov w1, #0x6e ',
                   'CALL26 usleep_range_state', 'subs w23, w23, #0x1 ', 'b.eq f68 ', 'ec4:',
                   'add w1, w8, #0x45', 'CALL26 regmap_bulk_read', 'tbnz w0, #31, f50 ',
                   'cmp w8, #0x1 ', 'b.ne eac ', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_read',
                   'tbnz w0, #31, f80 ', 'cbnz w8, eac ', 'mov w0, wzr', 'f68:', 'mov w0, #0xffffff92 ')
    convert = function_body(code, 'adc5_gen3_do_conversion')
    check_sequence(convert, 'mov w1, wzr', '<adc5_gen3_poll_wait_hs>', 'tbnz w0, #31, 3a4 ',
                   'mov x22, x19', 'str wzr, [x22, #56]!', 'add w1, w8, #0x4f',
                   'CALL26 regmap_bulk_write', 'add w1, w8, #0xe5', 'CALL26 regmap_bulk_write',
                   '24c:', 'mov x0, x22', 'CALL26 wait_for_completion_timeout', 'cbnz x0, 2a8 ',
                   'ldrh w8, [x8]', 'add w1, w8, #0x4a', 'CALL26 regmap_bulk_read',
                   'tbnz w8, #0, 2a8 ', 'b.ne 24c ', 'mov w20, #0xffffff92 ', 'b 474 ',
                   '2a8:', 'CALL26 jiffies_to_msecs', 'add w1, w8, #0x5c', 'CALL26 regmap_bulk_read')
    irq = function_body(code, 'adc5_gen3_isr')
    check_sequence(irq, 'cmp w12, w1', 'b.eq 1e3c ', '1e3c:', 'ldrh w8, [x9, x21]',
                   'add w1, w8, #0x4a', 'CALL26 regmap_bulk_read', 'tbz w8, #0, 1e6c ',
                   'add x0, x19, #0x38', 'CALL26 complete')
    require(convert.count('add w1, w8, #0x4a') == 1 and
            not any(name in poll + convert for name in ('synchronize_irq', 'disable_irq', 'free_irq')),
            'review completion validation')
    # Exhaust the direct offset references in this pinned disassembly. A
    # register alias or an implicit hardware clear cannot be ruled out here.
    offsets = re.findall(r'^\s*([0-9a-f]+):\s+[0-9a-f]{8}\s+add\s+w1, w[0-9]+, #0x(45|4a|4b)\b', code, re.M)
    require(offsets == [('274', '4a'), ('320', '4b'), ('ed8', '45'), ('1e50', '4a')],
            'review ADC status and clear sites')
    check_sequence(convert, 'b 474 ', '2a8:', 'add w1, w8, #0x4b', 'CALL26 regmap_bulk_write',
                   '474:', 'CALL26 mutex_unlock')
    require(poll.count('CALL26 regmap_bulk_read') == 2 and 'regmap_bulk_write' not in poll,
            'review handshake transactions')
    check_sequence(irq, '1e58:', 'tbnz w0, #31, 1f94 ', '1e5c:', 'ldrb w8, [sp, #12]',
                   '1e60:', 'tbz w8, #0, 1e6c ', '1e64:', 'add x0, x19, #0x38',
                   '1e68:', 'CALL26 complete')
    return dict(conditional_stale_wakes=dict(unconstrained=len(handshake_replays()),
                                             clear_only=len(handshake_replays(True)),
                                             drain_only=len(handshake_replays(False, True)),
                                             clear_and_drain=len(handshake_replays(True, True))),
                handshake_bulk_reads=2, timeout_skips_4b=True, hardware_clear_verified=False,
                handshake_window=0, handshake_checks=[[0x45, 1], [0xe5, 0]],
                max_polls=150, retry_sleep_us=[100, 110], reset_before_config_write=True,
                wait_success_rechecks_done=False, irq_drained_verified=False,
                stale_sample_observed=False, safe_retry_verified=False)


def retry_after_timeout(handshake, old_signal, *, new_irq=False, polled_done=False):
    """First conversion timed out. Inject one old completion, not just an IRQ edge.

    Signal origin is a test oracle. The driver sees only the shared count.
    An injected old completion assumes the handler already saw done bit 0 set.
    """
    require(old_signal in ('none', 'before_reset', 'before_trigger', 'during_wait'),
            'unknown signal phase')
    require(type(new_irq) is bool and type(polled_done) is bool, 'invalid IRQ flags')
    events = []
    for attempt, pair in enumerate(handshake):
        require(isinstance(pair, (tuple, list)) and len(pair) == 2 and
                all(type(v) is int and 0 <= v <= 255 for v in pair),
                'invalid handshake bytes')
        if tuple(pair) == (1, 0):
            break
        if attempt == 149:
            return ['handshake_timeout']
    else:
        raise ValueError('incomplete handshake')
    pending = []

    def complete(source):
        events.append(source)
        pending.append(source)

    if old_signal == 'before_reset':
        complete('old_complete')
    events.append('reset')
    pending.clear()
    if old_signal == 'before_trigger':
        complete('old_complete')
    events.append('trigger')
    if old_signal == 'during_wait':
        complete('old_complete')
    if new_irq:
        complete('new_complete')
    if pending:
        events.append('wake_' + pending[0])
    else:
        events.append('poll_done')
        if not polled_done:
            return events + ['timeout']
    return events + ['read_result']


def check_usb_attributes(controller):
    check_sequence(function_body(controller, 'dwc3_msm_update_interfaces'),
                   'ADD_ABS_LO12_NC .text.unlikely.+0x8d4 ', 'stp x21, x22, [x9, #-56]',
                   'ldrb w9, [x9, #5]', 'cmp w9, #0x1 ', 'ldr x9, [x8, #184]', 'cbnz x9, 84b4')
    check_sequence(function_body(controller, 'usb_audio_post_reset'),
                   'mov x19, x0 ', 'ldur x8, [x20, #-96]', 'ldr x8, [x8, #72]',
                   'cbnz x8, 914', 'add x0, x19, #0x30 ', 'mov w1, #0x2 ', 'CALL26 kobject_uevent')
    check_sequence(function_body(controller, 'mode_store'),
                   'CALL26 sysfs_streq', 'CALL26 sysfs_streq', 'bl 8a9c <dwc3_msm_set_role>')
    check_sequence(function_body(controller, 'dynamic_disable_store'),
                   'CALL26 kstrtobool', 'bl 3a08 <readl>', 'cmp w0, #0xf ',
                   'bl 3ce0 <dwc3_ext_event_notify>', 'CALL26 flush_work',
                   'CALL26 flush_work', 'CALL26 queue_work_on', 'strb w8, [x20, #2642]')


def data_path(controller, switch):
    check_usb_attributes(controller)
    probe = function_body(controller, 'dwc3_msm_probe')
    check_sequence(probe, 'ADD_ABS_LO12_NC .text+0x65b8 ', 'str x8, [x19, #696]',
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x25d9 ', 'CALL26 __of_parse_phandle_with_args',
                   'CALL26 of_device_is_available', 'tbz w0, #0, 52ac ', 'mov w8, #0x1 ',
                   'strb w8, [x22, #2641]', 'ADD_ABS_LO12_NC .text+0x7128 ',
                   'stp x8, x9, [sp, #56]', 'CALL26 usb_role_switch_register')
    check_sequence(function_body(controller, 'dwc3_msm_usb_role_switch_set_role'),
                   'CALL26 usb_role_switch_get_drvdata', 'mov w1, w19', '<dwc3_msm_set_role>')
    check_sequence(function_body(controller, 'dwc3_msm_set_role'), 'mov w22, w1', 'CALL26 mutex_lock',
                   'mov w8, w22', 'cmp w24, w22', 'b.ne 8bcc ', '8bcc:', 'cmp w8, #0x2 ',
                   'mov w8, #0x1 ', 'strb w8, [x19, #786]', 'b 8ca0 ', '8ca0:',
                   'CALL26 mutex_unlock', '<dwc3_ext_event_notify>')
    check_sequence(function_body(controller, 'dwc3_ext_event_notify'), 'CALL26 flush_work',
                   'ldrb w8, [x19, #786]', 'add x2, x19, #0x2a0', 'CALL26 queue_work_on')
    state = function_body(controller, 'dwc3_otg_sm_work')
    start = '<dwc3_otg_start_peripheral>'
    check_sequence(state, 'sub x19, x0, #0x2a0', 'tbnz w8, #3, 6c84 ', 'tbz w8, #0, 6d34 ',
                   'tbz w8, #1, 6ca4 ', 'CALL26 __pm_runtime_resume', 'tbnz w0, #31, 6d78 ',
                   'mov w1, #0x1 ', start, 'mov w8, #0x2 ', 'str w8, [x20, #56]',
                   'mov w1, wzr', start, 'mov w1, wzr', start)
    peripheral = function_body(controller, 'dwc3_otg_start_peripheral')
    check_sequence(peripheral, 'mov w21, w1', 'cbz w21, 75b8 ', 'ldrb w8, [x19, #2641]',
                   'cmp w8, #0x1 ', 'b.ne 7528 ', 'mov w0, wzr', 'mov w1, #0x1 ',
                   'CALL26 wcd_usbss_switch_update 7528:', 'mov w1, #0x4 ', 'add x0, x8, #0x10',
                   'CALL26 __pm_runtime_resume', '<dwc3_override_vbus_status>', 'CALL26 usb_redriver_notify_connect',
                   '75b8:', 'CALL26 usb_gadget_disconnect', 'b 7aa4 ', '79ec:', 'mov w1, #0x2 ',
                   'CALL26 usb_role_switch_set_role', 'b.ne 7a64 ', 'cbz x8, 7a64 ', 'tbnz w8, #1, 7a64 ',
                   'CALL26 usb_gadget_connect', 'b 7acc ', '7aa4:', 'b 7b10 ', '7ab4:',
                   'ldrb w8, [x19, #2641]', 'cmp w8, #0x1 ', 'b.ne 7acc ', 'mov w0, wzr',
                   'mov w1, wzr', 'CALL26 wcd_usbss_switch_update', '7b10:', 'b 7ab4 ')
    check_sequence(function_body(controller, 'dwc3_msm_vbus_notifier'),
                   'cmp w8, #0x5 ', 'b.cc 8df8 ', 'cbz x21, 8e18 ', 'mov w0, #0x1 ',
                   'mov w1, #0x1 ', 'b 8e20 ', '8e18:', 'mov w0, wzr', 'mov w1, wzr',
                   'CALL26 wcd_usbss_dpdm_switch_update')
    update = function_body(switch, 'wcd_usbss_switch_update')
    check_sequence(update, 'mov w19, w0', 'mov w20, w1', 'cmp w20, #0x1 ', 'b.eq 15cc ',
                   'cbnz w20, 203c ', 'bic w8, w9, w8', 'cbz w19, 1ea8 ', '15cc:',
                   'orr w9, w9, w20', '<wcd_usbss_pd_pu_enable>', 'mov w0, wzr',
                   '<wcd_usbss_standby_control_locked>', 'cbz w19, 1ec8 ',
                   '1ea8:', 'ldrb w8, [x0, #464]', 'cmp w8, #0x1 ', 'b.ne 2030 ',
                   'ldrb w8, [x0, #465]', 'cmp w8, #0x1 ', 'b.ne 2030 ', 'mov w0, wzr',
                   'b 2034 ', '1ec8:', 'mov w0, #0x1 ', 'mov w1, #0x1 ',
                   'CALL26 wcd_usbss_dpdm_switch_update', '2030:', 'mov w0, #0x1 ',
                   '2034:', 'mov w1, wzr', 'CALL26 wcd_usbss_dpdm_switch_update')
    check_sequence(function_body(switch, 'wcd_usbss_dpdm_switch_update'),
                   'tst w20, #0x1 ', 'mov w8, #0x18 ', 'csel w3, w8, wzr, ne',
                   'mov w1, #0x403 ', 'CALL26 regmap_update_bits_base', 'cbnz w0, 11c8 ',
                   'tst w19, #0x1 ', 'mov w1, #0x415 ', 'mov w2, #0x80 ',
                   'csel w3, w8, wzr, ne', 'CALL26 regmap_update_bits_base')
    return dict(role_work_offset=672, peripheral_role=2, wcd_flag_offset=2641,
                switch_on=[0, 1], switch_off=[0, 0], dpdm_on=[1, 1],
                dpdm_off_flags=[464, 465], dpdm_off_both_one=[0, 0], dpdm_off_other=[1, 0],
                enable_result_checked=False, runtime_path_verified=False, safe_supply_verified=False)


def check_usb_groups(path):
    """Driver +112 -> group list -> attributes -> mode and dynamic_disable stores."""
    rel = command('objdump', '-r', str(path))
    for name, entries in (('.data', ((0, '.rodata+0x690'), (0xb0, '.data'),
                                     (0x170, '.data+0x1c8'), (0x198, '.data+0x268'),
                                     (0x1e0, '.text+0x906c'), (0x280, '.text+0x9674'))),
                          ('.rodata', ((0x6a8, '.data+0x168'),))):
        section = rel.split('RELOCATION RECORDS FOR [' + name + ']:', 1)
        require(len(section) == 2, 'missing USB group section')
        rows = section[1].split('RELOCATION RECORDS FOR', 1)[0]
        for address, target in entries:
            symbol, _, offset = target.partition('+')
            expected = re.escape(symbol) + (r'\+0x0*' + offset[2:] if offset else '')
            require(re.search(rf'^{address:016x}\s+R_AARCH64_ABS64\s+{expected}\s*$', rows, re.M),
                    f'USB attribute relocation {address:x}')


def peripheral_path(folder, switch):
    path = folder / 'dwc3_msm.ko'
    check_usb_groups(path)
    require(re.search(r'\[\s*25d9\]\s+qcom,wcd_usbss\s*$',
                      command('readelf', '-p', '.rodata.str1.1', str(path)), re.M), 'WCD property')
    return data_path(command('objdump', '-dr', str(path)), switch)


def handshake_replays(clear_latch=False, drain_handler=False):
    """Bounded counterexamples, not a PMIC simulation.

    Old done asserts after the final unsuccessful poll. Assume no further old
    assertions after readiness. Interleave one IRQ read and its later complete()
    with one retry. No new completion occurs during this interval.
    """
    from itertools import combinations

    main = ('ready_45', 'idle_e5', 'reset', 'configure', 'trigger', 'wait')
    outcomes = []
    for read, signal in combinations(range(len(main) + 2), 2):
        schedule = list(main)
        schedule.insert(read, 'irq_read')
        schedule.insert(signal, 'irq_return')
        latched, sampled, pending, woke = True, False, False, False
        for event in schedule:
            if event == 'irq_read':
                sampled = latched
            elif event == 'irq_return':
                pending = sampled
            elif event == 'idle_e5':
                if clear_latch:
                    latched = False
                if drain_handler and read < schedule.index(event) < signal:
                    break  # A drain would wait for the in-flight handler.
            elif event == 'reset':
                pending = False
            elif event == 'wait':
                woke = pending
        else:
            if woke:
                outcomes.append(schedule)
    return outcomes
