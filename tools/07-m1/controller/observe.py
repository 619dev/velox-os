"""Offline only. Check pinned code and data, never initiate a measurement."""
import hashlib
import json
from pathlib import Path
import re
import struct

if __package__:
    from .effects import audit as effects_audit
    from .cache import audit as cache_audit
    from .recovery import audit as recovery_audit
    from .protection import audit as protection_audit
    from .peripheral import completion_path, peripheral_path
    from .callbacks import adc_callbacks, switch_callbacks
    from .charge import command, require, check_sequence, function_body, rodata, pointer_table
else:
    from effects import audit as effects_audit
    from cache import audit as cache_audit
    from recovery import audit as recovery_audit
    from protection import audit as protection_audit
    from peripheral import completion_path, peripheral_path
    from callbacks import adc_callbacks, switch_callbacks
    from charge import command, require, check_sequence, function_body, rodata, pointer_table


def feedback_value(word):
    """Replay Gen3 default scaling only. No board-level current unit is asserted."""
    require(type(word) is int and 0 <= word <= 0xffff and word != 0x8000, 'invalid ADC word')
    raw = word if word < 0x8000 else word - 65536
    # Both signed divisions truncate independently toward zero.
    magnitude = (abs(raw) * 1875000 // 28900) * 100 // 32
    return -magnitude if raw < 0 else magnitude


def wired_ma(raw):
    """Model a successful signed current reply, excluding 32-bit rounding overflow."""
    require(type(raw) is int and -(2**31) + 500 <= raw < 2**31 - 500, 'invalid current')
    return (-1 if raw < 0 else 1) * ((abs(raw) + 500) // 1000)


def notifier_owner(code, address, name="oplus_get_audio_switch_status"):
    # Two local functions have the same name but use different notifier heads.
    matches = re.findall(r'^([a-f0-9]+) <' + re.escape(name) + '>:\n((?:[^\n]+\n)*)', code, re.M)
    selected = [(int(pc, 16), ' '.join(body.split())) for pc, body in matches
                if re.search(r'ADD_ABS_LO12_NC\s+' + re.escape(address) + r'\s', body)]
    require(len(selected) == 1, 'ambiguous notifier')
    return selected[0]


def replay_status(result, *, request=None, setter_result=0):
    """One query, optionally interrupted by a setter before the cache read. No wrap or other writers."""
    for value in (result, setter_result):
        require(type(value) is int and -2**31 <= value < 2**31, 'invalid notifier result')
    require(request is None or (type(request) is int and request in (0, 1)), 'invalid switch request')
    queried = result != 0x200
    written = request is not None and setter_result != 0
    cached = request if written else result if queried else None
    return dict(query_advanced=queried, setter_advanced=written, cache_write=cached,
                returned=cached if queried else -14)


def status_path(charger, switch):
    check_sequence(function_body(switch, 'wcd_usbss_probe'), 'ADD_ABS_LO12_NC .text+0x3920 ',
                   'add x0, x22, #0x320 ', 'str x8, [x22, #800]', 'CALL26 register_chg_glink_notifier')
    check_sequence(function_body(switch, 'typec_switch_chg_event_changed'),
                   'subs x19, x0, #0x320 ', 'cbnz x0, 3958 ', 'mov w0, #0xffffffea ', 'cmp x20, #0x2 ', 'b.cs 3994 ',
                   '<typec_switch_to_fast_charger>', 'mov w0, #0x1 ', 'b 3948 ', '3994: ', 'b.ne 39a4 ', '<typec_switch_get_status>')
    check_sequence(function_body(switch, 'wcd_usbss_switch_update'),
                   'str w8, [x0, #432]', 'str wzr, [x8, #572]', 'str w9, [x8, #572]')
    check_sequence(function_body(switch, 'wcd_usbss_sdam_notifier_handler'),
                   'CALL26 nvmem_cell_read', 'mov x19, x0 ', 'ldrb w8, [x19]', 'str w8, [x20, #572]')
    check_sequence(function_body(switch, 'typec_switch_get_status'),
                   'ldr x19, [x0, #8]', 'cbnz x19, 433c ', 'mov w0, #0x200 ', 'ret ', 'CALL26 mutex_lock',
                   'ldr w9, [x20, #572]', 'ldr w10, [x20, #432]', 'CALL26 mutex_unlock')
    head = '.bss+0xbb30'
    check_sequence(function_body(charger, 'register_chg_glink_notifier'),
                   'ADD_ABS_LO12_NC ' + head, 'CALL26 raw_notifier_chain_register')
    setter_pc, setter = notifier_owner(charger, head, 'oplus_set_audio_switch_status')
    check_sequence(setter, 'mov w19, w0 ', 'mov w1, w0 ', 'LDST64_ABS_LO12_NC .bss+0xbb48 ',
                   'CALL26 raw_notifier_call_chain', 'cbz w0, 139d2c ', 'ADD_ABS_LO12_NC .bss+0xbb40 ',
                   'CALL26 mutex_lock', 'ldr x8, [x23, #8]', 'str w19, [x23]', 'add x8, x8, #0x1 ',
                   'str x8, [x23, #8]', 'CALL26 mutex_unlock', '139d2c:', 'cmp x21, x8 ', 'b.cc 139d70 ')
    pc, getter = notifier_owner(charger, head)
    check_sequence(getter, 'mov w1, #0x2 ', 'CALL26 raw_notifier_call_chain', 'cmp w0, #0x200 ',
                   'b.eq 139bb0 ', 'ADD_ABS_LO12_NC .bss+0xbb40 ', 'mov w19, w0 ', 'CALL26 mutex_lock',
                   'ldr x8, [x23, #16]', 'str w19, [x23]', 'add x8, x8, #0x1 ', 'str x8, [x23, #16]',
                   'CALL26 mutex_unlock', '139bb0:', '139bb4:', 'cmp x21, x5 ', 'b.cc 139be8 ', 'mov w0, #0x5 ',
                   'CALL26 msleep', 'cmp w19, #0x32 ', 'b.ne 139bb4 ', 'mov w0, #0xfffffff2 ',
                   'b 139c0c ', '139be8:', 'ldr w0, [x20]', 'LDST32_ABS_LO12_NC .bss+0xbb40 ')
    call = 'bl %x <oplus_get_audio_switch_status>' % pc
    consumer = function_body(charger, 'oplus_dpdm_switch_set_switch_mode')
    check_sequence(consumer, call, 'tbnz w0, #10,', 'bl %x <oplus_set_audio_switch_status>' % setter_pc, call, 'tst w0, #0x7 ')
    check_sequence(consumer, 'and w8, w0, #0x80000001 ', 'cmp w8, #0x1 ')
    return dict(callbacks=switch_callbacks(charger, switch, pc, setter_pc),
                setter_offset=hex(setter_pc), shared_cache='.bss+0xbb40',
                setter_sequence_offset=8, getter_sequence_offset=16, cache_skip_exact=0x200, poll_count=50, sleep_ms=5, timeout_result=-14,
                callback_error=-22, request_identity_verified=False,
                masked_tests=consumer.count('tst w0, #0x7 '),
                sign_and_bit0_tests=consumer.count('and w8, w0, #0x80000001 '),
                notifier_head=head, event=2, callback='typec_switch_chg_event_changed',
                software_field_offsets=[432, 572], consumer='oplus_dpdm_switch_set_switch_mode',
                getter_offset=hex(pc), call_sites=consumer.count(call), mode_mask=7,
                standby_bit=10, physical_route_verified=False)


def current_path(code, driver):
    check_sequence(function_body(code, 'oplus_chg_vb_set_icl'),
                   'mov w25, #0x851f ', 'mov w20, w3 ', 'movk w25, #0x51eb, lsl #16',
                   'ldr w10, [x9, #12]', 'mul w10, w10, w20', 'smull x10, w10, w25',
                   'lsr x11, x10, #32', 'lsr x10, x10, #63', 'add w3, w10, w11, asr #5', 'blr x8')
    props = struct.unpack_from('<76I', rodata(driver), 0xf9b4)
    require(props.count(17) == 1 and props[3] == 17, 'USB current property')
    check_sequence(function_body(code, 'oplus_chg_8350_get_input_curr'),
                   'ldr x9, [x20, #648]', 'cmp w10, #0x11 ', 'stp wzr, w22, [sp, #12]',
                   'ldr w8, [x20, #668]', '<battery_chg_write>', 'tbnz w0, #31',
                   'ldr x8, [x20, #656]', 'mov w9, #0x1f4 ', 'ldr w8, [x8, w22, sxtw #2]',
                   'cneg w9, w9, le', 'add w8, w9, w8', 'mov w9, #0x4dd3 ',
                   'movk w9, #0x1062, lsl #16', 'smull x8, w8, w9', 'asr x8, x8, #38',
                   'add w8, w8, w8, lsr #31', 'str w8, [x19]')
    check_sequence(function_body(code, 'oplus_wired_get_ibus'), 'cbz x19, 15ed6c ',
                   'mov w1, #0xd3 ', 'CALL26 oplus_chg_ic_debug_get_func', 'blr x8',
                   'tbnz w0, #31, 15ed30 ', 'ldr w0, [sp, #4]', '15ed6c:', 'mov w0, #0xffffffed ')
    check_sequence(function_body(code, 'usb_psy_get_prop'), 'mov w20, w1', 'cmp w20, #0x11 ',
                   'b.eq 2db8 ', 'cmp w20, #0x26 ', '2db8:', 'CALL26 oplus_wired_get_ibus',
                   'b 2dc4 ', '2dc4: ', 'mov w8, w0 ', 'mov w9, #0x3e8 ', 'mov w0, wzr', 'mul w8, w8, w9', 'str w8, [x19]')
    check_sequence(function_body(code, 'oplus_monitor_charge_info_update_work'),
                   'mov w21, #0xb54 ', 'CALL26 oplus_wired_get_ibus', 'b 188b24 ', '188b24: ', 'str w0, [x20, x21]')
    require(b',wired_ibus_ma,' in driver.read_bytes(), 'missing telemetry unit')
    return dict(icl_ratio_divisor=100, function_id=211, usb_property=17, usb_index=3, rounded_divisor=1000,
                power_supply_multiplier=1000, property_name='CURRENT_NOW', limit_property=38,
                scales_negative_return=True, input_current_now_binding_verified=False, telemetry_label='wired_ibus_ma',
                raw_unit_inferred='uA', wired_unit_inferred='mA', independent_of_glink=False,
                calibration_verified=False, freshness_verified=False)


def conversion_effects(code):
    """Direct call sites in the converter, excluding helper and interrupt traffic."""
    check_sequence(function_body(code, 'adc5_gen3_probe'), 'ubfx w8, w8, #8, #5 ',
                   'stur w8, [x28, #-196]', 'ADD_ABS_LO12_NC .rodata.str1.1+0x54b ',
                   'CALL26 of_find_property', 'mov w8, #0x1 ', 'cmp x0, #0x0 ',
                   'cinc w8, w8, eq', 'stur w8, [x28, #-204]')
    body = function_body(code, 'adc5_gen3_do_conversion')
    def transfer(op, offset, count):
        return ('mov w3, #%#x ' % count, 'add w1, w8, #%#x ' % offset, 'CALL26 regmap_bulk_' + op)

    check_sequence(body, 'CALL26 mutex_lock', '<adc5_gen3_poll_wait_hs>',
                   *transfer('read', 0x4f, 7), 'ldrb w8, [x21, #12]', 'ldrb w11, [x21, #4]',
                   'orr w9, w9, w11, lsl #4', 'strb w8, [sp, #16]', 'ldr w8, [x21]',
                   'strb w8, [sp, #21]', 'strb w9, [sp, #19]',
                   *transfer('write', 0x4f, 7), *transfer('write', 0xe5, 1),
                   'mov w26, #0xa ', 'mov w1, #0xd ', 'CALL26 wait_for_completion_timeout',
                   'cbnz x0, 2a8 ', *transfer('read', 0x4a, 1), 'tbnz w8, #0, 2a8 ',
                   'subs w26, w26, #0x1 ', 'b.ne 24c ', 'mov w20, #0xffffff92 ', 'b 474 ',
                   '2a8:', *transfer('read', 0x5c, 2), 'cmp w8, #0x8, lsl #12', 'b.eq 424 ',
                   *transfer('write', 0x4b, 1), *transfer('write', 0x50, 1), *transfer('write', 0xe5, 1),
                   '424:', 'mov w1, #0x8000 ', 'mov w20, #0xffffffea ', 'b 474 ', '474:', 'CALL26 mutex_unlock')
    require(body.count('CALL26 regmap_bulk_write') == 5, 'unexpected ADC writes')
    return dict(completion=completion_path(code), callbacks=adc_callbacks(code),
                relative_write_offsets=[0x4f, 0xe5, 0x4b, 0x50, 0xe5], write_lengths=[7, 1, 1, 1, 1],
                wait_ticks=13, max_waits=10, tail_skipped_on=[-110, -22],
                isr_write_sites=function_body(code, 'adc5_gen3_isr').count('CALL26 regmap_bulk_write'),
                restoration_verified=False)


def thermal_trace(code, adc, section, funcs, scaler):
    check_sequence(function_body(code, 'adc5_gen3_probe'), 'cbz w1, 188c ', 'b.eq 18e0 ',
                   'and w1, w8, #0xff ', 'bfi w1, w10, #8, #5', 'CALL26 devm_thermal_of_zone_register')
    check_sequence(function_body(code, 'tm_handler_work'), 'mov w25, #0x1 ', 'CALL26 qcom_adc5_hw_scale',
                   'tbnz w0, #31, 231c ', 'ldr w8, [sp, #12]', 'strb w25, [x28, #132]',
                   'str w8, [x28, #128]', 'CALL26 thermal_zone_device_update')
    check_sequence(function_body(code, 'adc_tm_gen3_get_temp'), 'ldrb w8, [x19, #132]',
                   'cmp w8, #0x1 ', 'b.ne 80 ', 'ldr w8, [x19, #128]', 'strb wzr, [x19, #132]',
                   'str w8, [x1]', '80:', '<adc5_gen3_do_conversion>', 'CALL26 qcom_adc5_hw_scale')
    require('0000000000000298 0000000000001800 r adc5_chans_pmic' in command('nm', '-S', str(adc)),
            'Gen3 channel table extent')
    require(funcs[('.rodata', 0x6e8 + 8*25)] == ('.text', 0x1974), 'USB current scaler')
    check_sequence(function_body(scaler, 'qcom_adc5_gen3_scale_hw_calib_usb_in_current'),
                   '1974:', 'sxth w8, w2', 'smull x8, w8, w9', 'sdiv x8, x8, x10', 'str w8, [x3]')
    scales = [struct.unpack_from('<I', section, pos + 24)[0] for pos in range(0x298, 0x1a98, 32)]
    require(25 not in scales and scales[0x17] == 19 and scales[0xa1] == 20, 'Gen3 scale selection')
    return dict(cached_temperature_consumed=True, conversion_on_miss=True, gen3_slots=len(scales),
                usb_current_selector=25, gen3_usb_selector_matches=scales.count(25),
                charge_selector=scales[0xa1], independent_input_verified=False)


def adc_path(folder):
    adc = folder / 'qcom_spmi_adc5_gen3.ko'
    common = folder / 'qcom_vadc_common.ko'
    remote = folder / 'qti_glink_adc.ko'
    for path, compat in [(adc, 'qcom,spmi-adc5-gen3'), (remote, 'qcom,glink-adc')]:
        require('of:N*T*C' + compat in command('modinfo', '-F', 'alias', str(path)).splitlines(),
                'ADC binding')
    code = command('objdump', '-dr', str(adc))
    check_sequence(function_body(code, 'adc5_gen3_probe'), 'and x3, x8, #0xff ',
                   'lsl x10, x3, #5 ', 'ldr w27, [x8, #8]', 'stur w27, [x28, #-192]',
                   'cmn w10, #0x16 ', 'ldr w10, [x10, #24]', 'stur w10, [x28, #-168]')
    check_sequence(function_body(code, 'adc5_gen3_read_raw'), '<adc5_gen3_do_conversion>',
                   'ldr w0, [x20, #40]', 'ldr w1, [x20, #16]', 'CALL26 qcom_adc5_hw_scale')
    effects = conversion_effects(code)
    table = pointer_table(command('readelf', '-Wr', str(adc)))
    section = rodata(adc)
    entry = 0x298 + 32 * 0x17
    require(table[('.rodata', 0xc0)] == ('.rodata', 0x258) and
            table[('.rodata', 0x270)] == ('.rodata', 0x298) and
            table[('.rodata', entry)] == ('.rodata.str1.1', 0xeb), 'Gen3 table changed')
    require(re.search(r'\[\s*eb\]\s+iin_fb\s*$', command('readelf', '-p', '.rodata.str1.1', str(adc)), re.M),
            'wrong feedback label')
    require(re.search(r'\[\s*54b\]\s+qcom,ratiometric\s*$', command('readelf', '-p', '.rodata.str1.1', str(adc)), re.M),
            'wrong calibration property')
    full, = struct.unpack_from('<I', section, 0x260)
    prescale, scale = struct.unpack_from('<I12xI', section, entry + 8)
    ratio = struct.unpack_from('<II', rodata(common), 0x540 + 8*prescale)
    require((full, prescale, scale, ratio) == (28900, 10, 19, (32, 100)), 'ADC constants changed')
    funcs = pointer_table(command('readelf', '-Wr', str(common)))
    require(funcs[('.rodata', 0x6e8 + 8*scale)] == ('.text', 0x16c0), 'wrong calibration')
    scaler = command('objdump', '-dr', str(common))
    check_sequence(function_body(scaler, 'qcom_adc5_hw_scale'), '.rodata+0x540 ', '.rodata+0x6e8 ',
                   'ldr x9, [x9, w0, uxtw #3]', 'blr x9')
    check_sequence(function_body(scaler, 'qcom_vadc_scale_hw_calib_current'),
                   'sxth x10, w2', 'mov w11, #0x9c38 ', 'movk w11, #0x1c, lsl #16',
                   'smull x10, w10, w11', 'ldrsw x11, [x1, #8]', 'sdiv x10, x10, x11',
                   'mul x8, x10, x8', 'sdiv x8, x8, x9')
    check_sequence(function_body(command('objdump', '-dr', str(remote)), 'glink_adc_read_channel'),
                   'CALL26 pmic_glink_write', 'CALL26 wait_for_completion_timeout')
    return dict(module_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                               for p in (adc, common, remote)},
                spmi=dict(thermal=thermal_trace(code, adc, section, funcs, scaler), effects=effects, calibration_selector=2, physical_shunt_verified=False,
                          sense_point_verified=False, channel=0x717, scale=scale, prescale=prescale, ratio=ratio, full_scale=full,
                          numerator=1875000, signed_bits=16, conversion_writes_registers=True,
                          board_current_unit_verified=False, calibration_verified=False),
                smb1502_uses_glink=True, independent_measurement_verified=False, load_permitted=False)


if __name__ == '__main__':
    folder = Path('/input')
    driver = folder / 'oplus_chg_v2.ko'
    charger = command('objdump', '-dr', str(driver))
    switch = command('objdump', '-dr', str(folder / 'wcd_usbss_i2c.ko'))
    print(json.dumps(dict(status=status_path(charger, switch), wired=current_path(charger, driver),
                          effects=effects_audit(folder, charger), cache=cache_audit(folder, charger), recovery=recovery_audit(folder, switch), protection=protection_audit(folder, charger, switch),
                          peripheral=peripheral_path(folder, switch), adc=adc_path(folder / 'adc')), sort_keys=True, indent=2))
