"""Build-specific regcache and named IIO evidence. Never touch a device."""
import json
import re
import struct

if __package__:
    from .charge import check_sequence, command, function_body, require
    from .protection import diagnostics, transfer_result
else:
    from charge import check_sequence, command, function_body, require
    from protection import diagnostics, transfer_result


def verify_visibility(image):
    """Pinned power_supply attribute group and ARM64 is_visible callback."""
    require(struct.unpack_from('<Q', image, 0x121f088)[0] == 0xffffffc008000000+0xad83ac,
            'visibility callback')
    groups = {
        # Bound index, look up an 88-byte entry, reject absent names. TYPE (64) is special.
        0xad83b8: (0x7101305f, 0x54000582, 0x52800b08, 0x9000b469, 0x912b6129,
                   0x9ba87c48, 0xf8686928, 0xb4000268, 0x7101005f, 0x54000061, 0x52802480),
        # Walk desc->properties, returning zero on a miss.
        0xad83e8: (0xf9404c00, 0xf9400008, 0xf9401509, 0xb4000169, 0xf940110a,
                   0xaa1f03ec, 0x5280002b, 0xb86c794c, 0x6b02019f, 0x54000120,
                   0x93407d6c, 0x1100056b, 0xeb0c013f, 0x54ffff48, 0x2a1f03e0),
        # Optional property_is_writeable callback, then 0644 for positive results, 0444 otherwise.
        0xad8430: (0xf9402108, 0xb4fffd68, 0x2a0203e1),
        0xad8454: (0xd63f0100, 0x52803488, 0x7100001f, 0x52802480, 0x1a80c100),
    }
    for offset, expected in groups.items():
        require(struct.unpack_from(f'<{len(expected)}I', image, offset) == expected,
                f'power visibility at {offset:x}')


def kernel_types(image):
    # BTF from this boot image, not a host kernel header.
    start = 0x168fb08
    magic, version, _, header, _, size, strings, length = struct.unpack_from('<HBB5I', image, start)
    base = start + header + strings
    require((magic, version) == (0xeb9f, 1) and size == strings and base + length <= len(image), 'kernel BTF')

    def name(index):
        require(index < length, 'BTF string offset')
        return image[base+index:image.index(0, base+index, base+length)].decode()

    def fields(pos, label, expected, kind=4):
        key, info, width = struct.unpack_from('<III', image, pos)
        require(name(key) == label and info >> 24 == kind, 'BTF ' + label)
        found = {}
        for i in range(info & 65535):
            if kind == 4:
                field, _, value = struct.unpack_from('<III', image, pos+12+i*12)
            else:
                field, value = struct.unpack_from('<II', image, pos+12+i*8)
            found[name(field)] = value
        for field, offset in expected.items():
            require(found.get(field) == offset * (8 if kind == 4 else 1), 'BTF ' + field)
        return width

    fields(0x16940b0, 'completion', dict(done=0, wait=8))
    fields(0x1694598, 'work_struct', dict(data=0, entry=8, func=24))
    fields(0x169b64c, 'delayed_work', dict(work=0, timer=48, wq=104))
    fields(0x16c5638, '', dict(WORK_STRUCT_PENDING_BIT=0, WORK_STRUCT_INACTIVE_BIT=1,
                              WORK_STRUCT_PWQ_BIT=2, WORK_STRUCT_LINKED_BIT=3), kind=6)
    verify_visibility(image)
    fields(0x179ca50, 'power_supply_desc', dict(name=0, properties=32, num_properties=40,
           get_property=48, set_property=56, property_is_writeable=64))
    stride = fields(0x17c3530, 'power_supply_attr', dict(prop_name=0, attr_name=8, dev_attr=40))
    props = {4: 'ONLINE', 12: 'VOLTAGE_NOW', 8: 'VOLTAGE_MAX', 17: 'CURRENT_NOW',
             16: 'CURRENT_MAX', 38: 'INPUT_CURRENT_LIMIT', 65: 'USB_TYPE', 52: 'TEMP', 64: 'TYPE'}
    fields(0x179cc04, 'power_supply_property', {'POWER_SUPPLY_PROP_'+v: k for k, v in props.items()}, kind=6)
    require(stride == 88, 'power attribute stride')
    for index, label in props.items():
        pos = 0x21650b0+(index-17)*stride
        offset = struct.unpack_from('<Q', image, pos)[0]-0xffffffc008000000
        literal = label.encode()+b'\0'
        require(offset > 0 and image.startswith(literal, offset) and image.startswith(literal, pos+8),
                'power attribute '+label)
    fields(0x177fc74, 'regmap_format', dict(reg_bytes=8, pad_bytes=16, val_bytes=32,
                                           format_reg=48, format_val=56, parse_val=64))
    fields(0x17e823c, 'iio_map', dict(adc_channel_label=0, consumer_dev_name=8, consumer_channel=16))
    # PMK8550 parent config, extended bus and child SDAM callback slots.
    require(fields(0x1769398, 'regmap_bus', dict(read=56, max_raw_read=112)) == 144, 'SPMI bus width')
    fields(0x17effec, 'nvmem_device', dict(read_only=944, nkeepout=1056, reg_write=1072,
                                          wp_gpio=1088, priv=1096))
    fields(0x1768030, 'nvmem_config', dict(reg_read=88, reg_write=96))
    fields(0x168fb20, 'tracepoint', dict(key=8, funcs=64))
    fields(0x168fe48, 'trace_event_call', {'class': 16, 'flags': 112})
    fields(0x168fd58, 'trace_event_class', dict(system=0, probe=8, perf_probe=16, reg=24))
    fields(0x16a6420, 'bpf_raw_event_map', dict(tp=0, bpf_func=8, num_args=16, writable_size=20))
    fields(0x175e320, 'regmap_config', dict(reg_bits=8, disable_locking=80, lock=88, unlock=96,
                                          use_hwlock=300, use_raw_spinlock=301, fast_io=168, use_single_read=273,
                                          reg_stride=12, reg_base=20, pad_bits=24, val_bits=28, cache_type=236, num_reg_defaults=232,
                                          volatile_reg=48, use_single_write=274))
    fields(0x177f8e4, 'regmap', dict(work_buf=88, format=96, defer_caching=512, reg_stride=540, cache_dirty=608, no_sync_defaults=609,
                                   cache_bypass=581, patch_regs=624, reg_defaults=584,
                                   cache_ops=552, volatile_reg=392, use_single_write=629))
    fields(0x177fd90, 'regcache_ops', dict(name=0, type=8, read=40, write=48, sync=56, drop=64))
    fields(0x175e7d4, 'regcache_type', dict(REGCACHE_RBTREE=1), 6)
    addr = 0xffffffc008000000
    label, kind, read, write, sync, drop = struct.unpack_from('<QI28xQQQQ', image, 0x213e6f8)
    require(image.startswith(b'rbtree\0', label-addr) and kind == 1 and
            [v-addr for v in (read, write, sync, drop)] == [0x8e11e0, 0x8e12dc, 0x8e180c, 0x8e18d8], 'cache ops')


def sync_trace(body):
    check_sequence(body, '8d998c:', 'ldp x10, x8, [x21, #48]', 'stp x10, x8, [x20, #392]',
                   '8dfd50:', 'bl 0x8d8f08', 'tbz w0, #0, 0x8dfd9c', 'mov w0, #0xffffffea ',
                   '8dfd9c:', 'ldr x8, [x8, #40]', 'blr x8',
                   '8dfe60:', 'bl 0x8d8f08', 'tbz w0, #0, 0x8dfea0', 'mov w0, wzr',
                   '8dfea0:', 'ldr x8, [x8, #48]', 'blr x8')
    check_sequence(body, '8dfeec:', 'ldrb w22, [x19, #581]', 'ldrb w8, [x19, #608]',
                   'cmp w8, #0x1 ', 'b.ne 0x8dfffc', 'ldr w9, [x19, #624]',
                   'strb w8, [x19, #581]', 'cbz w9, 0x8dffbc', 'bl 0x8db438', 'cbnz w0, 0x8e0100',
                   '8dffbc:', 'strb wzr, [x19, #581]', 'ldr x8, [x8, #56]', 'blr x8',
                   'cbnz w0, 0x8e0010', 'b 0x8e000c', '8e000c:', 'strb wzr, [x19, #608]',
                   '8e0010:', 'strb w22, [x19, #581]', 'strb wzr, [x19, #609]',
                   'mov w22, w0', 'bl 0x8deac8', 'mov w0, w22', '8e0100:', 'b 0x8e0010',
                   '8e07e8:', 'mov w8, #0x101 ', 'strh w8, [x19, #608]')
    check_sequence(body, '8e0c0c:', 'ldrb w8, [x19, #629]', 'tbz w8, #0, 0x8e0dac',
                   '8e0c80:', 'strb w28, [x19, #581]', 'bl 0x8db438', 'strb wzr, [x19, #581]',
                   'cbnz w0, 0x8e0fb8', '8e0c9c:', 'add x27, x27, #0x1 ', 'tbz w9, #0, 0x8e0c9c',
                   'bl 0x8d8c40', 'ldrb w8, [x19, #609]', 'b.ne 0x8e0c80',
                   'ldr x1, [x19, #584]', 'bl 0x6bd7e0', 'cbz x0, 0x8e0c80',
                   'cmp w25, w8', 'b.ne 0x8e0c80', 'b 0x8e0c9c',
                   '8e180c:', 'bl 0xfa75f4', 'bl 0x8deac8', 'ret', 'bl 0x8e0c0c',
                   'cbnz w8, 0x8e18cc', 'bl 0xfa763c', '8e18cc:', 'mov w0, w8')
    check_sequence(body, '8da4a4:', 'ldr x8, [x0, #88]', 'add x22, x8, x9', 'add x2, x22, x21',
                   'bl 0x8dde88', 'cbnz w0, 0x8da518', 'add x0, x22, x21', 'blr x8', 'str w8, [x19]',
                   '8dd9ec:', 'bl 0x8dfd50', 'cbz w0, 0x8dda28', '8ddb2c:', 'blr x8',
                   'cbnz w0, 0x8dda28', 'ldrb w8, [x20, #581]', 'tbnz w8, #0, 0x8ddb54',
                   'bl 0x8dfe60', 'mov w0, wzr')


def named_trace(folder, charger):
    diagnostics(folder / 'oplus_chg_v2.ko', {0xaf7f: 'io-channel-names', 0x6827: 'vph_pwr',
                                             0xfad91: 'vbat_sns_qbg'})
    diagnostics(folder / 'oplus_chg_v2.ko', {0x59151: 'shell_back'})
    check_sequence(function_body(charger, 'oplus_comm_check_shell_temp'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x59151 ', 'CALL26 thermal_zone_get_zone_by_name')
    # The work name is not evidence of measurement. Check what its body actually calls.
    check_sequence(function_body(charger, 'battery_chg_probe'), 'ADD_ABS_LO12_NC .text+0x1bacc0 ',
                   'str x8, [x19, #2480]', 'CALL26 init_timer_key')
    worker = function_body(charger, 'oplus_vbus_enable_adc_work')
    check_sequence(worker, '1bacc0:', 'mov w0, #0x1 ', '<oplus_chg_disable_charger>',
                   'mov w0, #0x1 ', '<oplus_chg_suspend_charger>', 'ret')
    require(worker.count(' bl ') == 2 and ' blr ' not in worker, 'review VBUS ADC worker')
    init = function_body(charger, 'oplus_subboard_temp_iio_init')
    for name, off, slot, branch in [('vph', '6827', 5456, '1bf008'), ('vbat', 'fad91', 5464, '1bf078')]:
        ref = 'ADD_ABS_LO12_NC .rodata.str1.1+0x' + off + ' '
        check_sequence(init, 'ADD_ABS_LO12_NC .rodata.str1.1+0xaf7f ', ref,
                       'CALL26 of_property_match_string', 'tbnz w0, #31, '+branch+' ',
                       ref, 'CALL26 iio_channel_get', f'str x0, [x19, #{slot}]')
        check_sequence(function_body(charger, name + '_show'), f'ldr x0, [x8, #{slot}]',
                       'CALL26 iio_read_channel_processed', 'tbnz w0, #31')
    device = folder / 'device_info.ko'
    diagnostics(device, {0x2b0: 'vph_pwr_voltage_sub'})
    check_sequence(function_body(command('objdump', '-dr', str(device)), 'devinfo_read_func'),
                   'ADD_ABS_LO12_NC .rodata.str1.1+0x2b0 ', 'CALL26 iio_channel_get',
                   'b.cs e80 ', 'CALL26 iio_read_channel_processed', 'tbnz w0, #31, e8c ',
                   'CALL26 iio_channel_release')
    return json.loads((folder / 'protection/adc-names.json').read_text())


def audit(folder, charger):
    dump = command('objdump', '-s', '-j', '.data', str(folder / 'wcd_usbss_i2c.ko'))
    require(re.search(r'^ 0f50 00000000 00000000 ce010000 01000000 ', dump, re.M) and
            re.search(r'^ 0f80 00010100 ', dump, re.M), 'WCD regmap config')
    require(' 0e70 00000000 00000000 10000000 00000000 ' in dump and
            ' 0e80 00000000 00000000 00000000 08000000 ' in dump, 'WCD register and value widths')
    for row in ('02c0 a0000000 08000000 a1000000 00000000', '09d0 03040000 98000000',
                '0a60 15040000 c0000000', '0a80 19040000 0d000000'):
        require(' '+row+' ' in dump, 'review WCD default '+row)
    return dict(selected_defaults={'0xa1': 0, '0x403': 0x98, '0x415': 0xc0, '0x419': 0x0d},
                backend='rbtree', defaults=462, single_write=True, skip_defaults_on_mark_dirty=True,
                dirty_retained_on_sync_error=True, cache_fill_error_ignored=True,
                named_adc=named_trace(folder, charger), fresh_input_verified=False, load_permitted=False)


def replay_sync(entries, *, marked, fail_at=None):
    """One dirty pass, no patches, only present writable entries. Never issue writes."""
    require(type(marked) is bool and (fail_at is None or type(fail_at) is int), 'bad sync state')
    attempted = []
    for reg in sorted(entries):
        value, default = entries[reg]
        require(type(reg) is int and 0 < reg < 0x4ec and type(value) is int and 0 <= value <= 255 and
                (default is None or type(default) is int and 0 <= default <= 255), 'invalid cache entry')
        if marked and value == default:
            continue
        attempted.append(reg)
        if reg == fail_at:
            break
    require(fail_at is None or fail_at in attempted, 'failure outside attempted writes')
    return dict(attempted=attempted, dirty=fail_at is not None, no_sync_defaults=False,
                physical_open_verified=False)


def replay_stale(attempts, previous, *, volatile, fill_ok):
    """One cache miss followed by a lookup. Assume an unchanged scratch byte on zero messages."""
    require(type(previous) is int and 0 <= previous <= 255 and type(volatile) is type(fill_ok) is bool,
            'bad scratch state')
    result = transfer_result('read', attempts)
    stale = not result['complete'] and result['callback_status'] == 0
    return dict(status=result['callback_status'], possible_stale_sample=previous if stale else None,
                possible_stale_hit=stale and not volatile and fill_ok, release_allowed=False)


def replay_write_read(cache, register, value, writes, lookup, reads, *, bypass=False, fallback=None):
    """Synthetic formatted WCD write followed by a normal lookup on the same map.

    Assume a writable nonvolatile target, successful cache operations and no
    intervening scratch writes. For -524 pass a separate list of retry results,
    or an empty list to inject allocation failure before the fallback bus call.
    """
    require(type(bypass) is bool and type(cache) is dict, 'invalid cache state')
    for reg, byte in [*cache.items(), (register, value)]:
        require(type(reg) is int and 0 < reg < 0x4ec and type(byte) is int and 0 <= byte <= 255,
                'invalid WCD entry')
    require(type(lookup) is int and 0 < lookup < 0x4ec, 'invalid lookup')
    result = transfer_result('write', writes)
    status = result['callback_status']
    alternate = status == -524
    if alternate:
        require(isinstance(fallback, (list, tuple)), 'missing fallback outcome')
        result = (transfer_result('write', fallback) if fallback else
                  dict(callback_status=-12, complete=False))
        status = result['callback_status']
    else:
        require(fallback is None, 'unexpected fallback')
    entries = cache.copy()
    dropped = []
    if not bypass:
        entries[register] = value
        if status and not alternate:
            for reg in (register, register+1):
                if reg in entries:
                    dropped.append(reg)
                    del entries[reg]
    hit = lookup in entries
    require(hit == (len(reads) == 0), 'lookup transfer mismatch')
    sample = entries.get(lookup)
    if not hit:
        # On a zero-count retry the previous formatted byte may survive.
        sample = replay_stale(reads, value, volatile=False, fill_ok=True)['possible_stale_sample']
    return dict(fallback=alternate, write_status=status, write_complete=result['complete'], dropped=dropped,
                cache_hit=hit, possible_reused_byte=sample, release_allowed=False)


def replay_refill(previous, reads, incoming, *, fill_ok=True):
    """A dropped byte in an existing node, normal cacheable read and next lookup.

    Only a complete bus transfer supplies incoming. On a false success model
    the case in which the work buffer still contains previous.
    """
    require(type(previous) is int and 0 <= previous <= 255 and type(fill_ok) is bool, 'bad refill')
    transfer = transfer_result('read', reads)
    if transfer['complete']:
        require(type(incoming) is int and 0 <= incoming <= 255, 'missing transfer byte')
    else:
        require(incoming is None, 'unexpected transfer byte')
    status = transfer['callback_status']
    parsed = None if status else (incoming if transfer['complete'] else previous)
    valid = not status and fill_ok
    return dict(read_status=status, parsed=parsed, next_hit=valid, next_value=parsed if valid else None,
                possible_stale_hit=valid and not transfer['complete'], release_allowed=False)
