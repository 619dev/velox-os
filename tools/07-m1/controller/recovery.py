"""Pinned ARM64 regmap and WCD reset paths. Static inspection and synthetic replay only."""
import hashlib
import re
import struct

if __package__:
    from .cache import kernel_types, sync_trace
    from .charge import check_sequence, command, function_body, require
    from .protection import transfer_result
else:
    from cache import kernel_types, sync_trace
    from charge import check_sequence, command, function_body, require
    from protection import transfer_result


START, END = 0x8d8000, 0x8e2000
EXPORTS = {'__devm_regmap_init_spmi_ext': (0x1605fbc, 0x8e4000),
           'spmi_ext_register_read': (0x161b400, 0x955d1c),
           'spmi_ext_register_readl': (0x161b40c, 0x955d6c),
           'nvmem_cell_read': (0x1615c70, 0xc5ba14), 'regmap_bulk_read': (0x16187b4, 0x8de518),
           'regmap_raw_read': (0x161894c, 0x8ddbfc),
           'kmemdup': (0x15fae5c, 0x2dcf44), 'kfree': (0x15fac70, 0x2ed2c8),
           '__kmalloc': (0x15f2bb8, 0x2ece34),
           'i2c_get_dma_safe_msg_buf': (0x1611f14, 0xa6ee00),
           'i2c_put_dma_safe_msg_buf': (0x1611f98, 0xa6ee68), 'memcpy': (0x15fb654, 0xf8a820),
           'irq_to_desc': (0x16134f8, 0x138278), '_find_first_bit': (0x15f37c4, 0x6bd884),
           'enable_irq': (0x15f7c4c, 0x13acd0), 'handle_edge_irq': (0x15f914c, 0x13fc98),
           'irq_chip_retrigger_hierarchy': (0x16131c8, 0x141440), '__tasklet_schedule': (0x15f3368, 0xb3a8c),
           'free_irq': (0x15f8570, 0x13b324),
           'geni_se_rx_dma_prep': (0x15f8bf4, 0x7d90fc), 'geni_se_rx_dma_unprep': (0x15f8c00, 0x7d9288),
           'geni_se_rx_init_dma': (0x15f8c0c, 0x7d90a8), 'geni_se_tx_dma_prep': (0x15f8c24, 0x7d8f50),
           'geni_se_tx_dma_unprep': (0x15f8c30, 0x7d9250), 'geni_se_tx_init_dma': (0x15f8c3c, 0x7d8efc),
           'thermal_zone_device_disable': (0x161be98, 0xada464),
           'thermal_zone_device_unregister': (0x161bec8, 0xadbf08),
           'thermal_zone_device_update': (0x161bed4, 0xada520),
           'cancel_delayed_work_sync': (0x15f458c, 0xcf348),
           'ida_alloc_range': (0x15f950c, 0xf92c40), 'dev_set_name': (0x160db94, 0x8a56b4),
           'device_register': (0x160deb8, 0x8a5730), 'thermal_zone_device_enable': (0x161bea4, 0xada3b4),
           'thermal_of_zone_unregister': (0x161be74, 0xae0aa4),
           '__i2c_transfer': (0x15f2960, 0xa6dff4), 'i2c_transfer': (0x15f9494, 0xa6e7bc),
           'devm_thermal_of_zone_register': (0x160ee3c, 0xae13c0), 'thermal_of_zone_register': (0x161be68, 0xae0b04),
           'thermal_zone_device_register_with_trips': (0x161bebc, 0xadb6f4),
           'thermal_zone_get_zone_by_name': (0x161bf04, 0xadc138),
           'iio_channel_get': (0x16122d4, 0xc25ddc), 'iio_map_array_register': (0x16123c4, 0xc25848),
           'regcache_sync': (0x16185f8, 0x8dfeec), 'regcache_mark_dirty': (0x16185ec, 0x8e07e8),
           'regmap_read': (0x1618970, 0x8dd8ec), 'regmap_update_bits_base': (0x16189ac, 0x8dcb24)}


def board_sense_names(blob):
    # Raw DT strings include labels and node names as well as property keys.
    pattern = re.compile(rb'shunt|r[-_]?sense|r[-_]?sns|sense[-_]?(?:res|r[-_])|'
                         rb'(?:usb|vbus|ibus|iin|usbin|input|wired)[-_]?(?:ocp|ovp|over[-_]?current|fuse|protect|cutoff|resist|sample|ilim|r[-_]?det|cali|det[-_]?r|adc|rsh)|'
                         rb'(?:ocp|ovp|protect)[-_]?(?:usb|vbus|wired|iin)|(?:micro|milli)[-_]?ohm|'
                         rb'(?:ibus|iin|usbin|usb[-_]in)[-_]?(?:gain|scale|ratio|adc|fb|imon|trim|calib|sense|shunt)',
                         re.I)
    return {m.group() for m in re.finditer(rb'[ -~]{4,}', blob)
            if m.group() != b'earsense,tx-rx-num' and pattern.search(m.group())}


def check_board_sense(folder):
    for suffix, count, expected in (('dtb', 6, set()), ('dtbo', 24, {b'pm8550b_iin_fb'})):
        trees = list(folder.glob('*.' + suffix))
        require(len(trees) == count, 'review raw board inventory')
        for tree in trees:
            require(board_sense_names(tree.read_bytes()) == expected,
                    'review input sensing labels in ' + tree.name)


def sense_literals(kernel):
    # Scan printable strings only. Keep real occurrences of rsense inside driver names
    # but exclude the unrelated network statistics field CarrierSenseErrors.
    pattern = re.compile(rb'shunt|rsense|sense[-_ ]?resist|iin_fb|ibus_adc|usbin[-_]imon|'
                         rb'r_sns|ibus_sense|iin_ratio|ibus_ratio', re.I)
    return [m.group() for m in re.finditer(rb'[ -~]{5,}', kernel)
            if m.group() != b'CarrierSenseErrors' and pattern.search(m.group())]


def stage_kernel(kernel, dest):
    """Resolve both signed PREL32 offsets relative to their own entry fields."""
    require(len(kernel) >= END and kernel[56:60] == b'ARMd', 'wrong ARM64 kernel')
    for name, (slot, entry) in EXPORTS.items():
        require(slot + 4 <= len(kernel), 'short kernel export')
        value, label = struct.unpack_from('<ii', kernel, slot-4)
        require(slot-4+value == entry and 0 < slot+label < len(kernel)
                and kernel.startswith(name.encode()+b'\0', slot+label), 'kernel export ' + name)
    # The tasklet scheduled at 0x13e3d0 uses this static object. Pin its initial
    # callback to the same kernel image base, without interpreting runtime pointers.
    require(struct.unpack_from('<Q', kernel, 0x20a8850+24)[0] == 0xffffffc008000000 + 0x13e434,
            'IRQ resend tasklet callback')
    require(kernel.startswith(b'thermal_zone%d\0', 0x151c00e), 'thermal device name')
    lower = kernel.lower()
    require(not any(term in lower for term in (b'input_current_now', b'oplus_usb_node_add',
                b'oplus_usb_node_delete', b'vbus_ocp', b'usbin_ocp', b'usbin_shunt', b'vbus_fuse',
                b'ibus_sample_resistor', b'input_shunt_uohm', b'current_sense_resistor')),
            'review kernel USB attribute or protection provider')
    del lower
    require(not sense_literals(kernel), 'review kernel input feedback strings')
    kernel_types(kernel)
    require(kernel.startswith(b'io-channel-names\0', 0x14c33db) and
            kernel.startswith(b'io-channel-ranges\0', 0x15aa7ea), 'IIO property names')
    # Only aligned, immediate B/BL instructions in this image prefix. No indirect calls inferred.
    sites = []
    for i, (word,) in enumerate(struct.iter_unpack('<I', memoryview(kernel)[:0x1000000])):
        if word & 0x7c000000 == 0x14000000:
            target = (i + ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000) * 4
            if target in (0xc25848, 0xc25a70):
                sites.append((i*4, target))
    require(sites == [(0xc25a9c, 0xc25848)], 'review direct IIO map registrations')
    dest.with_name('mapping.bin').write_bytes(kernel[0xc25800:0xc26800])
    dest.with_name('bitmap.bin').write_bytes(kernel[0x6b4324:0x6b43d4])
    dest.with_name('i2c.bin').write_bytes(kernel[0xa6d000:0xa70000])
    dest.with_name('geni.bin').write_bytes(kernel[0x7d8000:0x7da000])
    dest.with_name('irq.bin').write_bytes(kernel[0x13a000:0x140000])
    dest.with_name('thermal.bin').write_bytes(kernel[0xada000:0xae2000])
    # Extended SPMI bus table read slot at +56. The low-address loop tests
    # the start of each chunk, not its end. Errors exit before cursor advance.
    require(struct.unpack_from('<Q', kernel, 0x11f04e8+56)[0] == 0xffffffc008000000+0x8e4394,
            'SPMI extended bus read slot')
    # Cell read, indirect provider call, regmap bulk and raw paths. Lock slots
    # bracket individual operations. Their runtime implementation remains unknown.
    for pc, words in {
        0x8e4018: (0x90004861, 0x9113a021), 0x8e4394: (0xf100085f, 0x54000661),
        0x8e43b4: (0x79400036, 0xaa0403f3, 0xaa0303f4, 0xaa0003f5, 0x7103fedf, 0x54000248),
        0x8e43d0: (0x52800218, 0xf100427f), 0x8e43e0: (0x9a983277,),
        0x8e43ec: (0x9401c64c, 0x350002e0, 0x0b1702d6, 0x8b170294, 0xcb170273,
                   0x12003ec8, 0x7103fd1f, 0x54000048, 0xb5fffe53),
        0x8e4410: (0xb40001d3, 0x52800118, 0xf100227f), 0x8e4424: (0x9a983277,),
        0x8e4430: (0x9401c64f, 0x350000c0, 0xeb170273, 0x0b1702d6, 0x8b170294, 0x54fffea1),
        0x955d1c: (0xd1004468, 0xb100411f, 0x54000062, 0x128002a0),
        0x955d50: (0x52800401, 0xaa0803e0, 0x97ffff63),
        0x955d6c: (0xd1002468, 0xaa0303e5, 0xb100211f, 0x54000062, 0x128002a0),
        0x955da0: (0x52800701, 0xaa0803e0, 0x97ffff4f),
        0xc5ba60: (0x94000010, 0x34000120), 0xc5baf8: (0xf94216c8, 0xb4000488, 0xf94226c0),
        0xc5bb20: (0xd63f0100, 0x350009a0),
        0x8de600: (0xf9401aa8, 0xf94022a0), 0x8de620: (0xd63f0100,),
        0x8de674: (0x97fffcca,), 0x8de6dc: (0xa94382a8,), 0x8de6f8: (0xd63f0100,),
        0x8de728: (0x97fffd35,), 0x8ddc68: (0xf9401a68, 0xf9402260),
        0x8ddc90: (0xd63f0100,), 0x8dddcc: (0xa9438268,), 0x8ddde8: (0xd63f0100,),
    }.items():
        require(struct.unpack_from(f'<{len(words)}I', kernel, pc) == words, f'SDAM read path {pc:x}')
    dest.write_bytes(kernel[START:END])


def regmap(path):
    raw = path.read_bytes()
    require(len(raw) == END-START, 'regmap window')
    dis = command('objdump', '-D', '-b', 'binary', '-m', 'aarch64', '--adjust-vma='+hex(START), str(path))
    body = ' '.join(dis.split())
    # Normal formatted register path. Cache hits and custom update callbacks are separate branches.
    check_sequence(body, '8d9a74:', 'ldr x8, [x19, #56]', 'ldr x9, [x19, #8]',
                   'adrp x11, 0x8da000', 'add x11, x11, #0x4a4', 'str x11, [x20, #472]',
                   'stp x10, x8, [x20, #488]', '8da4a4:', 'bl 0x8dde88', 'cbnz w0, 0x8da518',
                   'blr x8', 'mov w0, wzr', 'str w8, [x19]', '8da518:', 'ret',
                   '8dcb24:', '8dcc08:', 'bl 0x8dd99c', 'mov w25, w0', 'cbnz w0, 0x8dcc5c',
                   'bl 0x8db438', '8dcc5c:', 'mov w0, w25', 'ret',
                   '8dd8ec:', 'bl 0x8dd99c', 'mov w19, w0', 'mov w0, w19', 'ret',
                   '8dd99c:', 'bl 0x8dfd50', 'cbz w0, 0x8dda28', 'ldr x8, [x20, #472]',
                   '8dda28:', 'ret', '8ddb2c:', 'blr x8', 'cbnz w0, 0x8dda28',
                   'bl 0x8dfe60', '8dde88:', 'ldr x8, [x19, #496]', '8de03c:', 'blr x8',
                   '8de078:', 'ret')
    # Pin the return tails as well as the branch targets. Reject edits that clobber w0.
    for start, end in [(0x8de040, 0x8de078), (0x8da518, 0x8da528), (0x8dda28, 0x8dda3c)]:
        tail = body.split(f'{start:x}: ', 1)[1].split(f'{end:x}: ', 1)[0]
        require(not re.search(r'\b[wx]0\b|\bbl[r]?\b', tail), 'regmap return changed')
    sync_trace(body)
    write_trace(body)
    mapping_trace(path.parent)
    return dict(fallback=fallback_trace(body), shared_value_offset=2, drop_end_inclusive_delta=1, bypass_skips_drop=True,
                iio_map_direct_sites_first_16_mib=[0xc25a9c], runtime_iio_mapping_verified=False,
                window_sha256=hashlib.sha256(raw).hexdigest(), exports={k:v[1] for k,v in EXPORTS.items()},
                nonzero_skips_parse=True, nonzero_stops_read_modify_write=True, zero_count_detected=False)


def reset_trace(code):
    work = function_body(code, 'wcd_usbss_check_surge_work_fn')
    thread = function_body(code, 'wcd_usbss_surge_kthread_fn')
    call = 'CALL26 .text.unlikely.+0x374 '
    check_sequence(work, '<wcd_usbss_is_in_reset_state>', 'tbnz w0, #0, 3d30 ', '3d30:', call)
    check_sequence(thread, '4724:', call, '<wcd_usbss_is_in_reset_state>', 'tbz w8, #0, 4738 ',
                   'cbz x8, 4724 ', 'CALL26 cancel_delayed_work_sync', 'b 4724 ')
    reset = function_body(code, 'wcd_usbss_reset_routine')
    check_sequence(reset, '374:', 'CALL26 regcache_mark_dirty', 'CALL26 regcache_sync 3bc:',
                   'mov w1, #0xa1 ', 'CALL26 regmap_update_bits_base 3e0:', 'mov w1, #0x419 ',
                   'mov w3, wzr', 'CALL26 regmap_update_bits_base 404:', 'mov w1, #0x419 ',
                   'mov w3, #0x8 ', 'CALL26 regmap_update_bits_base 428:', 'mov w10, #0xb8 ',
                   'tst w9, w10', 'b.eq 44c ', 'mov w1, #0x3 ', 'CALL26 blocking_notifier_call_chain')
    require(re.findall(r'\b[wx]0\b', reset.split('CALL26 regcache_sync')[1].split('428:')[0]) == ['x0']*3,
            'review reset result handling')
    refs = re.findall(r'^\s*([0-9a-f]+):\s+[0-9a-f]+\s+\w+\s+[^\n]*#37[67]\]', code, re.M)
    require(refs == ['524','538','568','56c','58c'], 'review direct page byte references')
    check_sequence(function_body(code, 'regmap_bus_gather_write'), '<wcd_usbss_page_write>',
                   'mov w21, w0', 'cbnz w0, 190 ', '<wcd_usbss_i2c_write_device>', 'mov w21, w0',
                   'tbnz w0, #31, 210 ', '190:', 'CALL26 mutex_unlock', 'mov w0, w21', 'ret',
                   '210:', 'CALL26 _dev_err', 'b 190 ')
    check_sequence(function_body(code, 'regmap_bus_write'), '<regmap_bus_gather_write>', 'ret')
    check_sequence(function_body(code, 'regmap_bus_gather_write'), 'mov x21, x1',
                   'ldrh w24, [x21]', 'add x1, sp, #0x4', 'strh w24, [sp, #4]',
                   '<wcd_usbss_page_write>', 'ldrh w1, [sp, #4]', '<wcd_usbss_i2c_write_device>')
    return dict(surge_callers=2, direct_page_byte_sites=[int(x,16) for x in refs],
                explicit_page_invalidation_seen=False, sync_and_update_status_checked=False,
                page_after_reset_verified=False)


def replay_read(cached_page, register, select, read):
    """First uncached data read with unknown hardware page after a hypothetical reset."""
    require(cached_page is None or type(cached_page) is int and 0 <= cached_page <= 4, 'page')
    require(type(register) is int and 0 < register < 0x4ec, 'register')
    skip = cached_page == register >> 8
    require(skip == (len(select) == 0), 'page selection mismatch')
    page = None if skip else transfer_result('write', select)
    status = 0 if skip else page['callback_status']
    require((status != 0) == (len(read) == 0), 'unexpected read')
    result = None if status else transfer_result('read', read)
    if result:
        status = result['callback_status']
    return dict(status=status, parsed=status == 0, select_skipped=skip,
                both_complete=bool(page and page['complete'] and result and result['complete']),
                physical_open_verified=False, release_allowed=False)


def audit(folder, code):
    return dict(kernel=regmap(folder / 'protection/regmap.bin'), reset=reset_trace(code))


def write_trace(body):
    # Regmap's ordinary formatted path, including the scratch slot shared with the read parser.
    check_sequence(body, '8da100:', 'str x0, [x20, #88]', 'ldr x8, [x20, #136]', 'cbz x8, 0x8da194',
                   '8da194:', 'ldr x8, [x20, #152]', 'strb w8, [x20, #512]',
                   'add x8, x8, #0xafc', 'str x8, [x20, #480]',
                   '8da4a4:', 'ldp x9, x21, [x0, #104]', 'ldr x8, [x0, #88]',
                   'add x22, x8, x9', 'add x2, x22, x21', 'bl 0x8dde88', 'add x0, x22, x21',
                   '8da698:', 'lsl w8, w1, w2', 'strb w8, [x0]', '8da77c:', 'ldrb w0, [x0]',
                   '8daafc:', 'ldp x10, x11, [x20, #104]', 'ldr x9, [x20, #88]',
                   'add x9, x9, x10', 'add x0, x9, x11', 'blr x8', 'ldr x8, [x20, #88]',
                   'add x8, x8, x9', 'add x2, x8, x10', 'bl 0x8db90c')
    check_sequence(body, '8db90c:', 'mov x21, x2', 'ldp x27, x9, [x0, #104]', 'ldr x26, [x0, #88]',
                   'ldrb w8, [x19, #581]', 'tbnz w8, #0, 0x8dbc78', 'ldr x8, [x19, #160]',
                   'bl 0x8dfe60', 'cbnz w0, 0x8dc278', 'ldrb w8, [x19, #580]',
                   '8dbd60:', 'add x10, x26, x27', 'lsr w23, w8, w9',
                   'add x22, x10, x9', 'stur w23, [x29, #-12]', '8dbf04:', 'cmp x21, x22',
                   'b.eq 0x8dbf58', '8dbf58:', 'ldr x8, [x19, #504]', 'ldr x1, [x19, #88]',
                   'blr x8', 'cbz w0, 0x8dc06c', 'cmn w0, #0x20c ', 'b.ne 0x8dc01c',
                   '8dc004:', 'blr x8', 'mov w21, w0', '8dc014:', 'mov w0, w21', 'b 0x8dc06c',
                   '8dc01c:', 'ldrb w8, [x19, #581]', 'tbnz w8, #0, 0x8dc06c',
                   'ldr x8, [x19, #160]', 'cbz x8, 0x8dc06c', 'ldr x8, [x19, #552]',
                   'cbz x8, 0x8dc06c', 'ldr x8, [x8, #64]', 'cbz x8, 0x8dc06c',
                   'ldur w1, [x29, #-12]', 'mov w21, w0', 'add w2, w1, #0x1 ',
                   'blr x8', 'b 0x8dc014')
    check_sequence(body, '8e129c:', 'lsr x9, x9, x8', 'tbz w9, #0, 0x8e12c4', '8e12c4:',
                   'mov w0, #0xfffffffe ', '8e18d8:', 'mov w19, w2', 'mov w21, w1',
                   '8e191c:', 'sub w2, w9, w1', 'bl 0x6b4324', '8e193c:', 'subs w8, w19, w12',
                   'b.cc 0x8e1904', 'ldr w10, [x20, #540]', '8e1984:', 'udiv w8, w8, w10',
                   'add w9, w8, #0x1 ', 'b 0x8e191c')


def mapping_trace(folder):
    def dump(name, address):
        dis = command('objdump', '-D', '-b', 'binary', '-m', 'aarch64',
                      '--adjust-vma='+hex(address), str(folder / name))
        return ' '.join(dis.split())

    check_sequence(dump('bitmap.bin', 0x6b4324), 'lsr w10, w1, #6', 'lsl x11, x9, x1',
                   'bic x11, x13, x11', 'str x11, [x8], #8')
    check_sequence(dump('mapping.bin', 0xc25800), 'c25848:', 'adrp x20, 0x217f000',
                   'add x20, x20, #0x600', 'c25a70:', 'bl 0xc25848',
                   'c25c24:', 'bl 0xc25ccc', 'cmn x0, #0x13 ', 'b.ne 0xc25cb8',
                   'adrp x21, 0x15aa000', 'add x21, x21, #0x7ea', 'bl 0x8b6fdc',
                   'tbz w0, #0, 0xc25ca0', 'bl 0xc25ccc', 'c25ccc:', 'adrp x1, 0x14c3000',
                   'add x1, x1, #0x3db', 'bl 0x8b7c14', 'cmn x0, #0x205 ', 'b.eq 0xc25da0',
                   'c25ddc:', 'bl 0xc25c24', 'cmn x0, #0x13 ', 'b.ne 0xc25f38',
                   'adrp x22, 0x217f000', 'add x22, x22, #0x600',
                   'ldr x1, [x8, #8]', 'bl 0xf8ac30', 'cbnz w0, 0xc25e50',
                   'ldr x1, [x8, #16]', 'bl 0xf8ac30', 'cbnz w0, 0xc25e50',
                   'ldr x19, [x9]', 'ldr x1, [x22, #136]', 'bl 0xf8ac30')


def fallback_trace(body):
    # -ENOTSUPP takes a second, contiguous write. Its result jumps past the drop callback.
    check_sequence(body, '8dbf4c:', 'blr x8', 'cbnz w0, 0x8dbf90', '8dbf88:', 'blr x8',
                   'cbz w0, 0x8dc06c', '8dbf90:', 'cmn w0, #0x20c ', 'b.ne 0x8dc01c',
                   '8dbf98:', 'ldp x8, x24, [x19, #104]', 'add x25, x8, x20',
                   'add x0, x25, x24', 'bl 0x2ece34', 'cbz x0, 0x8dc1f4',
                   'ldr x1, [x19, #88]', 'mov x23, x0', 'bl 0xf8a820',
                   'ldr x8, [x19, #112]', 'mov x1, x21', 'mov x2, x20',
                   'add x0, x23, x8', 'bl 0xf8a820', 'ldr x8, [x19, #504]',
                   'mov x1, x23', 'blr x8', 'mov w21, w0', 'mov x0, x23', 'bl 0x2ed2c8',
                   'mov w0, w21', 'b 0x8dc06c', '8dc01c:', 'ldr x8, [x8, #64]',
                   '8dc06c:', '8dc1f4:', 'mov w0, #0xfffffff4 ', 'b 0x8dc230')
    # Existing tree node: a missing validity bit is a miss even if the data byte remains.
    check_sequence(body, '8e095c:', 'ldr x9, [x23, #160]', 'blr x9', 'cmp w22, w19',
                   'b.eq 0x8e0a04', 'ldr x9, [x23, #152]', '8e0a00:', 'blr x9',
                   '8e11e0:', 'tbz w9, #0, 0x8e12c4', 'bl 0x8e0ac4', 'str w8, [x19]',
                   '8e12c4:', 'mov w0, #0xfffffffe ', '8e12dc:', '8e1394:',
                   'b.eq 0x8e13e4', 'udiv w2, w10, w8', 'ldr x10, [x9, #8]', 'lsl x8, x8, x2',
                   'b 0x8e17b4', 'stset x8, [x10]', '8e13cc:', 'bl 0x8e095c', 'mov w0, wzr',
                   'cbz x0, 0x8e1760', '8e1760:', 'mov w0, #0xfffffff4 ', '8e17b4:',
                   'ldxr x11, [x10]', 'orr x11, x11, x8', 'stxr w12, x11, [x10]',
                   'cbnz w12, 0x8e17bc', 'b 0x8e13cc')
    return dict(trigger=-524, allocation_failure=-12, fallback_error_skips_drop=True,
                refill_sets_valid_bit=True, unchanged_byte_can_revalidate=True,
                fallback_seen_on_hardware=False)
