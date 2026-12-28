"""Stage only pinned vendor DTs, overlays and the USB dependency set. No adb."""
import hashlib
import json
import re
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from device import require
from input_markers import check_input_markers
from layout import aligned, layout
from rehearse import record
from usb_report import module


def trees(src, dest, headers):
    with (src / 'vendor_boot.img').open('rb') as fp:
        ram = headers['vendor_boot']['ramdisk_bytes']
        fp.seek(4096 + aligned(ram))
        data = fp.read(headers['vendor_boot']['dtb_bytes'])
    pos = index = 0
    while pos < len(data):
        magic, length = struct.unpack_from('>II', data, pos)
        require(magic == 0xd00dfeed and 40 <= length <= len(data) - pos, 'invalid vendor tree')
        (dest / f'base{index}.dtb').write_bytes(data[pos:pos+length])
        pos += length
        index += 1
    dtbo = (src / 'dtbo.img').read_bytes()
    _, total, _, step, count, start = struct.unpack_from('>6I', dtbo)
    for index in range(count):
        length, offset = struct.unpack_from('>II', dtbo, start + step * index)
        require(offset >= start + count * step and offset + length <= total, 'overlay bounds')
        (dest / f'board{index}.dtbo').write_bytes(dtbo[offset:offset+length])


def has_adc_name(raw, key):
    # The module strings are already lowercase. Exclude iin_max from unit matches.
    token = key.encode()
    if token not in raw:
        return False
    if key in ('iin_ma', 'ibus_ma', 'iin_ua', 'ibus_ua'):
        return re.search(token + rb'(?![a-z0-9])', raw) is not None
    return True


def trace_argument(image, text, relocations, pc):
    """Resolve a local ADRP/ADD pair for x0 in the fall-through instruction sequence."""
    require(pc % 4 == 0 and pc+4 <= text[5] and text[4]+text[5] <= len(image), 'trace call bounds')
    # Only reviewed intervening stores, unrelated register setup and a skip branch.
    allowed = {0x90000001, 0x91000021, 0xaa1f03e2, 0x12b00003, 0x52b00003, 0xb9000109,
               0xf9007109, 0xa9047fff, 0xa9037fff, 0xa9027fff, 0xa9017fff, 0xf81f03bf,
               0xaa0103f3, 0xb4000181, 0xaa1303e1, 0x72a0004a, 0x91008109, 0xf9001109,
               0xf9001509, 0x321427e9, 0xa9032909, 0x91010109, 0xf9002109, 0xf9002509,
               0xb26a0149, 0x5298000a, 0x72bff7aa, 0xa905250a}
    for at in range(pc-4, max(0, pc-72), -4):
        word, = struct.unpack_from('<I', image, text[4]+at)
        if word == 0x91000000:
            event = relocations.get((at, 277))
            require(event and event.startswith('__tracepoint_') and relocations.get((at-4, 275)) == event
                    and struct.unpack_from('<I', image, text[4]+at-4)[0] == 0x90000000,
                    'tracepoint address pair')
            return event.removeprefix('__tracepoint_')
        require(word in allowed, 'review tracepoint argument lifetime')
    raise ValueError('unresolved tracepoint argument')


def imported_calls(image, events=None):
    """Count direct ARM64 call/tail relocations, excluding symbol strings and data references."""
    names = (b'tracepoint_probe_register', b'tracepoint_probe_register_prio',
             b'tracepoint_probe_register_prio_may_exist', b'for_each_kernel_tracepoint',
             b'nvmem_cell_write', b'nvmem_device_write')
    if not any(name in image for name in names):
        return {}
    require(len(image) >= 64 and image.startswith(b'\x7fELF\x02\x01') and struct.unpack_from('<HH', image, 16) == (1, 183),
            'expected ARM64 module')
    offset, = struct.unpack_from('<Q', image, 40)
    width, count = struct.unpack_from('<HH', image, 58)
    require(width == 64 and offset + count*width <= len(image), 'module section table')
    sections = [struct.unpack_from('<IIQQQQIIQQ', image, offset+i*width) for i in range(count)]
    result = {}
    for section in sections:
        if section[1] != 4:
            continue
        require(section[7] < count and section[6] < count, 'module relocation links')
        if not sections[section[7]][2] & 4:
            continue
        symbols = sections[section[6]]
        require(symbols[6] < count, 'module symbol link')
        strings = sections[symbols[6]]
        require(all(s[4]+s[5] <= len(image) for s in (section, symbols, strings)), 'module bounds')
        require(section[9] == symbols[9] == 24 and symbols[1] == 2 and strings[1] == 3,
                'module relocations')
        records = memoryview(image)[section[4]:section[4]+section[5]]
        addresses = {}
        registrations = []
        for pc, info, addend in struct.iter_unpack('<QQq', records):
            kind = info & 0xffffffff
            if kind not in (275, 277, 282, 283):
                continue
            require((info >> 32) < symbols[5]//24, 'module call symbol')
            pos = symbols[4]+24*(info >> 32)
            key, index = struct.unpack_from('<I2xH', image, pos)
            if index:
                continue
            start = strings[4]+key
            name = image[start:image.index(0, start, strings[4]+strings[5])]
            if kind in (275, 277):
                if addend == 0 and name.startswith(b'__tracepoint_'):
                    addresses[pc, kind] = name.decode()
                continue
            if name in names:
                if name.startswith(b'tracepoint_probe_register'):
                    registrations.append(pc)
                key = name.decode()
                result[key] = result.get(key, 0)+1
        if events is not None:
            events.extend(trace_argument(image, sections[section[7]], addresses, pc)
                          for pc in registrations)
    return result


def check_debug_boot(files):
    """Cross-check normal and recovery lists without loading either of them."""
    client, provider = 'pmic_glink_debug', 'pmic_glink'
    normal, recovery = ([module(line) for line in files[name].decode().splitlines()]
                        for name in ('modules.load', 'modules.load.recovery'))
    require(not {client, provider}.intersection(normal)
            and recovery[161:163] == [client, provider], 'debug boot list changed')
    dep = [line.split() for line in files['modules.dep'].splitlines()
           if line.startswith(b'/lib/modules/pmic-glink-debug.ko:')]
    require(len(dep) == 1 and dep[0][1:2] == [b'/lib/modules/pmic_glink.ko'],
            'debug boot dependency changed')
    require(hashlib.sha256(files['pmic-glink-debug.ko']).hexdigest() ==
            '5c596a0dbaac314db9997ebbd5e751a231571c14fbdcc0b6ec943af0c988a698',
            'debug boot driver changed')


def drivers(src, dest, headers):
    with (src / 'vendor_boot.img').open('rb') as fp:
        fp.seek(4096)
        data = subprocess.check_output(['lz4', '-dc'], input=fp.read(headers['vendor_boot']['ramdisk_bytes']))
    spec = json.loads((Path(__file__).resolve().parents[3] / 'platform/oneplus12/usb-lab.json').read_text())
    wanted = set(record('usb')['vendor_usb_set']) | set(spec['additional_vendor_modules'])
    adc = {'qcom_spmi_adc5_gen3', 'qcom_vadc_common', 'qti_glink_adc'}
    protection = {'leds_qti_tri_led', 'qpnp_amoled_regulator', 'qti_amoled_ecm',
                  'qcom_hv_haptics', 'pwm_qti_lpg', 'gpu_dump_skip_cdev', 'qcom_reboot_reason', 'qcom_spmi_pmic', 'nvmem_qcom_spmi_sdam', 'msm_gpi', 'spmi_pmic_arb', 'bcl_pmic5', 'qti_ocp_notifier', 'i2c_msm_geni', 'qcom_pm8008_regulator', 'ufs_qcom'}
    subscribers, sense = [], {}
    terms = ('shunt', 'rsense', 'r_sense', 'sense_resist', 'sense-resist',
             'r_sample', 'sense_ratio', 'sense_mohm', 'sense-resistor')
    adc_names = {key: [] for key in ('oplus_usb_node_add', 'oplus_usb_node_delete',
                                     'usb_ocp_gpio', 'usbin_ocp', 'ibus_ocp_gpio', 'vbus_fuse',
                                     'input_shunt_uohm', 'ibus_sample_resistor', 'iin_adc_scale', 'ibus_adc_scale',
                                     'usb_ibus', 'iin_rsns', 'shunt_res_uohm',
                                     'sense_res_uohm', 'shunt_res_mohm', 'rsns_milliohm', 'iin_sense_gain', 'iin_scale_factor',
                                     'usb_in_imon', 'iin_monitor', 'input_current_sense',
                                     'rsns_microohm', 'rsense_milliohm', 'shunt_micro_ohm', 'ibus_rsns',
                                     'pmic_ftm_vph', 'pmic_ftm_vbat', 'vph_pwr', 'vbat_sns_qbg',
                                     'iin_fb', 'ichg_fb', 'smb1502_1_iin', 'smb1502_2_iin',
                                     'iin_gain', 'iin_offset', 'iin_sense', 'r_shunt',
                                     'iio_map_array', 'iio_channel_get_all', 'iio_channel_get',
                                     'rshunt', 'rsense', 'r-sns', 'sense_res', 'sense-resistance',
                                     'get_adc_tm_gen3', 'adc_tm_channel_measure_gen3', 'adc_tm_disable_chan_meas_gen3',
                                     'thermal_zone_get_zone_by_name', 'vbus_adc', 'ibus_adc', 'usb_in_current',
                                     'iin_cal', 'ibus_cal', 'ibus_gain', 'ibus_offset', 'vbus_sense', 'vbus_scale',
                                     'shunt_uohm', 'rsense_uohm', 'rsense_mohm', 'r_sense_mohm', 'sense_resistor', 'sense_r_mohm', 'shunt_mohm',
                                     'usbin_icl', 'usbin_imon', 'usb_imon', 'ibus_imon', 'iin_imon', 'vbus_imon',
                                     'iin_sns', 'ibus_sns', 'iin_resistor', 'ibus_resistor', 'rsense-micro-ohms',
                                     'shunt_resistance', 'shunt-resistance', 'sense-resistor-mohm', 'iin_adc', 'usb_in_adc', 'usbin_adc', 'usbin_current', 'usbin_i',
                                     'ibus_sense', 'ibus_scale', 'ibus_shunt', 'iin_shunt', 'vbus_divider',
                                     'shunt-resistor', 'shunt-micro-ohms', 'sense-resistor-micro-ohms',
                                     'usbin_iadc', 'usbin_current_now', 'usb_current_now', 'usb_ibat', 'iin_ma',
                                     'ibus_ma', 'iin_ua', 'ibus_ua', 'input_current_now', 'ibus_measure',
                                     'usbin_current_sense', 'iin_raw', 'ibus_raw', 'iin_trim', 'ibus_trim',
                                     'iin_calib', 'ibus_calib', 'iin_lsb', 'ibus_lsb', 'rsns_value',
                                     'iin_coeff', 'ibus_coeff', 'iin_factor', 'ibus_factor', 'usbin_sense',
                                     'usbin_shunt', 'usb_shunt', 'shunt_uohms', 'shunt_microohm', 'rsense_microohm',
                                     'oplus_wired_output_is_enable', 'iin_adc_gain', 'ibus_adc_gain',
                                     'usbin_current_adc', 'usbin_current_limit', 'input_shunt', 'input_rsense',
                                     'isense_gain', 'isense_offset', 'shunt_res', 'rshunt_mohm', 'rsense_value',
                                     'iin_slope', 'ibus_slope', 'ibus_ratio', 'iin_ratio', 'r_sns_uohm', 'shunt_ohms', 'shunt_milliohm', 'shunt_value', 'rsns_uohm', 'rsns_mohm', 'r_sns_mohm', 'iin_scale', 'iin-scale', 'current_sense', 'current-sense')}
    calls = {}
    trace_events = {}
    debug_files = {}
    expected = ('modules.load', 'modules.load.recovery', 'modules.dep', 'pmic-glink-debug.ko')
    count = 0
    (dest / 'protection').mkdir(mode=0o700)
    (dest / 'adc').mkdir(mode=0o700)
    pos = 0
    while True:
        require(data[pos:pos+6] == b'070701', 'expected newc')
        fields = [int(data[i:i+8], 16) for i in range(pos+6, pos+110, 8)]
        pos += 110
        name = data[pos:pos+fields[11]-1].decode()
        if name == 'TRAILER!!!':
            break
        pos = (pos + fields[11] + 3) & ~3
        end = pos + fields[6]
        require(end <= len(data), 'short newc')
        if name.startswith('lib/modules/') and name[12:] in expected:
            require(name[12:] not in debug_files, 'duplicate debug boot input')
            debug_files[name[12:]] = data[pos:end]
        if name.startswith('lib/modules/') and name.endswith('.ko'):
            driver = module(name)
            count += 1
            if data.find(b'regulator_register_notifier', pos, end) >= 0:
                subscribers.append(driver)
            events = []
            for symbol, sites in imported_calls(data[pos:end], events).items():
                calls.setdefault(symbol, {})[driver] = sites
            if events:
                require(not any('rwmmio' in name.lower() for name in events), 'MMIO registration')
                trace_events[driver] = sorted(events)
            raw = data[pos:end].lower()
            require(b'nvmem_add_cell_lookups' not in raw and b'nvmem_del_cell_lookups' not in raw, 'review dynamic cell registration')
            check_input_markers(raw, driver)
            # Name references only. A callback received by pointer can lack a symbol.
            for symbol in (b'oplus_mms_unsubscribe', b'oplus_dual_chan_err_report',
                           b'oplus_mms_put', b'oplus_mms_get_by_name', b'oplus_mms_wait_topic',
                           b'oplus_mms_subscribe', b'oplus_chg_wls_rx_register_msg_callback'):
                require((symbol in raw) == (driver == 'oplus_chg_v2'),
                        f'review {symbol.decode()} reference in {driver}')
            require(b'rwmmio' not in raw, 'review MMIO subscriber ' + driver)
            for key, matches in adc_names.items():
                if has_adc_name(raw, key):
                    matches.append(driver)
            hits = [term for term in terms if term.encode() in raw]
            if hits:
                sense[driver] = hits
            if driver in wanted or driver in adc or driver in protection:
                group, folder = ((protection, dest / 'protection') if driver in protection else
                                 (adc, dest / 'adc') if driver in adc else (wanted, dest))
                require(data[pos:pos+4] == b'\x7fELF', 'expected module')
                with (folder / (driver + '.ko')).open('xb') as fp:
                    fp.write(data[pos:end])
                group.remove(driver)
        pos = (end + 3) & ~3
    (dest / 'protection/adc-names.json').write_text(json.dumps(adc_names, sort_keys=True))
    require(len(debug_files) == len(expected), 'missing debug boot input')
    check_debug_boot(debug_files)
    inventory = dict(trace_events=trace_events, imported_calls=calls, modules=count, notifier_candidates=sorted(subscribers),
                     sense_terms=terms, sense_hits=sense)
    (dest / 'protection/inventory.json').write_text(json.dumps(inventory, sort_keys=True))
    require(not wanted and not adc and not protection, 'missing drivers')


if __name__ == '__main__':
    from recovery import check_board_sense, stage_kernel
    from ramdisk_scope import scan
    images, folder = map(Path, sys.argv[1:])
    info = layout(record('receipt'), images)
    require(info == record('layout'), 'wrong image layout')
    folder.mkdir(mode=0o700)
    trees(images, folder, info)
    check_board_sense(folder)
    drivers(images, folder, info)
    (folder / "protection/scope.json").write_text(json.dumps(scan(images, info), sort_keys=True))
    with (images / 'boot.img').open('rb') as fp:
        fp.seek(4096)
        kernel = fp.read(info['boot']['kernel_bytes'])
        check_input_markers(kernel.lower(), 'boot kernel')
        stage_kernel(kernel, folder / 'protection/regmap.bin')
