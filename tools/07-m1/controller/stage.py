"""Stage only pinned vendor DTs, overlays and the USB dependency set. No adb."""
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


def drivers(src, dest, headers):
    with (src / 'vendor_boot.img').open('rb') as fp:
        fp.seek(4096)
        data = subprocess.check_output(['lz4', '-dc'], input=fp.read(headers['vendor_boot']['ramdisk_bytes']))
    spec = json.loads((Path(__file__).resolve().parents[3] / 'platform/oneplus12/usb-lab.json').read_text())
    wanted = set(record('usb')['vendor_usb_set']) | set(spec['additional_vendor_modules'])
    adc = {'qcom_spmi_adc5_gen3', 'qcom_vadc_common', 'qti_glink_adc'}
    protection = {'qcom_spmi_pmic', 'nvmem_qcom_spmi_sdam', 'msm_gpi', 'spmi_pmic_arb', 'bcl_pmic5', 'qti_ocp_notifier', 'i2c_msm_geni', 'qcom_pm8008_regulator', 'ufs_qcom'}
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
        if name.startswith('lib/modules/') and name.endswith('.ko'):
            driver = module(name)
            count += 1
            if data.find(b'regulator_register_notifier', pos, end) >= 0:
                subscribers.append(driver)
            raw = data[pos:end].lower()
            check_input_markers(raw, driver)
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
    inventory = dict(modules=count, notifier_candidates=sorted(subscribers),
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
