"""Inspect split BTF in the pinned modules. Never infer physical switch state."""
import json
from pathlib import Path
import re
import struct

if __package__:
    from .modules import command, require
else:
    from modules import command, require


def enums(blob, members=None, structures=None, named=None):
    require(len(blob) >= 24, 'short BTF')
    magic, version, flags, header, start, size, offset, length = struct.unpack_from('<HBB5I', blob)
    require((magic, version, flags, header, start) == (0xeb9f, 1, 0, 24, 0)
            and size == offset and header + offset + length == len(blob), 'BTF layout')
    pos, end = header, header + size
    result = []
    while pos < end:
        require(pos + 12 <= end, 'truncated type')
        name, info, _ = struct.unpack_from('<III', blob, pos)
        kind, n = (info >> 24) & 31, info & 65535
        require(1 <= kind <= 19, 'unsupported BTF type')
        pos += 12
        stride = {1: 4, 3: 12, 4: n*12, 5: n*12, 6: n*8, 13: n*8,
                  14: 4, 15: n*12, 17: 4, 19: n*12}.get(kind, 0)
        require(pos + stride <= end, 'BTF bounds')
        if kind == 4 and named is not None:
            named.append((name, list(struct.iter_unpack('<III', blob[pos:pos+stride]))))
        if kind == 4 and structures is not None:
            structures.append(list(struct.iter_unpack('<III', blob[pos:pos+stride])))
        if kind == 4 and members is not None:
            members.extend(struct.iter_unpack('<III', blob[pos:pos+stride]))
        if kind == 6:
            result.append((name, list(struct.iter_unpack('<Ii', blob[pos:pos+stride]))))
        pos += stride
    return result, blob[end:]


def decode(blob):
    records, strings = enums(blob)
    # Split BTF refers to base-kernel strings by absolute offset. Derive the
    # local string origin using the enum tag and three consecutive members.
    tag = 'TYPEC_AUDIO_SWITCH_STATE'
    labels = [tag + '_' + k for k in ('DPDM', 'FAST_CHG', 'AUDIO')]
    offsets = [strings.index(s.encode() + b'\0') for s in [tag] + labels]
    bases = [name - offsets[0] for name, values in records if len(values) >= 3 and
             all(v[0] - offset == name - offsets[0] for v, offset in zip(values, offsets[1:]))]
    require(len(bases) == 1 and bases[0] > 0, 'ambiguous split BTF')
    base = bases[0]

    def local(index):
        if index < base:
            return None
        pos = index - base
        require(pos < len(strings) and b'\0' in strings[pos:], 'bad name')
        return strings[pos:strings.index(b'\0', pos)].decode()

    def members(first):
        found = [values for _, values in records if values and local(values[0][0]) == first]
        require(len(found) == 1, 'ambiguous enum ' + first)
        return {local(k): v for k, v in found[0] if k >= base}

    states = members(labels[0])
    return base, {k.removeprefix(tag + '_'): v for k, v in states.items()}, members


def btf_blob(path):
    row = re.search(r'\]\s+\.BTF\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)',
                    command('readelf', '-WS', str(path)))
    require(row, 'missing BTF')
    start, size = (int(v, 16) for v in row.groups())
    return path.read_bytes()[start:start+size]


def read_module(path, *members):
    blob = btf_blob(path)
    result = decode(blob)
    for label, offset in members:
        fields = []
        _, strings = enums(blob, fields)
        index = result[0] + strings.index(b'\0' + label.encode() + b'\0') + 1
        require([bits for name, _, bits in fields if name == index] == [8 * offset],
                'field mismatch ' + label)
    return result


def wired_vote_layout(blob, base):
    structures = []
    _, strings = enums(blob, structures=structures)
    expected = dict(gauge_update_work=2448, icl_votable=4272, output_suspend_votable=4288)
    offsets = {(base + strings.index(b'\0' + name.encode() + b'\0') + 1, 8 * pos)
               for name, pos in expected.items()}
    matches = sum(offsets <= {(name, bits) for name, _, bits in fields} for fields in structures)
    require(matches == 1, 'ambiguous wired vote layout')
    return expected


def check_ufcs_ratio(blob, base):
    """Distinguish UFCS control fields from input shunt calibration."""
    records = []
    _, strings = enums(blob, named=records)

    def label(index):
        if index < base:
            return None
        pos = index-base
        require(pos < len(strings) and strings.find(b'\0', pos) >= 0, 'UFCS BTF string')
        return strings[pos:strings.index(b'\0', pos)]

    for owner, expected in ((b'oplus_ufcs', {b'pr_data': 3768}),
                            (b'ufcs_pr_data', {b'adapter_ibus_ma': 96, b'ibat_ma': 100,
                                               b'ibus_to_ibat_ratio': 156})):
        matches = [fields for name, fields in records if label(name) == owner]
        require(len(matches) == 1, 'ambiguous UFCS ratio owner')
        for field, offset in expected.items():
            require([bits for name, _, bits in matches[0] if label(name) == field] == [offset*8],
                    'review UFCS current ratio field')


def audit(folder):
    base, charger, fields = read_module(folder / 'oplus_chg_v2.ko', ('wired_ibus_ma', 0xb54), ('current_ratio', 12))
    check_ufcs_ratio(btf_blob(folder / 'oplus_chg_v2.ko'), base)
    # Use the shared kernel string origin and verify ordered labels in the ADC module.
    records, strings = enums(btf_blob(folder / 'adc/qcom_spmi_adc5_gen3.ko'))
    def enum_values(prefix):
        matches = []
        for _, entries in records:
            names = {strings[i-base:strings.index(b'\0', i-base)].decode(): v
                     for i, v in entries if i >= base}
            if prefix in names:
                matches.append(names)
        require(len(matches) == 1, 'ADC enum ' + prefix)
        return matches[0]

    calibration = enum_values('ADC5_NO_CAL')
    scales = enum_values('SCALE_HW_CALIB_CUR')
    require(calibration == dict(ADC5_NO_CAL=0, ADC5_RATIOMETRIC_CAL=1, ADC5_ABSOLUTE_CAL=2),
            'ADC calibration modes')
    require(scales['SCALE_HW_CALIB_CUR'] == 19 and scales['SCALE_HW_CALIB_PM5_GEN3_USB_IN_I'] == 25,
            'ADC scaler ids')
    other, switch, _ = read_module(folder / 'wcd_usbss_i2c.ko')
    require(base == other, 'different string origins')
    indices = dict(USB_INPUT_CURR_LIMIT=fields('USB_ONLINE')['USB_INPUT_CURR_LIMIT'],
                   OPLUS_USB_INPUT_CURRENT_LIMIT=fields('OPLUS_PROPERTY_SET_ICL')['OPLUS_USB_INPUT_CURRENT_LIMIT'])
    require(set(indices.values()) == {5}, 'ICL property mismatch')
    current = fields('USB_ONLINE')['USB_CURR_NOW']
    require(current == 3, 'unexpected current index')
    return dict(wired_vote_offsets=wired_vote_layout(btf_blob(folder / 'oplus_chg_v2.ko'), base),
                adc_calibration=calibration, current_ratio_offset=12,
                adc_scales={k: scales[k] for k in ('SCALE_HW_CALIB_CUR', 'SCALE_HW_CALIB_PM5_GEN3_USB_IN_I')},
                current_id=current, property_ids=indices, software_states=dict(charger=charger, switch=switch),
                hardware_status_bits_verified=False, effective_current_verified=False)


if __name__ == '__main__':
    print(json.dumps(audit(Path('/input')), indent=2, sort_keys=True))
