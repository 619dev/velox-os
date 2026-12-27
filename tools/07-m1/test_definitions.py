"""Offline split BTF checks. Test data uses an arbitrary base string offset."""
import json
from pathlib import Path
import struct
import unittest

from controller.definitions import check_ufcs_ratio, decode, enums


def sample(duplicate=False):
    tag = b'TYPEC_AUDIO_SWITCH_STATE'
    strings = b'\0'.join([tag] + [tag + b'_' + v for v in (b'DPDM', b'FAST_CHG', b'AUDIO')]) + b'\0'
    table = struct.pack('<III', 987, 6 << 24 | 3, 4)
    for i, name in enumerate((b'DPDM', b'FAST_CHG', b'AUDIO')):
        table += struct.pack('<Ii', 987 + strings.index(tag + b'_' + name), i)
    if duplicate:
        table *= 2
    return struct.pack('<HBB5I', 0xeb9f, 1, 0, 24, 0, len(table), len(table), len(strings)) + table + strings


class DefinitionTests(unittest.TestCase):
    def test_ufcs_ratio_needs_the_control_structure(self):
        strings = b'oplus_ufcs\0pr_data\0ufcs_pr_data\0adapter_ibus_ma\0ibat_ma\0ibus_to_ibat_ratio\0'

        def key(text):
            return 700 + strings.index(text+b'\0')

        def record(name, fields):
            return (struct.pack('<III', key(name), (4 << 24) | len(fields), 4144)
                    + b''.join(struct.pack('<III', key(n), 9, offset*8) for n, offset in fields))
        table = record(b'oplus_ufcs', [(b'pr_data', 3768)]) + record(b'ufcs_pr_data', [
            (b'adapter_ibus_ma', 96), (b'ibat_ma', 100), (b'ibus_to_ibat_ratio', 156)])
        header = struct.pack('<HBB5I', 0xeb9f, 1, 0, 24, 0, len(table), len(table), len(strings))
        check_ufcs_ratio(header+table+strings, 700)
        with self.assertRaises(ValueError):
            check_ufcs_ratio(header+table[:-4]+struct.pack('<I', 160*8)+strings, 700)

    def test_split_offsets(self):
        base, states, _ = decode(sample())
        self.assertEqual(base, 987)
        self.assertEqual(states, {'DPDM': 0, 'FAST_CHG': 1, 'AUDIO': 2})

    def test_reject_bad_layout(self):
        for invalid in (b'', sample()[:-1], sample()[::-1], sample().replace(b'\x03\0\0\x06', b'\xff\0\0\x06')):
            self.assertRaises(ValueError, enums, invalid)
        self.assertRaises(ValueError, decode, sample(True))

    def test_module_specific_state_values(self):
        folder = Path(__file__).resolve().parents[2] / 'docs/07-m1'
        definitions = json.loads((folder / 'controller-definitions.json').read_text())
        glink = json.loads((folder / 'controller-charge.json').read_text())['charger']['glink']
        names = definitions['property_ids']
        self.assertEqual(names['USB_INPUT_CURR_LIMIT'], glink['usb_index'])
        self.assertEqual(names['OPLUS_USB_INPUT_CURRENT_LIMIT'], glink['alternate']['index'])
        states = definitions['software_states']
        self.assertEqual(states['charger']['NO_RAM'], states['charger']['SUPPORT'])
        self.assertNotEqual(states['switch']['NO_RAM'], states['charger']['NO_RAM'])
        self.assertFalse(definitions['hardware_status_bits_verified'])
