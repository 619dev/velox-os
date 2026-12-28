"""Inspect pinned ramdisks in memory. Never extract or execute archive entries."""
import re
import subprocess
import struct

if __package__:
    from .modules import require
else:
    from modules import require


def entries(data):
    pos = 0
    while True:
        require(data[pos:pos+6] == b'070701' and pos+110 <= len(data), 'invalid newc header')
        size = int(data[pos+54:pos+62], 16)
        length = int(data[pos+94:pos+102], 16)
        pos += 110
        require(length > 1 and pos+length <= len(data) and data[pos+length-1] == 0, 'newc name')
        name = data[pos:pos+length-1]
        pos = (pos+length+3) & ~3
        end = pos+size
        require(end <= len(data), 'short newc entry')
        if name == b'TRAILER!!!':
            require(not size and not any(data[end:]), 'unscanned ramdisk tail')
            return
        yield name, data[pos:end]
        pos = (end+3) & ~3


SENSE = re.compile(rb'input_rsns|ibus_calibration|vbus_current_sense|current_shunt|usbin_shunt|'
                   rb'usbin_current_scale|i_in_sense|rsns_uohms|rsense_uohms|vbus_shunt|'
                   rb'input_shunt|ibus_sense_resistor|ibus_shunt|usb_ocp_gpio|ibus_rsns|usb_in_imon|'
                   rb'ibus_adc_scale|usbin_ocp|ibus_ocp_irq', re.I)
WARNING = re.compile(rb'panic_on_warn|warn_limit|panic_on_taint', re.I)


def inspect(data):
    files = modules = config = 0
    direct = []
    common = []
    for name, payload in entries(data):
        files += 1
        require(not SENSE.search(payload), 'review input feedback in ' + name.decode())
        require(not WARNING.search(payload), 'review warning policy in ' + name.decode())
        if name.endswith(b'.ko'):
            modules += 1
            continue
        if name.endswith((b'.rc', b'.conf', b'.prop', b'contexts', b'.cil', b'.sh')):
            config += 1
        if b'olc_config' in payload.lower() or b'olc_config' in name.lower():
            direct.append(name.decode())
        if b'oplus_chg/common' in payload:
            common.append(name.decode())
    return dict(entries=files, modules=modules, config_files=config,
                direct_olc_literals=direct, common_path_literals=common)


def check_boot_arguments(src, headers):
    """Scan only the v4 headers and vendor bootconfig. Bootloader additions
    and the live command line are outside the scope of this check.
    """
    for name in ('boot', 'init_boot', 'recovery', 'vendor_boot'):
        with (src / (name+'.img')).open('rb') as image:
            head = image.read(4096)
            require(len(head) == 4096, 'short boot header')
            arguments = head[44:1580]
            if name == 'vendor_boot':
                info = headers[name]
                table = struct.unpack_from('<I', head, 2112)[0]
                sizes = (info['ramdisk_bytes'], info['dtb_bytes'], table)
                image.seek(4096 + sum((size+4095) & ~4095 for size in sizes))
                config = image.read(info['bootconfig_bytes'])
                require(len(config) == info['bootconfig_bytes'], 'short vendor bootconfig')
                arguments = head[28:2076] + b'\n' + config
            require(not WARNING.search(arguments), 'review warning arguments in ' + name)
            require(not SENSE.search(arguments), 'review input arguments in ' + name)


def scan(src, headers):
    check_boot_arguments(src, headers)
    result = {}
    for name in ('init_boot', 'vendor_boot', 'recovery'):
        with (src/(name+'.img')).open('rb') as image:
            image.seek(4096)
            raw = image.read(headers[name]['ramdisk_bytes'])
        info = inspect(subprocess.check_output(['lz4', '-dc'], input=raw))
        require(not info['direct_olc_literals'], 'review OLC permission references')
        result[name] = info
    return dict(images=result, normal_boot_policy_complete=False, shunt_verified=False)
