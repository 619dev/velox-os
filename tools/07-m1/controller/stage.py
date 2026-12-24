"""Stage only pinned vendor DTs, overlays and the USB dependency set. No adb."""
import json
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from device import require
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


def drivers(src, dest, headers):
    with (src / 'vendor_boot.img').open('rb') as fp:
        fp.seek(4096)
        data = subprocess.check_output(['lz4', '-dc'], input=fp.read(headers['vendor_boot']['ramdisk_bytes']))
    spec = json.loads((Path(__file__).resolve().parents[3] / 'platform/oneplus12/usb-lab.json').read_text())
    wanted = set(record('usb')['vendor_usb_set']) | set(spec['additional_vendor_modules'])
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
            if driver in wanted:
                require(data[pos:pos+4] == b'\x7fELF', 'expected module')
                with (dest / (driver + '.ko')).open('xb') as fp:
                    fp.write(data[pos:end])
                wanted.remove(driver)
        pos = (end + 3) & ~3
    require(not wanted, 'missing drivers')


if __name__ == '__main__':
    images, folder = map(Path, sys.argv[1:])
    info = layout(record('receipt'), images)
    require(info == record('layout'), 'wrong image layout')
    folder.mkdir(mode=0o700)
    trees(images, folder, info)
    drivers(images, folder, info)
