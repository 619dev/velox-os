"""Verify selected ODM and vendor files of the pinned PJD110 OTA without mounting a filesystem."""
import argparse
import ctypes
import ctypes.util
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import zipfile

from device import require
from input_markers import check_input_markers, OCP_BINDINGS
from extract import decode
from kit import fields, selected

RECORD = Path(__file__).resolve().parents[2]/'docs/07-m1'
INIT_FILE = 'vendor.oplus.hardware.charger-V10-service.rc'
OLC = '/sys/class/oplus_chg/common/chg_olc_config'
INPUTS = {0x135000: '/proc/charger/input_current_now',
          0x137000: '/sys/class/oplus_chg/usb/input_current_now',
          0x13a000: '/sys/class/power_supply/usb/input_current_now'}
# Physical ODM block offset -> decoded LZ4 fragment digest. These are positive
# matches, never a claim that all EROFS files were recovered or parsed.
BLOCKS = {
    0x132000: '1d0edb9c350339c9172762fddcc85f2b53751ff5752e2b8f82acd98a45f0b31b',
    0x135000: '370a63b07ac96bad8206c2f9ebad47ce44c32e8251aaa7bbdf6d43689736a01d',
    0x13a000: 'a5f6c6d9d69f9310804b19c26bb884e890c8c5a751cd23fa559afe9ac8f9e528',
    0x13b000: '2993fa05948847fdab55123b15f4f8ea15f76ebcf475980ec3acb847af2976ae',
    0x137000: 'fab94fbf6b024578eedadc63f7ea0551edcf32bf86a7bb063cf23ca3bbd9c83f',
    0x166b5000: '050038e0409965260f49b397b6b54b240683a2c3a8cf823ee9a234f78e6812c6',
}


@lru_cache(maxsize=1)
def decoder():
    lib = ctypes.util.find_library('lz4')
    require(lib, 'liblz4 is required for the pinned ODM blocks')
    decompress = ctypes.CDLL(lib).LZ4_decompress_safe
    decompress.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    decompress.restype = ctypes.c_int
    return decompress


def inflate(raw):
    decompress = decoder()
    require(len(raw) == 4096, 'short ODM block')
    data = raw.lstrip(b'\0')
    buf = ctypes.create_string_buffer(65536)
    size = decompress(data, buf, len(data), len(buf))
    require(size > 0, 'invalid LZ4 block')
    return buf.raw[:size]


def fragment(raw, offset):
    data = inflate(raw)
    require(hashlib.sha256(data).hexdigest() == BLOCKS[offset],
            'unexpected ODM fragment')
    return data


def dlkm(stream, manifest, base, partition, size):
    # A small set of fixed physical ranges, validated against entire ELF files
    # from vendor_boot. Some have an uncompressed partial final block.
    parts = [part for tag, _, part in fields(manifest)
             if tag == 13 and selected(part, {1: 2})[1] == partition]
    require(len(parts) == 1, 'DLKM partition')
    info = selected(selected(parts[0], {7: 2})[7], {1: 0, 2: 2})
    require(info[1] == size, 'unexpected vendor_dlkm size')
    image = bytearray()
    for key, _, raw in fields(parts[0]):
        if key != 8:
            continue
        op = selected(raw, {1: 0, 2: 0, 3: 0, 6: 2, 8: 2})
        extent = selected(op[6], {1: 0, 2: 0})
        require(extent[1]*4096 == len(image) and (extent[1]+extent[2])*4096 <= info[1]
                and 0 < op[3] <= 5 << 20, 'invalid vendor_dlkm extent')
        stream.seek(base + op[2])
        blob = stream.read(op[3])
        require(len(blob) == op[3] and hashlib.sha256(blob).digest() == op[8], 'DLKM operation digest')
        image.extend(decode(op[1], blob, extent[2]*4096))
    require(len(image) == info[1] and hashlib.sha256(image).digest() == info[2], 'DLKM partition digest')
    return image, info[2].hex()


def scan_blocks(image, *, monitor_blocks=()):
    # Separate raw and single-block LZ4 views. Neither reconstructs split strings.
    terms = (b'input_current_now', b'usb_in_imon', b'rsense', b'current_shunt', b'ibus_adc',
             b'bus_shunt', b'iin_monitor', b'input_sense_resistor', b'ibus_rsns',
             b'vbus_ocp', b'usb_ocp', b'vbus_fuse', b'ibus_shunt', b'usbin_ocp', b'ibus_rsense',
             b'input_shunt', b'vsense_ohm', b'ibus_sense_resistor', b'overcurrent_gpio')
    helpers = {'oplus_usb_node_add': [], 'oplus_usb_node_delete': []}
    registrations = 0
    log_blocks = []
    decoded = 0
    for start in range(0, len(image), 4096):
        raw = bytes(image[start:start+4096])
        try:
            view = inflate(raw)
        except ValueError:
            view = b''
        decoded += bool(view)
        text = raw.lower()+b'\0'+view.lower()
        require(b'nvmem_add_cell_lookups' not in text and b'nvmem_del_cell_lookups' not in text, 'review dynamic cell registration')
        registrations += b'tracepoint_probe_register' in text
        require(b'rwmmio' not in text, 'review MMIO subscriber')
        if b'ocp_log\0' in text:
            log_blocks.append(start//4096)
        check_input_markers(text, 'DLKM', monitor_block=start//4096 in monitor_blocks)
        for name, hits in helpers.items():
            if name.encode() in text:
                hits.append(start//4096)
        require(not any(term in text for term in terms), 'review DLKM current provider or shunt')
    return dict(trace_registration_blocks=registrations, ocp_name_blocks=log_blocks,
                helper_blocks=helpers, blocks=len(image)//4096, decoded_blocks=decoded, terms=[t.decode() for t in terms])


def pmic_monitor(image):
    # Resolve both alias hits and pin the whole module before interpreting any offsets.
    def block(i):
        return inflate(bytes(image[i*4096:(i+1)*4096]))

    aliases = block(0xaee).splitlines()
    name = b'oplus_bsp_dfr_pmic_monitor'
    module = b''.join(block(i) for i in range(0x10df, 0x10e5))
    digest = hashlib.sha256(module).hexdigest()
    require(digest == '90b3d9edb089fe290b01bd2ee2e10a2fb740ae4ad1ecbca731efe451aa07cb86' and
            b'name='+name+b'\0' in module, 'PMIC monitor module')
    for token in OCP_BINDINGS:
        require(b'alias of:N*T*C'+token+b' '+name in aliases and
                b'alias=of:N*T*C'+token+b'\0' in module, 'OCP binding')
    # RELA CALL26 records for the getter, two reads and the regmap update in ocp_reg_clear.
    for offset, pc, symbol in [(0x8a18, 0x1454, 225), (0x9df8, 0x2a80, 248),
                               (0x9f60, 0x2b30, 248), (0xa188, 0x2c88, 250)]:
        require(struct.unpack_from('<QQq', module, offset) == (pc, symbol << 32 | 283, 0),
                'monitor call relocation')
    require(struct.unpack_from('<II', module, 0x64a8+0xc0) == (0x5ac00908, 0x79002268) and
            struct.unpack_from('<II', module, 0x16e0+0x2be4) == (0xb4000120, 0x9400001a) and
            struct.unpack_from('<11I', module, 0x16e0+0x2c60) ==
            (0x79402008, 0xaa0003f3, 0xf9400400, 0x52801fe2, 0x52800023, 0xaa1f03e4,
             0x11039514, 0x2a1f03e5, 0x2a1f03e6, 0x12003e81, 0x94000000), 'conditional OCP clear')
    # Both getters reference the same global as the probe. The second getter caches its address.
    for offset, pc in [(0x9d08, 0x297c), (0x9d68, 0x299c), (0x9f30, 0x2b00)]:
        require(struct.unpack_from('<QQq', module, offset) == (pc, 245 << 32 | 277, 0),
                'OCP state relocation')
    for offset, pc in [(0x9d38, 0x298c), (0x9d80, 0x29a0)]:
        require(struct.unpack_from('<QQq', module, offset) == (pc, 168 << 32 | 286, 0x2d8),
                'OCP pointer relocation')
    # The first successful read supplies a byte count. Each entry triggers a fresh cell read.
    # Zero entries also reach the device check. No nonzero fault flag gates the clear there.
    for pc, words in {
            # ocp_status_gen3_show reads three separate halfword/byte pairs.
            0x1454: (0x94000000, 0xb4000c40, 0x79400004, 0x39400805, 0xaa0003f4),
            0x1498: (0x79400a84, 0x39401a85), 0x14c4: (0x79401284, 0x39402a85),
            0x2978: (0x90000000, 0x91000000, 0xd65f03c0),
            0x2988: (0x90000008, 0xf9400100, 0xb4000040, 0xd65f03c0, 0x90000000,
                     0x91000000, 0xf9000100, 0xd65f03c0),
            0x2afc: (0x9000001a, 0x9100035a, 0x5280005b),
            0x2a88: (0xb13ffc1f, 0x54000143),
            0x2ab4: (0xf94007e8,), 0x2ac4: (0xd341fd02, 0xb9001282),
            0x2ad8: (0xb9401288, 0x7100051f, 0x540007eb),
            0x2b20: (0xeb0802df, 0x540008c2), 0x2b30: (0x94000000, 0xaa0003f8, 0xb140041f, 0x54000109),
            0x2b58: (0x17ffffb8, 0xf9400be8, 0x910006a9, 0xeb09011f, 0x540005c9),
            0x2ae4: (0xaa1f03f5, 0xaa1f03f6),
            0x2b6c: (0x8b150308, 0xaa1803e0, 0x39400109, 0x39400519, 0x53047d2a,
                     0x1200093c, 0x33180d59, 0x94000000),
            0x2b9c: (0x78357b59,), 0x2bbc: (0x383b6b5c,),
            0x2bc8: (0x910006d6, 0x91000ab5, 0x9100137b, 0xeb0802df, 0x54fff98b),
            0x2be0: (0xf9400100, 0xb4000120, 0x9400001a, 0x2a0003f8, 0x34fff240),
            0x2c18: (0x12804098, 0x17ffff87), 0x2c3c: (0x128002b8,),
            0x2a4c: (0x2a1803e0,),
    }.items():
        require(struct.unpack_from(f'<{len(words)}I', module, 0x16e0+pc) == words, f'OCP branch {pc:x}')
    return dict(name=name.decode(), sha256=digest, conditional_regmap_update=True,
                state_stride=4, field_store_offsets=[0, 2], cached_state_pointer=True,
                atomic_publication_verified=False, entry_bytes=2, reread_per_entry=True, low_mask=7, high_shift=4,
                coherent_snapshot_verified=False, empty_count_reaches_device_check=True,
                missing_device_errno=-517, short_entry_errno=-22,
                register_offset=0xe5, mask=255, value=1, independent_protection_verified=False)


def module_matches(stream, manifest, base, staged):
    system, digest_system = dlkm(stream, manifest, base, b'system_dlkm', 6615040)
    image, digest_vendor = dlkm(stream, manifest, base, b'vendor_dlkm', 48820224)
    ranges = {'dwc3_msm.ko': (0x5a4, 0x5ba, 0),
              'protection/i2c_msm_geni.ko': (0x6d9, 0x6e7, 0),
              'protection/msm_gpi.ko': (0xe6f, 0xe7d, 3817),
              'pmic_glink.ko': (0x184d, 0x1850, 3474),
              'protection/qcom_spmi_pmic.ko': (0x28a8, 0x28aa, 0),
              'protection/spmi_pmic_arb.ko': (0x2b4a, 0x2b50, 0),
              'wcd_usbss_i2c.ko': (0x2d59, 0x2d63, 0),
              'oplus_chg_v2.ko': (0x13ff, 0x1721, 2042),
              'adc/qcom_spmi_adc5_gen3.ko': (0x28a2, 0x28a7, 3666),
              'adc/qcom_vadc_common.ko': (0x28b4, 0x28b8, 0),
              'protection/qti_ocp_notifier.ko': (0x29bc, 0x29be, 0),
              'adc/qti_glink_adc.ko': (0x29ba, 0x29bc, 0)}
    matches = {}
    for name, (start, stop, tail) in ranges.items():
        digest = hashlib.sha256()
        for block in range(start, stop):
            digest.update(inflate(bytes(image[block*4096:(block+1)*4096])))
        digest.update(image[stop*4096:stop*4096+tail])
        require(digest.digest() == hashlib.sha256((staged/name).read_bytes()).digest(),
                'different DLKM driver ' + name)
        matches[Path(name).name] = digest.hexdigest()
    debug = b''.join(inflate(bytes(image[i*4096:(i+1)*4096])) for i in range(0x29c5, 0x29c8))
    require(hashlib.sha256(debug).hexdigest() ==
            'dcd741d76b4248c10392b30eb3abe6a4ac44b170bb906c95c7b7619231f0f9cc' and
            b'depends=pmic_glink\0' in debug and b'pmic_glink_write\0' in debug,
            'review QTI battery debug transport')
    monitor = pmic_monitor(image)
    scans = dict(system_dlkm=scan_blocks(system), vendor_dlkm=scan_blocks(image, monitor_blocks=(0xaee, 0x10e1)))
    require(scans['vendor_dlkm']['ocp_name_blocks'] == [0x10e1, 0x29bc] and
            not scans['system_dlkm']['ocp_name_blocks'], 'review OCP cell users')
    start, stop, _ = ranges['oplus_chg_v2.ko']
    require(not any(scans['system_dlkm']['helper_blocks'].values()) and
            all(hits and all(start <= block < stop for block in hits)
                for hits in scans['vendor_dlkm']['helper_blocks'].values()), 'review USB table consumers')
    return dict(pmic_monitor=monitor, partition_sha256=digest_vendor, system_partition_sha256=digest_system,
                block_scan=scans, matching_vendor_boot_modules=matches,
                battery_debug_depends_on_glink=True)


def read_chunks(stream, manifest, base, partition, wanted):
    parts = [part for tag, _, part in fields(manifest)
             if tag == 13 and selected(part, {1: 2})[1] == partition]
    require(len(parts) == 1, 'missing or duplicate partition')
    # Pinned EROFS layout only. Follow the directory chain rather than
    # assigning an init file name based on nearby text.
    chunks = {}
    for key, _, raw in fields(parts[0]):
        if key != 8:
            continue
        op = selected(raw, {1: 0, 2: 0, 3: 0, 6: 2, 8: 2})
        extent = selected(op[6], {1: 0, 2: 0})
        start, length = extent[1]*4096, extent[2]*4096
        if start not in wanted:
            continue
        require(start not in chunks and length == 0x200000 and 0 < op[3] <= 5 << 20, 'partition operation')
        stream.seek(base+op[2])
        blob = stream.read(op[3])
        require(len(blob) == op[3] and hashlib.sha256(blob).digest() == op[8], 'partition digest')
        chunks[start] = decode(op[1], blob, length)
    require(chunks.keys() == wanted, 'missing partition metadata')
    return chunks


def read_odm(stream, staged):
    magic, version, size, signatures = struct.unpack('>4sQQI', stream.read(24))
    require(magic == b'CrAU' and version == 2 and 0 < size <= 64 << 20, 'payload header')
    manifest = stream.read(size)
    require(selected(manifest, {3: 0}).get(3, 4096) == 4096, 'block size')
    base = 24+size+signatures
    chunks = read_chunks(stream, manifest, base, b'odm', {0, 0x200000, 0x16600000, 0x16800000, 0x5a600000, 0x5a800000})
    vendor = read_chunks(stream, manifest, base, b'vendor', {0, 0x1000000, 0x8800000})
    metadata = chunks[0] + chunks[0x200000]
    require(metadata[1024:1028] == bytes.fromhex('e2e1f5e0') and metadata[1036] == 12 and
            struct.unpack_from('<I', metadata, 1064)[0] == 0, 'ODM superblock')
    nid, = struct.unpack_from('<H', metadata, 1038)
    for component in ('etc', 'init', INIT_FILE):
        nid = child(metadata, nid, component)
    require(nid * 32 == 0x166b2fa0, 'unexpected charger inode')
    inode = chunks[0x16600000][0xb2fa0:0xb2fe8]
    require(struct.unpack_from('<HHH', inode) == (6, 2, 0o100644) and
            struct.unpack_from('<I', inode, 8)[0] == 8308 and
            inode[48:72] == bytes.fromhex('000000000100000000100120b466010074000000b5660100'),
            'charger init size or compressed mapping changed')
    found = {}
    for offset in BLOCKS:
        local = offset % 0x200000
        found[offset] = fragment(chunks[offset-local][local:local+4096], offset)
    require(len(found[0x166b5000]) == 8308, 'partial charger init')
    from service_policy import audit
    service = audit(chunks, vendor, found[0x166b5000], child, inflate, INPUTS, OLC)
    from merged_policy import review, mapping_digests, init_selection, fatal_dispatch
    service['merged_policy'] = review(chunks, child, inflate, service['selinux']['genfs_prefixes'])
    service['merged_policy']['matching_digest_files'] = mapping_digests(
        chunks, child, lambda name, wanted: read_chunks(stream, manifest, base, name, wanted))
    service['merged_policy']['selection'] = init_selection(read_chunks(
        stream, manifest, base, b'system', {0, 0x13e00000, 0x15c00000, 0x15200000, 0x15400000}))
    service['merged_policy']['selection']['loader']['fatal'] = fatal_dispatch(read_chunks(
        stream, manifest, base, b'system', {0, 0x31e00000, 0x28e00000, 0x29c00000, 0x2a800000,
                                           0x2e200000, 0x34600000, 0x2dc00000}))
    return found, module_matches(stream, manifest, base, staged), service


def child(metadata, nid, component):
    """One inline directory in the pinned compact-inode layout."""
    base = nid*32
    require(base+32 <= len(metadata), 'directory bounds')
    fmt, attrs, mode, _, size = struct.unpack_from('<HHHHI', metadata, base)
    start = base+32+(8+4*attrs if attrs else 0)
    require(fmt == 4 and mode & 0o170000 == 0o040000 and
            12 <= size < 4096 and start+size <= len(metadata), 'unexpected inline directory')
    data = metadata[start:start+size]
    first, = struct.unpack_from('<H', data, 8)
    require(12 <= first < size and first % 12 == 0, 'directory index')
    entries = list(struct.iter_unpack('<QHBB', data[:first]))
    matches = []
    for i, (child_nid, begin, _, _) in enumerate(entries):
        end = entries[i+1][1] if i+1 < len(entries) else size
        require(first <= begin < end <= size, 'directory name bounds')
        if data[begin:end] == component.encode():
            matches.append(child_nid)
    require(len(matches) == 1, 'missing or duplicate init path component')
    return matches[0]


def owner_rule(text):
    scope = None
    rules = []
    for line in text.splitlines():
        words = line.split('#', 1)[0].split()
        if not words:
            continue
        if words[0] in ('on', 'service', 'import'):
            scope = words
        elif OLC in words:
            rules.append((scope, words))
    require(rules == [(['on', 'property:sys.boot_completed=1'], ['chown', 'system', 'system', OLC])],
            'review OLC action or trigger')
    return dict(attribute=OLC, trigger='sys.boot_completed=1', requested_owner='system',
                requested_group='system', chmod_in_fragment=False, applied_verified=False,
                selinux_write_verified=False)


def inspect_ota(path, staged):
    receipt = json.loads((RECORD/'receipt.json').read_text())
    with path.open('rb') as src:
        digest = hashlib.sha256()
        for chunk in iter(lambda: src.read(4 << 20), b''):
            digest.update(chunk)
        require(digest.hexdigest() == receipt['zip_sha256'], 'not the pinned full OTA')
        src.seek(0)
        with zipfile.ZipFile(src) as archive, archive.open('payload.bin') as stream:
            data, modules, service = read_odm(stream, staged)
    for offset, label in INPUTS.items():
        require(label.encode() in data[offset].split(b'\0'), 'ODM input reference')
    require(OLC.encode() in data[0x13b000].split(b'\0') and
            b'vendor.oplus.hardware.charger-V10-ndk.so' in data[0x132000].split(b'\0'),
            'ODM charger references')
    require(b'service oplus_charger_hal_service /odm/bin/hw/vendor.oplus.hardware.charger-V10-service'
            in data[0x166b5000].splitlines(), 'ODM service declaration')
    return dict(zip_sha256=digest.hexdigest(), vendor_dlkm=modules, service=service, partition='odm', init_path='/odm/etc/init/'+INIT_FILE,
                fragment_sha256={hex(k): v for k, v in BLOCKS.items()},
                olc=owner_rule(data[0x166b5000].decode()), input_path_literals=list(INPUTS.values()),
                input_provider_verified=False, complete_policy=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ota', type=Path)
    parser.add_argument('staged', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_ota(args.ota, args.staged), indent=2, sort_keys=True))
