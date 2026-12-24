"""Read only the pinned ODM binary policy's unconditional AV table and label records."""
import hashlib
import struct

from device import require

DIGEST = '632f984e7e0d03afd9ebae49a23b5258a87b3d6f186f99b8c6489d7fc81d6230'


def av_rules(data, pos, count):
    """Version 30 stores ordinary data in four bytes and extended permissions in 34."""
    require(0 <= count <= 98576, 'AV count')
    for _ in range(count):
        require(pos+12 <= len(data), 'short AV record')
        source, target, kind, spec, value = struct.unpack_from('<HHHHI', data, pos)
        require(spec in (1, 2, 4, 16, 32, 64, 256, 512, 1024), 'unknown AV kind')
        pos += 42 if spec >= 256 else 12
        require(pos <= len(data), 'short extended permission')
        if spec in (1, 16):
            yield source, target, kind, spec, value
    require(pos == len(data), 'AV table boundary')


def review(odm, child, inflate, labels):
    meta = odm[0]+odm[0x200000]
    directory = child(meta, child(meta, 40, 'etc'), 'selinux')
    require(child(meta, directory, 'precompiled_sepolicy')*32 == 0x166cd880, 'merged policy path')
    first = odm[0x16600000]
    length, = struct.unpack_from('<I', first, 0xcd888)
    blocks = first + odm[0x16800000]
    data = b''.join(inflate(blocks[i:i+4096]) for i in range(0x173000, 0x230000, 4096))
    require(length == len(data) and hashlib.sha256(data).hexdigest() == DIGEST and
            data[8:16] == b'SE Linux' and struct.unpack_from('<I', data, 16)[0] == 30,
            'pinned policy version or mapping')
    types = {'init': 848, 'hal_oplus_charger_aidl_exec': 3868, 'hal_oplus_charger_aidl': 3867,
             'vendor_proc_charger': 3808, 'vendor_sysfs_usb_supply': 2883}
    for name, ident in types.items():
        require(struct.pack('<4I', len(name), ident, 1, 0)+name.encode() in data[:0x381cd],
                'policy type '+name)
    for path, name in labels.items():
        require(struct.pack('<I', len(path))+path.encode()+struct.pack('<4I', 0, 1, 1, types[name])
                in data[0x164813:], 'merged label '+path)
    for kind, name in [(6, b'file'), (8, b'dir'), (10, b'lnk_file')]:
        require(struct.pack('<III', len(name), 4, kind) in data[:66098] and
                name+b'file' in data[:66098], 'file class')
    for perm, bit in [(b'read', 2), (b'write', 3), (b'open', 19), (b'search', 29)]:
        require(struct.pack('<II', len(perm), bit)+perm in data[475:880 if bit != 29 else 55900],
                'permission bit')
    count, = struct.unpack_from('<I', data, 0x381cd)
    relevant = {(src, dst, cls, spec): value for src, dst, cls, spec, value
                in av_rules(data[:0x164813], 0x381d1, count)
                if (src, dst) in ((848, 3868), (3867, 3808), (3867, 2883))}
    require(relevant[848, 3868, 2, 16] == 3867, 'init transition')
    for dst in (3808, 2883):
        require(relevant[3867, dst, 8, 1] & (1 << 28) and
                relevant[3867, dst, 6, 1] & 0x40006 == 0x40006 and
                relevant[3867, dst, 10, 1] & 2, 'directory search, file access or symlink read')
    return dict(sha256=DIGEST, version=30, unconditional_records=count, transition=True,
                directory_search=True, file_open_read_write=True, symlink_read=True,
                selected_at_boot_verified=False, target_context_verified=False)


def mapping_digests(odm, child, read):
    """Compare shipped digest files. Only single-extent group-zero ext4 inodes are accepted."""
    meta = odm[0]+odm[0x200000]
    directory = child(meta, child(meta, 40, 'etc'), 'selinux')
    result = {}
    for partition, prefix, blocks in [('system', 'plat', [0x17f30, 0x185bf, 0x18a2f]),
                                      ('system_ext', 'system_ext', [0x1159a, 0x116ab, 0x1173c]),
                                      ('product', 'product', [0x1a5a1, 0x1a728, 0x1a747])]:
        chunks = read(partition.encode(), {0} | {block//512 << 21 for block in blocks})
        first = chunks[0]
        require(first[1080:1082] == b'\x53\xef' and struct.unpack_from('<I', first, 1048)[0] == 2
                and struct.unpack_from('<H', first, 1112)[0] == 256, 'ext4 layout')
        table, = struct.unpack_from('<I', first, 4104)
        group, = struct.unpack_from('<I', first, 1064)

        def contents(ino, size):
            pos = table*4096+(ino-1)*256
            require(0 < ino <= group and pos+256 <= len(first), 'inode group')
            magic, count, _, depth = struct.unpack_from('<4H', first, pos+40)
            logical, length, high, block = struct.unpack_from('<IHHI', first, pos+52)
            require((magic, count, depth, logical, length, high) == (0xf30a, 1, 0, 0, 1, 0)
                    and struct.unpack_from('<I', first, pos+4)[0] == size, 'digest file extent')
            offset = block % 512 * 4096
            return chunks[block//512 << 21][offset:offset+size]

        name = prefix+'_sepolicy_and_mapping.sha256'
        ino = 2
        for component in (['system'] if partition == 'system' else []) + ['etc', 'selinux', name]:
            page = contents(ino, 4096)
            pos, matches = 0, []
            while pos < len(page):
                target, span, length = struct.unpack_from('<IHB', page, pos)
                require(span >= 8+length and span % 4 == 0 and pos+span <= 4096, 'ext4 entry')
                if target and page[pos+8:pos+8+length] == component.encode():
                    matches.append(target)
                pos += span
            require(len(matches) == 1, 'digest path')
            ino = matches[0]
        digest = contents(ino, 65)
        addr = 32*child(meta, directory, 'precompiled_sepolicy.'+name)
        local = addr % 0x200000
        header = odm[addr-local][local:local+113]
        require(struct.unpack_from('<HHHHI', header) == (4, 2, 0o100644, 1, 65) and
                header[48:] == digest and digest.endswith(b'\n') and
                len(bytes.fromhex(digest.decode())) == 32, 'policy mapping mismatch')
        result[partition] = digest.decode().strip()
    return result
