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


def ext4_file(chunks, components, file_size):
    """Read bounded, group-zero files in the pinned ext4 layout, including sparse init."""
    first = chunks[0]
    require(first[1080:1082] == b'\x53\xef' and struct.unpack_from('<I', first, 1048)[0] == 2
            and struct.unpack_from('<H', first, 1112)[0] == 256, 'ext4 layout')
    table, = struct.unpack_from('<I', first, 4104)
    group, = struct.unpack_from('<I', first, 1064)

    def contents(ino, size):
        pos = table*4096+(ino-1)*256
        require(0 < ino <= group and pos+256 <= len(first), 'inode group')
        magic, count, _, depth = struct.unpack_from('<4H', first, pos+40)
        require(magic == 0xf30a and depth in (0, 1) and 1 <= count <= 4 and
                struct.unpack_from('<I', first, pos+4)[0] == size and 0 < size <= 2920928, 'ext4 inode')
        entries = first[pos+52:pos+100]
        if depth == 1:
            # Only the pinned system/lib64 directory uses this single index leaf.
            require(ino == 1745 and size == 24576 and count == 1 and
                    struct.unpack_from('<IIH', entries) == (0, 204327, 0), 'lib64 index')
            leaf = chunks[0x31e00000]
            off = (204327 % 512)*4096
            require(len(leaf) == 1 << 21 and struct.unpack_from('<HHxxH', leaf, off) ==
                    (0xf30a, 6, 0), 'lib64 extents')
            count = 6
            entries = leaf[off+12:off+84]
        output = bytearray(size)
        end = 0
        for idx in range(count):
            logical, blocks, high, start = struct.unpack_from('<IHHI', entries, idx*12)
            require(high == 0 and end <= logical and blocks > 0 and
                    logical+blocks <= (size+4095)//4096, 'ext4 extent')
            end = logical+blocks
            for j in range(blocks):
                key, offset = divmod(start+j, 512)
                dest = (logical+j)*4096
                amount = min(4096, size-dest)
                require(key << 21 in chunks and len(chunks[key << 21]) == 1 << 21, 'ext4 block bounds')
                output[dest:dest+amount] = chunks[key << 21][offset*4096:offset*4096+amount]
        return bytes(output)

    ino = 2
    for component, directory_size in components:
        page = contents(ino, directory_size)
        pos, matches = 0, []
        while pos < len(page):
            target, span, length = struct.unpack_from('<IHB', page, pos)
            require(span >= 8+length and span % 4 == 0 and pos % 4096+span <= 4096, 'ext4 entry')
            if target and page[pos+8:pos+8+length] == component.encode():
                matches.append(target)
            pos += span
        require(len(matches) == 1, 'ext4 path')
        ino = matches[0]
    return contents(ino, file_size)


def mapping_digests(odm, child, read):
    """Compare shipped digest files. Only single-extent group-zero ext4 inodes are accepted."""
    meta = odm[0]+odm[0x200000]
    directory = child(meta, child(meta, 40, 'etc'), 'selinux')
    result = {}
    for partition, prefix, blocks in [('system', 'plat', [0x17f30, 0x185bf, 0x18a2f]),
                                      ('system_ext', 'system_ext', [0x1159a, 0x116ab, 0x1173c]),
                                      ('product', 'product', [0x1a5a1, 0x1a728, 0x1a747])]:
        chunks = read(partition.encode(), {0} | {block//512 << 21 for block in blocks})
        name = prefix+'_sepolicy_and_mapping.sha256'
        path = (['system'] if partition == 'system' else []) + ['etc', 'selinux', name]
        digest = ext4_file(chunks, [(component, 4096) for component in path], 65)
        addr = 32*child(meta, directory, 'precompiled_sepolicy.'+name)
        local = addr % 0x200000
        header = odm[addr-local][local:local+113]
        require(struct.unpack_from('<HHHHI', header) == (4, 2, 0o100644, 1, 65) and
                header[48:] == digest and digest.endswith(b'\n') and
                len(bytes.fromhex(digest.decode())) == 32, 'policy mapping mismatch')
        result[partition] = digest.decode().strip()
    return result


def fatal_dispatch(chunks):
    data = ext4_file(chunks, [('system', 4096), ('lib64', 4096), ('libbase.so', 24576)], 234856)
    digest = hashlib.sha256(data).hexdigest()
    require(digest == 'bd2626b21562ca16d44290f1bbc6e55feb43955d6a32e5935fbb1e56cbe29e4b',
            'libbase image')
    require(data.startswith(b'ro.build.version.sdk\0', 0x88b6) and
            data.startswith(b'ro.build.version.codename\0', 0x8459) and
            data.startswith(b'REL\0', 0x8b48), 'aborter version properties')
    # LogMessage::~LogMessage checks severity before dispatching via liblog or a callable.
    for pc, words in {
        # InitLogging -> SetAborter. The wrapper and local dispatch use the same slot.
        # SetAborter runs before the once-only flag at 0x380e8. The old target
        # can be moved out and an inline or external callable installed.
        0x15348: (0xf0000108, 0x3943a109, 0x370029e9, 0x52800029, 0x3903a109),
        0x15b30: (0xf0000115, 0xf94096a9, 0xf9401120, 0xb4000100, 0xeb09001f,
                   0x54000140, 0xf9001100, 0xf900113f),
        0x15b88: (0xf94096b4, 0xf9401280, 0xf900129f),
        0x15bb8: (0xf9401268, 0xb4000168, 0xeb13011f, 0x540002c0, 0xf9001288, 0xf900127f),
        0x15c1c: (0xf9001294, 0xaa1403e1, 0xf9401260, 0xf9400008, 0xf9400d08, 0xd63f0100),
        0x152d4: (0xaa0203f4,), 0x15314: (0xaa1403e0, 0x910183f4, 0x94006c31),
        0x15bd0: (0x528003c0, 0x2a1f03e1, 0x2a1f03e2, 0x97ffead7, 0x35000100),
        0x15bf8: (0x97ffead0, 0x34000260, 0xd503201f, 0x10008be0, 0x94006a2e),
        0x15c40: (0x97ffeabe, 0x35fffde0),
        0x16db4: (0xf9409508, 0xf9401108, 0xb40004c8), 0x16dcc: (0xf9401929, 0xd63f0120),
        0x1636c: (0xf9409508,), 0x16374: (0xf9401100,),
        0x10748: (0x1013cb54, 0x2a0003f3), 0x10754: (0x10000161, 0xaa1403e0, 0x940080b9,
                  0x2940a688, 0x6b13011f, 0xa9414ff4, 0x7a40b920, 0x1a9f07e0),
        0x10790: (0x50fc0920, 0x910013e1, 0x940080ae, 0x34000080, 0x910013e0,
                   0x94007fcf, 0x14000002, 0x5284e200),
        0x107b8: (0xb900b500, 0x90ffffc0, 0x91116400, 0x940080a3, 0x340001a0,
                   0x90ffffc1, 0x912d2021, 0x910013e0, 0x940080a2, 0x7100001f, 0x1a9f07e8),
        0x107ec: (0xb900b928,), 0x107fc: (0x52800028,), 0x10808: (0xb900b928,),
        0x161d0: (0x7100191f, 0x54000101), 0x161ec: (0x940068a1,),
        0x16234: (0xb9411508, 0x7100191f, 0x54000181, 0x528003c0),
        0x16250: (0x97ffe93a, 0x340007e0), 0x16268: (0x9400689a,),
        0x16350: (0xd0000108, 0x9104c108), 0x16390: (0xd63f0100,),
        0x14cf8: (0x94006dde, 0x94006d5d),
    }.items():
        require(struct.unpack_from(f'<{len(words)}I', data, pc) == words, f'libbase dispatch {pc:x}')
    return dict(libbase_sha256=digest, severity=6, dispatch=['__android_log_call_aborter', 'indirect'],
                setter_before_once_guard=True, sdk_threshold=30, non_rel_uses_liblog=True, wrapper=0x16d80,
                default_calls_abort=True, active_aborter_verified=False)


def init_selection(chunks):
    """Check the precompiled-policy candidate branch in system/bin/init, not boot success."""
    data = ext4_file(chunks, [('system', 4096), ('bin', 4096), ('init', 8192)], 2920928)
    digest = hashlib.sha256(data).hexdigest()
    require(digest == '4f816082c2520163e8d5639faf1bc57839223e3b48170a373b285059b5cad238', 'init image')

    def word(pc):
        return struct.unpack_from('<I', data, pc)[0]

    # The presence of an unlocked device alone does not select a debug policy.
    require(data.startswith(b'INIT_FORCE_DEBUGGABLE\0', 0x27339) and
            data.startswith(b'/debug_ramdisk/userdebug_plat_sepolicy.cil\0', 0x2efa3), 'debug policy names')
    for pc, opcode in [(0x128ab4, 0xf0fff7e0), (0x128ab8, 0x910ce400), (0x128ad0, 0x94060b3c),
                       (0x128ad4, 0xb4000260), (0x128ad8, 0x528e4e88), (0x128ae0, 0x72acaea8),
                       (0x128aec, 0xf100101f), (0x128af0, 0x54000181), (0x128b00, 0x54000101),
                       (0x128b04, 0x94060b07), (0x128b08, 0x360000c0), (0x128b10, 0x70832480),
                       (0x128b18, 0x940607be), (0x128b1c, 0x340110c0), (0x12ad48, 0x708212d4),
                       (0x12ad4c, 0x17fffbe9)]:
        require(word(pc) == opcode, f'init debug branch {pc:x}')
    for pc, path in [(0x128b28, '/odm/etc/selinux/precompiled_sepolicy'),
                     (0x128b4c, '/vendor/etc/selinux/precompiled_sepolicy')]:
        adr = word(pc)
        delta = ((adr >> 5 & 0x7ffff) << 2) | (adr >> 29 & 3)
        require(adr & 0x9f00001f == 0x10000000 and delta >= 0x100000 and
                data.startswith(path.encode()+b'\0', pc+delta-0x200000) and
                word(pc+4) == 0x52800081, 'candidate R_OK')
    for pc, target in [(0x128b40, 0x2aaa10), (0x128b54, 0x2aaa10),  # access
                       (0x129410, 0x2aaa10), (0x129430, 0x2aaa10),
                       (0x12945c, 0x128750), (0x129488, 0x128750),  # paired reads
                       (0x1294e4, 0x2aa710), (0x129de0, 0x2aaa90)]:  # memcmp, open
        require(word(pc) == 0x94000000 | (((target-pc)//4) & 0x3ffffff), 'init call')
    # Two candidates, three 48-byte pairs, missing pair handling, compare and open error.
    for pc, opcode in [(0x128b44, 0x34000cc0), (0x128b58, 0x34000de0),
                       (0x1293ec, 0x9100c37b), (0x1293f0, 0xf102437f), (0x1293f4, 0x540041a0),
                       (0x129414, 0x34000140), (0x129434, 0x35fffdc0), (0x129438, 0x140002b2),
                       (0x129460, 0x360013e0), (0x12948c, 0x36001f00), (0x1294bc, 0xeb0a005f),
                       (0x1294c0, 0x54000161), (0x1294e8, 0x34003480), (0x129cb0, 0x340008a8),
                       (0x129dcc, 0x52a00101), (0x129e04, 0x54fff600)]:
        require(word(pc) == opcode, f'init branch {pc:x}')
    return dict(loader=load_path(data), compiler=compiler_path(data), init_sha256=digest, read_order=['odm', 'vendor'], digest_pairs=3,
                skip_both_unreadable=True, open_failure_fallback=True, loaded_verified=False)


def compiler_path(data):
    """Only the pinned init fallback. Never invoke secilc or load a policy."""
    for offset, literal in [(0x12a4f, b'/dev/sepolicy.XXXXXX'), (0x1d153, b'/system/bin/secilc'),
                            (0x2af1b, b'-o'), (0x1e194, b'/sys/fs/selinux/null')]:
        require(data.startswith(literal+b'\0', offset), 'policy compiler path')
    for pc, target in [(0x129d24, 0x2abce0), (0x129d54, 0x1285a0),  # mkostemp, version reader
                       (0x12bae4, 0x8f220), (0x12baf0, 0x2aa8d0),  # launch, unlink
                       (0x8f25c, 0x2aaa50), (0x8f268, 0x2aa5e0),  # pipe, fork
                       (0x8f500, 0x2aa640), (0x8f714, 0x2aaa70),  # execv, waitpid
                       (0x8f390, 0x2aaa60), (0x12bba0, 0x7f818)]:  # _exit, move fd
        require(struct.unpack_from('<I', data, pc)[0] == 0x94000000 | (((target-pc)//4) & 0x3ffffff),
                f'compiler call {pc:x}')
    groups = {
        # Temporary file, version error, compiler argv[0] and output path.
        0x129d00: (0xb0fff748, 0x91293d08),
        0x129d44: (0x37f80be8,), 0x129d58: (0x36000cc0,),
        0x12b268: (0xd0fff788, 0x91054d08), 0x12b278: (0xa9005008,),
        0x12b2c4: (0xf0fff7e8, 0x913c6d08, 0x910843e9), 0x12b2d4: (0xa9052408,),
        # Retry EINTR. Require matching PID, normal termination and zero exit code.
        0x8f72c: (0x7100111f, 0x54fffec0, 0x6b1402bf, 0x54000581, 0xb94013e8, 0x7200191f, 0x54000700),
        0x8f824: (0x53083d14, 0x34000a94), 0x8f978: (0x52800020, 0x17ffffa0),
        # Unlink before testing the result. The successful branch takes the open descriptor.
        0x12bae8: (0x2a0003f4, 0x910843e0), 0x12baf4: (0x370004b4,),
        0x12bb8c: (0xb9418fe1, 0x12800008, 0x910633e2, 0xb9018fe8),
    }
    for pc, expected in groups.items():
        require(struct.unpack_from(f'<{len(expected)}I', data, pc) == expected, f'compiler branch {pc:x}')
    return dict(path='/system/bin/secilc', zero_exit_required=True, unlink_after_launch=True,
                successful_load_verified=False)


def default_aborter_slot(data):
    """Resolve one GLOB_DAT in the three APS2 groups of the pinned init."""
    require(data.startswith(b'APS2', 0xbbc0), 'packed init relocations')
    pos = 0xbbc4

    def signed():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            require(pos < 0xbdb2, 'short init relocation')
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value - ((128 << shift) if byte & 64 else 0)
        raise ValueError('oversized init relocation')

    require((signed(), signed()) == (70, 0), 'init relocation header')
    address = addend = 0
    hits = []
    for count, flags in [(7, 1), (11, 1), (52, 8)]:
        require((signed(), signed()) == (count, flags), 'init relocation group')
        shared = signed() if flags == 1 else None
        for _ in range(count):
            address += signed()
            info = signed() if shared is None else shared
            addend = addend + signed() if flags == 8 else 0
            if address == 0x2b5480:
                hits.append((info, addend))
    require(pos == 0xbdb2 and hits == [(9 << 32 | 1025, 0)], 'default aborter relocation')
    name, = struct.unpack_from('<I', data, 0x338 + 24*9)
    require(name == 0x142 and data.startswith(b'_ZN7android4base14DefaultAborterEPKc\0', 0x498c+name),
            'default aborter symbol')
    return 0x2b5480


def load_path(data):
    """Static edges from the split-policy helper through the fd and buffer to libselinux."""
    require(data.startswith(b'/system/etc/selinux/plat_sepolicy.cil\0', 0x2ef7d) and
            data.startswith(b'/sys/fs/selinux\0', 0x27329), 'policy paths')
    require(data.startswith(b'Failed to read policy file: \0', 0x266e5) and
            data.startswith(b'SELinux:  Could not load policy\0', 0x25a47), 'policy error messages')
    groups = {
        # argv[1] dispatches separate init stages. A successful exec replaces
        # the calling process image, so handler history cannot span this edge.
        0x79f54: (0xb0fffd21, 0x912d0421, 0xaa1503e0, 0x9408c16c, 0x340006c0),
        0x79f68: (0xf0fffcc1, 0x91095021, 0xaa1503e0, 0x9408c167, 0x34000760),
        0x7a03c: (0xf94016c8,), 0x7a060: (0x1402ae77, 0xf94016c8), 0x7a08c: (0x1401affe,),
        0x125a78: (0x97fff8c2,), 0x127450: (0x94061220,),
        0x127b40: (0xb0fff768, 0x91095108, 0x9104c3e1, 0xaa1303e0, 0xa91323f3, 0xf900a3ff,
                   0x94060aba, 0x528000c0),
        0xe60a8: (0x9400f736,), 0xe60cc: (0x97fea04c, 0xaa1403e0, 0x97fea0c9),
        # Direct InitLogging callers. The /dev/null error handler and the
        # policy setup caller both supply the PID-sensitive function.
        0x7a008: (0xf00011c8, 0x9100416a, 0xf9424108), 0x7a01c: (0xa90023ea, 0x9408c144),
        0x133e44: (0xd0000c08, 0xf9424108, 0xf9008bfb, 0xa90f23ea, 0x9405d9b7),
        0x125a6c: (0x97fda1e4, 0xaa1303e0), 0x8e21c: (0x90fffce0, 0x9126e800),
        0x8e230: (0x94087218, 0x2a0003f3, 0x3100041f, 0x54000641),
        0x8e280: (0x10000a29,), 0x8e290: (0xa90027e8, 0xf90013f7, 0x940870a6),
        # Command-line substring lookup precedes the exact bootconfig value check.
        0x8e42c: (0x940251fd,),
        0x122c60: (0x90fff7e8, 0x9130b508), 0x122c88: (0x94061f4e,),
        0x122d94: (0xf0fff829, 0x913d7529), 0x122df8: (0xb40008c0,),
        0x122e24: (0x540000c0,), 0x122e38: (0x14000036,),
        0x122e58: (0x528e87a8,), 0x122e60: (0x72aeae48,), 0x122e70: (0x52800ca8,),
        0x122ef4: (0x1a9f07e8, 0x3901d128), 0x122f20: (0x940132e2, 0x394103e8, 0x36000920),
        0x122f3c: (0xf100113f, 0x54000861),
        0x122f54: (0x528e4e8a, 0xb9400129, 0x72acaeaa, 0x6b0a013f, 0x1a9f17e9, 0x90000cca, 0x3901d149),
        0x12304c: (0xf0000caa, 0x3901d15f),
        # InitLogging receives a PID-aware aborter. Static checks only, never invoke it.
        0x125a74: (0x97fda261,), 0x8e47c: (0x910003e2,),
        0x8e490: (0x10fff9a9, 0xf90013f5, 0xa90027e8, 0x94087025),
        0x8e3d4: (0x940871bf, 0x7100041f, 0x540000a0),
        0x8e3ec: (0x14087059, 0x528000c0, 0x940254f3),
        0x1237e4: (0x94061b7f, 0x34000b80, 0x3100041f, 0x54000b80),
        0x1238cc: (0xf0000ca8, 0x3941d108, 0x360005a8),
        0x1238e8: (0x528004c9, 0x528c6048, 0x910123e0, 0x3900a3e9, 0xd0fff7a9,
                   0x911b6529, 0x790093e8, 0x528cece8, 0x3dc00120, 0x72ae4ca8,
                   0x9100a3e1, 0x2a1f03e2, 0x39012bff, 0xb9003be8, 0x3c8293e0,
                   0x3900f3ff, 0x94061d72),
        0x123954: (0x94061c43, 0x528000a0, 0x94062091),
        0x123970: (0x52800060,), 0x123980: (0x72bbd5a0, 0x97fffed6),
        0x123998: (0x52800060,), 0x1239a8: (0x72bbd5a0, 0x97fffecc),
        0x123528: (0x52800068, 0x72bbd5a8, 0x6b0802bf, 0x540000c0),
        0x123554: (0x529bd5a1, 0x52832d22, 0x52987a83, 0x528011c0, 0x7200011f,
                   0x72bfdc21, 0x72a50242, 0x9a941524, 0x72b43643, 0x94061e96),
        # Negative read and load results take distinct severity-6 logging branches.
        0x1273a0: (0x528000c0, 0xaa1f03e1, 0x94060c76, 0x37005a60),
        0x127f14: (0x528000c3,), 0x127f2c: (0xf0fff7f6, 0x911b96d6),
        0x127f5c: (0x94060999, 0xb9000274, 0x3944e3e8, 0x3707a288, 0x17fffd17),
        0x127458: (0x528000c0, 0xaa1f03e1, 0x94060c48, 0x37006160),
        0x128090: (0xb9400293,), 0x1280a4: (0x528000c3,),
        0x1280bc: (0xb0fff7f6, 0x91291ed6), 0x1280e4: (0x94060937, 0xb9000293, 0xf85d83a0, 0xb5ff9c00, 0x17fffcf0),
        # access(R_OK), output at sp+304, success takes the common fd reader.
        0x1271fc: (0x3083ec00, 0x52800081),
        0x127218: (0x94060dfe, 0x3100041f, 0x540000a0, 0x9104c3e0, 0x94000619, 0x36000580, 0x14000058),
        0x127390: (0xb94133e0, 0x910403e1, 0x94060d72, 0x370000a0),
        # set_selinuxmnt, select inline or heap buffer at sp+256 and pass its length.
        0x127428: (0x90fff800, 0x910ca400, 0x94061224, 0x394403e8, 0xa950a7ea, 0xd341fd0b,
                   0x7200011f, 0x910403e8, 0x9a881520, 0x9a8a0161, 0x94061220, 0x36f800a0),
        0x1274cc: (0x94060f41, 0x2a0003f3),
        0x12779c: (0x7100067f, 0x1a9f07e8, 0x4a150108, 0x37000108, 0x2a1503e0, 0x94061158, 0x340000a0),
    }
    for pc, words in groups.items():
        require(struct.unpack_from(f'<{len(words)}I', data, pc) == words, f'policy loader {pc:x}')
    require(data.startswith(b'/proc/sysrq-trigger\0', 0x196d9), 'init fatal handler path')
    require(data.startswith(b'/proc/cmdline\0', 0x1ec2d) and
            data.startswith(b'androidboot.init_fatal_panic\0', 0x29f5d), 'panic selector')
    require(data.startswith(b'/dev/null\0', 0x2a9ba), 'init stdio path')
    calls = [pc for pc in range(0x74000, 0x2a9bb4, 4)
             if struct.unpack_from('<I', data, pc)[0] == 0x94000000 | ((0x2aa530-pc)//4)]
    require(calls == [0x7a020, 0x8e298, 0x8e49c, 0x133e54], 'init logging callers')
    require(data.startswith(b'selinux_setup\0', 0x1eb41) and data.startswith(b'second_stage\0', 0x14254),
            'init stage arguments')
    return dict(stage_calls={'selinux_setup': [0x125a6c, 0x125a74], 'second_stage': [0xe60cc, 0xe60d4]},
                second_stage_exec=0x127b58, default_slot=default_aborter_slot(data), default_sites=[calls[0], calls[3]],
                pid_aware_sites=calls[1:3], later_override_excluded=False,
                panic_key='androidboot.init_fatal_panic', panic_flag=0x2ba074, pid1_handler=0x1237c0, conditional_sysrq=True, restart_request=True,
                reader='ReadFdToString', load='security_load_policy', conditional_setenforce=True,
                read_error_log=0x127ef8, load_error_log=0x128090, log_severity=6,
                failure_exit_verified=False, kernel_acceptance_verified=False, enforcement_verified=False)
