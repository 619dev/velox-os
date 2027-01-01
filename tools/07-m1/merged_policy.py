"""Read only the pinned ODM binary policy's unconditional AV table and label records."""
import hashlib
import io
import zipfile
import struct

from device import require

DIGEST = '632f984e7e0d03afd9ebae49a23b5258a87b3d6f186f99b8c6489d7fc81d6230'


def av_rules(data, pos, count, *, limit=98576):
    """Version 30 stores ordinary data in four bytes and extended permissions in 34."""
    require(0 <= count <= limit, 'AV count')
    for _ in range(count):
        require(pos+12 <= len(data), 'short AV record')
        source, target, kind, spec, value = struct.unpack_from('<HHHHI', data, pos)
        require(spec in (1, 2, 4, 16, 32, 64, 256, 512, 1024), 'unknown AV kind')
        pos += 42 if spec >= 256 else 12
        require(pos <= len(data), 'short extended permission')
        if spec in (1, 16):
            yield source, target, kind, spec, value
    require(pos == len(data), 'AV table boundary')


def sysfs_prefixes(data, path):
    """Fixed version-30 sysfs genfs records, with the pinned empty category sets."""
    require(data[0x16900c:0x169019] == struct.pack('<I5sI', 5, b'sysfs', 641), 'sysfs genfs')
    pos = 0x169019
    matches = []
    for _ in range(641):
        size, = struct.unpack_from('<I', data, pos)
        pos += 4
        require(0 < size <= 0x177dae - pos - 36, 'sysfs label extent')
        prefix = data[pos:pos+size]
        pos += size
        kind, user, role, target = struct.unpack_from('<4I', data, pos)
        require((kind, user, role) == (0, 1, 1) and
                struct.unpack_from('<5I', data, pos+16) == (1, 1, 64, 0, 0), 'sysfs context')
        if path.startswith(prefix):
            matches.append((prefix, target))
        pos += 36
    require(pos == 0x177dae, 'sysfs genfs boundary')
    return matches


def type_sets(data, pos, total):
    """Read the final version-30 type-to-attribute ebitmaps, including self bits."""
    result = {}
    for ident in range(1, total + 1):
        require(pos + 12 <= len(data), 'short type bitmap')
        width, high, count = struct.unpack_from('<III', data, pos)
        pos += 12
        require(width == 64 and 0 < count <= (total + 63) // 64 and
                pos + count * 12 <= len(data), 'type bitmap size')
        members = set()
        previous = -64
        for _ in range(count):
            base, bits = struct.unpack_from('<IQ', data, pos)
            pos += 12
            require(base % 64 == 0 and previous < base and bits and
                    base + bits.bit_length() <= total, 'type bitmap node')
            previous = base
            while bits:
                members.add(base + (bits & -bits).bit_length())
                bits &= bits - 1
        require(high == previous + 64 and ident in members, 'type bitmap identity')
        result[ident] = members
    require(pos == len(data), 'trailing type data')
    return result


def expanded_sysfs_masks(rules, memberships):
    """Unconditional file and directory allows only. This cannot authorize access."""
    masks = {src: [0, 0] for src in (848, 1536, 1562, 3867)}
    for src, dst, kind, spec, mask in rules:
        if spec == 1 and kind in (6, 8) and dst in memberships[418]:
            for subject, pair in masks.items():
                if src in memberships[subject]:
                    pair[0 if kind == 6 else 1] |= mask
    return masks


def sysfs_constraints(data, pos, end, kind, name, permissions):
    """Evaluate selected postfix constraints with unknown MLS comparisons.

    For the pinned policy, target type 418 alone resolves the selected expressions.
    Leave source and level comparisons unknown. No access decision is made here.
    """
    def words(count):
        nonlocal pos
        require(pos + 4 * count <= end <= len(data), 'short constraint')
        row = struct.unpack_from('<' + str(count) + 'I', data, pos)
        pos += 4 * count
        return row

    def contains_target():
        width, high, count = words(3)
        require(width == 64 and high <= 4032 and count <= high // 64, 'constraint bitmap')
        previous, found = -64, False
        for _ in range(count):
            base, low, upper = words(3)
            require(previous < base < high and base % 64 == 0 and (low or upper), 'constraint bits')
            if base <= 417 < base + 64:
                found = bool((low | upper << 32) & (1 << (417 - base)))
            previous = base
        require(previous + 64 == high, 'constraint high bit')
        return found

    size, common, cls, _, extra, rules = words(6)
    require((size, common, cls) == (len(name), 4, kind) and
            data[pos:pos+size+4] == name + b'file', 'constraint class')
    pos += size + 4
    for _ in range(extra):
        length, _ = words(2)
        pos += length
    matched = []
    for _ in range(rules):
        mask, count = words(2)
        stack = []
        for _ in range(count):
            token, attr, op = words(3)
            if token == 5:
                present = contains_target()
                contains_target()  # positive type set before expansion
                contains_target()  # negative type set
                require(words(1) == (0,) and attr in (4, 12) and op in (1, 2), 'constraint names')
                stack.append((present == (op == 1)) if attr == 12 else None)
            elif token == 4:
                stack.append(None)
            else:
                require(token in (2, 3) and len(stack) >= 2, 'constraint operator')
                pair = (stack.pop(), stack.pop())
                decisive = token == 3  # true for OR, false for AND
                stack.append(decisive if decisive in pair else None if None in pair else not decisive)
        require(len(stack) == 1, 'constraint stack')
        if mask & permissions:
            matched.append((mask, stack[0]))
    require(pos == end, 'constraint boundary')
    return matched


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
    require(b'/bus/platform/drivers' not in data and b'/unbind' not in data,
            'review explicit platform unbind labels')
    for path in (b'/', b'/bus', b'/bus/platform', b'/bus/platform/drivers',
                 b'/bus/platform/drivers/pmic_glink', b'/bus/platform/drivers/pmic_glink/unbind'):
        require(sysfs_prefixes(data, path) == [(b'/', 418)], 'review sysfs path prefix')
    types = {'sysfs': 418, 'shell': 1536, 'ueventd': 1562, 'init': 848, 'hal_oplus_charger_aidl_exec': 3868, 'hal_oplus_charger_aidl': 3867,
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
    require(struct.unpack_from('<I', data, 0x164813)[0] == 0, 'review conditional AV rules')
    require(sysfs_constraints(data, 0x6737, 0x75a9, 6, b'file', 0x40004) ==
            [(0x43820, True), (0x3a24, True)] and
            sysfs_constraints(data, 0xd9af, 0xe838, 8, b'dir', 1 << 28) ==
            [(0x3e042030, True), (0x10000012, True)],
            'review sysfs open, write or directory search constraints')
    memberships = type_sets(data, 0x17995a, 3980)
    require(memberships[418] == {4, 16, 49, 418}, 'generic sysfs attributes')
    masks = expanded_sysfs_masks(av_rules(data[:0x164813], 0x381d1, count), memberships)
    require(masks == {848: [0x192, 0x100501b2], 1536: [0, 0x11140053],
                      1562: [0x11407f7, 0x111401f3], 3867: [0, 0x10000010]},
            'review expanded sysfs permissions')
    relevant = {(src, dst, cls, spec): value for src, dst, cls, spec, value
                in av_rules(data[:0x164813], 0x381d1, count)
                if (src, dst) in ((848, 3868), (3867, 3808), (3867, 2883))
                or (dst == 418 and src in (848, 1536, 1562, 3867) and cls == 6 and spec == 1)}
    # Exact type pairs only. Compare direct rules with the expansion above.
    require({key[0]: mask for key, mask in relevant.items() if key[1] == 418}
            == {848: 0x90, 1562: 0x40644}, 'review direct sysfs file permissions')
    require(relevant[848, 3868, 2, 16] == 3867, 'init transition')
    for dst in (3808, 2883):
        require(relevant[3867, dst, 8, 1] & (1 << 28) and
                relevant[3867, dst, 6, 1] & 0x40006 == 0x40006 and
                relevant[3867, dst, 10, 1] & 2, 'directory search, file access or symlink read')
    return dict(sha256=DIGEST, version=30, unconditional_records=count, transition=True,
                directory_search=True, file_open_read_write=True, symlink_read=True,
                selected_at_boot_verified=False, target_context_verified=False)


def ext4_file(chunks, components, file_size, *, fast_link=False):
    """Read bounded, group-zero files in the pinned ext4 layout, including sparse init."""
    first = chunks[0]
    require(first[1080:1082] == b'\x53\xef' and struct.unpack_from('<I', first, 1048)[0] == 2
            and struct.unpack_from('<H', first, 1112)[0] == 256, 'ext4 layout')
    table, = struct.unpack_from('<I', first, 4104)
    group, = struct.unpack_from('<I', first, 1064)

    def contents(ino, size):
        pos = table*4096+(ino-1)*256
        require(0 < ino <= group and pos+256 <= len(first), 'inode group')
        if size == 9129984:
            require(struct.unpack_from('<H', first, pos)[0] == 0x81a4, 'runtime APEX mode')
        magic, count, _, depth = struct.unpack_from('<4H', first, pos+40)
        require(magic == 0xf30a and depth in (0, 1) and 1 <= count <= 4 and
                struct.unpack_from('<I', first, pos+4)[0] == size and (0 < size <= 2920928 or size == 9129984), 'ext4 inode')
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
    if fast_link:
        pos = table*4096+(ino-1)*256
        require(0 < ino <= group and pos+256 <= len(first) and 0 < file_size <= 60
                and struct.unpack_from('<H', first, pos)[0] >> 12 == 10
                and struct.unpack_from('<I', first, pos+4)[0] == file_size
                and struct.unpack_from('<I', first, pos+28)[0] == 0, 'runtime fast link')
        return first[pos+40:pos+40+file_size]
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


def relocation_reader(data, pos, end):

    def signed():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            require(pos < end and pos < len(data), 'short relocation')
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value - ((128 << shift) if byte & 64 else 0)
        raise ValueError('oversized relocation')

    return signed, lambda: pos


def check_allocator_imports(data):
    # The pinned libc++ APS2 stream uses only shared-info and explicit
    # addend groups. Reject any different layout before following symbols.
    require(data.startswith(b'APS2', 0x2fa08), 'allocator relocations')
    signed, position = relocation_reader(data, 0x2fa0c, 0x337b5)
    remaining, address = signed(), signed()
    require((remaining, address) == (2113, 0), 'allocator relocation count')
    slots = {0x113140: b'__cxa_new_handler', 0x113150: b'_ZTVSt9bad_alloc',
             0x113170: b'_ZTISt9bad_alloc', 0x113180: b'_ZNSt9bad_allocD1Ev'}
    seen = set()
    addend = 0
    while remaining:
        count, flags = signed(), signed()
        require(0 < count <= remaining and flags in (1, 8), 'allocator relocation group')
        shared = signed() if flags == 1 else None
        remaining -= count
        for _ in range(count):
            address += signed()
            info = shared if flags == 1 else signed()
            addend = 0 if flags == 1 else addend + signed()
            if address in slots:
                sym = 0x3f8 + (info >> 32)*24
                require(address not in seen and info & 0xffffffff == 1025 and addend == 0
                        and 0x3f8 <= sym <= 0x14020-24, 'allocator symbol slot')
                name, = struct.unpack_from('<I', data, sym)
                require(data.startswith(slots[address]+b'\0', 0x14020+name), 'allocator symbol')
                seen.add(address)
    require(position() == 0x337b5 and seen == slots.keys(), 'allocator import coverage')


# Regular files under system/lib64 preceding libc++ in init's DT_NEEDED.
# This scope excludes the three later runtime links, preloads and transitive imports.
EARLY_LIBS = (
    ('libbase.so', 234856), ('libcutils.so', 118296), ('libext4_utils.so', 51376),
    ('libfs_mgr.so', 663544), ('libgsi.so', 35760), ('libkeyutils.so', 35224),
    ('liblog.so', 102400), ('liblogwrap.so', 51504), ('liblp.so', 217448),
    ('libprocessgroup.so', 383440), ('libprocessgroup_setup.so', 53128),
    ('libselinux.so', 135424), ('libunwindstack.so', 754832), ('libutils.so', 168312),
    ('libvendorsupport.so', 35376))


# Regular system/lib64 objects reached through the pinned direct imports.
TRANSITIVE_LIBS = (
    ('libcrypto.so', 1659136), ('libcrypto_utils.so', 35400), ('libext2_uuid.so', 51448),
    ('libfec.so', 101744), ('libjsoncpp.so', 216896), ('liblzma.so', 200160),
    ('libpackagelistparser.so', 51624), ('libpcre2.so', 429088), ('libsparse.so', 52384),
    ('libvndksupport.so', 51424), ('libz.so', 117968), ('libsquashfs_utils.so', 35376))
RUNTIME_LINKS = frozenset(('libc.so', 'libm.so', 'libdl.so', 'libdl_android.so'))


def needed_libraries(data):
    """Read DT_NEEDED names without loading any target code."""
    sections = dependency_sections(data)
    dynamic = [entry for entry in sections if entry[0] == 6]
    require(len(dynamic) == 1, 'dependency dynamic table')
    _, start, length, link, stride = dynamic[0]
    require(link < len(sections), 'dynamic string table index')
    kind, strings, size, _, _ = sections[link]
    require(kind == 3 and strings + size <= len(data) and stride == 16 and length
            and length % stride == 0 and start + length <= len(data), 'dynamic table bounds')
    names = set()
    for pos in range(start, start + length, stride):
        tag, value = struct.unpack_from('<QQ', data, pos)
        if tag == 0:
            return names
        if tag == 1:
            end = data.find(b'\0', strings + value, strings + size)
            require(end > strings + value, 'dependency name bounds')
            names.add(data[strings + value:end].decode('ascii'))
    raise ValueError('unterminated dynamic table')


def check_apex_startup(chunks):
    """Pin the two init phases. The generated namespace is a runtime artifact."""
    from kit import fields
    etc = [('system', 4096), ('etc', 4096)]
    init = etc + [('init', 4096)]
    script = ext4_file(chunks, init + [('hw', 4096), ('init.rc', 4096)], 60237)
    service = ext4_file(chunks, init + [('apexd.rc', 4096)], 1322)
    config = ext4_file(chunks, etc + [('linker.config.pb', 4096)], 1159)
    require(hashlib.sha256(script).hexdigest() ==
            'ba5103bd545a184f526fc7834d3ee8aeb52eca10884781fa834cf326cd8a168b'
            and hashlib.sha256(service).hexdigest() ==
            'bf16d2f0b359c420807b1d5bba86eeff46ef8ee4d6d46659a75d234e1542ba41',
            'review bootstrap and default APEX activation')
    libraries = [value for tag, wire, value in fields(config) if tag == 3 and wire == 2]
    require(len(libraries) == 38 and all(libraries.count(name.encode()) == 1
            for name in RUNTIME_LINKS), 'runtime linker library list')


def check_runtime_apex(chunks):
    """Follow pinned system links into the packaged APEX, without mounting it."""
    package = ext4_file(chunks, [('system', 4096), ('apex', 4096),
                                 ('com.android.runtime.apex', 4096)], 9129984)
    require(hashlib.sha256(package).hexdigest() ==
            '6e3230a5834ccafdb8e971d6978bf87dade43fedbc5aef5b1481a3d1c3c52535',
            'runtime APEX archive')
    with zipfile.ZipFile(io.BytesIO(package)) as archive:
        info = archive.getinfo('apex_payload.img')
        require(info.compress_type == zipfile.ZIP_STORED and info.file_size == 9015296,
                'runtime payload bounds')
        payload = archive.read(info)
    block = 1 << 21
    inner = {i: payload[i:i+block].ljust(block, b'\0') for i in range(0, len(payload), block)}
    linker = ext4_file(inner, [('bin', 4096), ('linker64', 4096)], 2511360)
    require(linker.startswith(b'/linkerconfig/ld.config.txt\0', 0x20fc)
            and linker.startswith(b'/system/bin/init\0', 0x2643), 'runtime namespace paths')
    for start, end, digest in (
            (0x74738, 0x7482c, 'cdbb9bc8fef2148525e8d3718294e51c69b1b71d40e33ef215fb999dff0768fc'),
            (0x74960, 0x74990, '6e6c07d73d85fb84eb061c23735a328f665fbbf722372543525129af252415fb'),
            (0x751e8, 0x75208, '55a5e9552c38f890f14b954e700cbec0aad7e27d78095d408823b81b1eeaf7ac'),
            (0x7535c, 0x75378, '478715cc463fd99f1f45e7b2b735ac8d1410d8382745a16b4c0ac10cc20e8c7f'),
    ):
        require(hashlib.sha256(linker[start:end]).hexdigest() == digest, 'linker64 config selection')
    generator = ext4_file(inner, [('bin', 4096), ('linkerconfig', 4096)], 495576)
    # Namespace serialization, not evidence that a particular process used it.
    for start, end, digest in (
            (0x2d538, 0x2d688, '3e75b57c472d17b29a56b741d69481cc62cccbbd22495e8df299db99fbc137e2'),
            (0x4445, 0x4453, '35fb9577adcf602290cc46f3dd72597a71c87365def784d0174a89b3251d9e6d'),
            (0x1569c, 0x156b4, 'bcd5fe8d049c8676afb92fa1732feb133dd48482562b24a5570c3265f69ce264'),
            (0x16f34, 0x16f90, 'ea9befc01a6b65748fefc760ec6b2319c9faed8398afe2b8d88023f854464756'),
            (0x17150, 0x17198, 'b776166adbf26a3dc897d901f3ec0124ac0eb0b9581c7e00fa525367856a4ba7'),
            (0x154a4, 0x154c4, 'a85b772c97bca0e675581c2eb142431c2699369d7a79f212f5b7a90104a83116'),
            (0x15694, 0x1569c, '8a27259e8204b5fda0ff845301207978bc8593281065e497a6b31e16dc591dc7'),
            (0x29050, 0x29080, 'add833a6d5a74d6cf12d974ea8c71187d8fd64202fdf236827c437444ec0ca33'),
            (0x29898, 0x29cdc, '7fdb32d295f4a438390d05ee4f7377f2447788e62cb1eedeb52779596b8bb44d'),
            (0x2d2a0, 0x2d2ac, '99755210d44ae949977ecf3346e848f7857317fa72e2bfea309af97fffd4f700'),
            (0x2a0c4, 0x2a0c8, '631f25ec337543c8f7b905796b0f8d20bb36ac547718f61e49aec00452c81fae'),
            (0x2aba8, 0x2abc0, '4cabefb483050a391b45659d5a20d912654ffa25b9e8176395048cca2eec82b1'),
            (0x2b800, 0x2b81c, '351b3012fb76589aaa8bab20620aeb74efa3ecb00ef681940361f3e4d17691f0'),
            (0x2bf24, 0x2bf40, '82db53bea084589349db63428cbc1af401932aeff574e806b66b5cc57e2fabc1'),
            (0x2ca04, 0x2ca18, 'd17a9bf14fdb13a7b6cc3168a9a78fb6f460eed9d91137abde41bc70b7a9f77f'),
            (0x2cd5c, 0x2cd74, '6dcc87c6fe37595a98ddb7a327c773044f37c2f0d70659a5c162f9805286be86'),
            (0x2d790, 0x2d7d4, '966797842cec907d10aca059862a2f44be15f270754687d94f6b5e503b2d0811'),
            (0x35d2c, 0x35d7c, 'd2f1f63c69aea9b20c1970b7ae285fc31b484857904ce269137fa409af2099f0'),
            (0x35db0, 0x35ef0, 'f9d25d58f93db7856705d344ebed63b65112ba4bde14b2dd65d35d9555dc3bab'),
    ):
        require(hashlib.sha256(generator[start:end]).hexdigest() == digest,
                'linkerconfig isolation and visibility')
    for offset, token in ((0x5571, b'/system/bin/recovery'), (0x5613, b'default'),
                          (0x623a, b'system'),
                          (0x4ef3, b'isolated = '), (0x4cea, b'visible = true'),
                          (0x5500, b'/apex/com.android.runtime/${LIB}/bionic')):
        require(generator.startswith(token, offset), 'namespace output fragments')
    require(needed_libraries(generator) == {'libbase.so', 'libc++.so', 'libc.so',
                                            'libdl.so', 'libm.so'}
            and all(name in generator.split(b'\0') for name in (
                b'/system/etc/linker.config.pb', b'/vendor/etc/linker.config.pb',
                b'/product/etc/linker.config.pb', b'/system_ext/etc/linker.config.pb',
                b'/ld.config.txt', b'namespace.')), 'runtime namespace generator')
    targets = {'libc.so': (1322888, {'ld-android.so', 'libdl.so'}),
               'libdl.so': (50832, {'ld-android.so'}),
               'libdl_android.so': (34744, {'ld-android.so'}),
               'libm.so': (248960, {'libc.so'})}
    require(targets.keys() == RUNTIME_LINKS, 'runtime link coverage')
    for name, (size, needed) in targets.items():
        expected = ('/apex/com.android.runtime/lib64/bionic/' + name).encode()
        link = ext4_file(chunks, [('system', 4096), ('lib64', 4096), (name, 24576)],
                         len(expected), fast_link=True)
        require(link == expected, 'runtime link destination')
        data = ext4_file(inner, [('lib64', 4096), ('bionic', 4096), (name, 4096)], size)
        check_new_override(data)
        require(needed_libraries(data) == needed, 'runtime dependency drift')


def check_dependency_graph(chunks):
    # Never form a filesystem path from a dependency name. Runtime APEX
    # links are checked separately against the packaged runtime.
    check_apex_startup(chunks)
    check_runtime_apex(chunks)
    regular = dict(EARLY_LIBS + TRANSITIVE_LIBS)
    pending = {name for name, _ in EARLY_LIBS}
    scanned = set()
    while pending:
        name = min(pending)
        pending.remove(name)
        require(name in regular, 'review new startup dependency')
        data = ext4_file(chunks, [('system', 4096), ('lib64', 4096), (name, 24576)], regular[name])
        check_new_override(data)
        scanned.add(name)
        pending.update(needed_libraries(data) - scanned - RUNTIME_LINKS - {'libc++.so'})
    require(scanned == set(regular), 'review startup dependency closure')


def dependency_sections(data):
    require(data.startswith(b'\x7fELF\x02\x01') and len(data) >= 64, 'dependency ELF')
    table, = struct.unpack_from('<Q', data, 40)
    width, count = struct.unpack_from('<HH', data, 58)
    require(width == 64 and count and table + count*width <= len(data), 'dependency sections')

    def section(index):
        require(index < count, 'dependency section link')
        return struct.unpack_from('<I16xQQI12xQ', data, table + index*width + 4)

    return tuple(section(i) for i in range(count))


def check_new_override(data):
    """Reject an earlier direct dependency defining the scalar allocator."""
    sections = dependency_sections(data)
    symbols = [entry for entry in sections if entry[0] == 11]
    require(len(symbols) == 1, 'dependency dynsym')
    _, start, length, link, stride = symbols[0]
    require(link < len(sections), 'dependency string index')
    kind, strings, size, _, _ = sections[link]
    require(kind == 3 and strings + size <= len(data) and stride == 24 and length
            and length % stride == 0 and start + length <= len(data), 'dependency symbol bounds')
    for pos in range(start, start + length, stride):
        name, index = struct.unpack_from('<I2xH', data, pos)
        require(name < size and (not index or not data.startswith(
            b'_Znwm\0', strings + name, strings + size)), 'review operator new override')


def check_new_binding(data, *, provider):
    """Match the pinned init import and libc++ candidate by ELF symbol name.
    Static bindings cannot exclude an earlier definition in the runtime scope.
    """
    if provider:
        tag, needed, dynstr = 0x10af50, (14, 0x1b9dd), 0x14020  # DT_SONAME
        slot, info = 0x3f8 + 175*24, (0x22, 0, 17, 0x106880, 128)
    else:
        tag, needed, dynstr = 0x2b5268, (1, 0x721c), 0x498c  # DT_NEEDED
        for i, (library, _) in enumerate(EARLY_LIBS):
            kind, name = struct.unpack_from('<QQ', data, 0x2b5178 + i*16)
            require(kind == 1 and data.startswith(library.encode() + b'\0', dynstr + name),
                    'init dependency order')
        slot, info = 0x338 + 11*24, (0x12, 0, 0, 0, 0)
        require(struct.unpack_from('<QQq', data, 0xc090) ==
                (0x2b5a70, (11 << 32) | 1026, 0), 'init allocation jump slot')
    require(struct.unpack_from('<QQ', data, tag) == needed
            and data.startswith(b'libc++.so\0', dynstr + needed[1]), 'allocator dependency')
    name, *fields = struct.unpack_from('<IBBHQQ', data, slot)
    require(tuple(fields) == info and data.startswith(b'_Znwm\0', dynstr + name),
            'operator new binding')


def check_worker_tls(data):
    # Pinned libc++ uses padded PLT entries. Match GOT relocations by address.
    require(hashlib.sha256(data).hexdigest() ==
            'dd327fb7c8d4abcb0fbb5bb839a946d365102af120466b956637e3559f4353e8',
            'review worker runtime')
    for offset, got, symbol in (
            (0x33958, 0x113728, b'__cxa_allocate_exception'),
            (0x33e38, 0x1138c8, b'malloc'),
            (0x33988, 0x113738, b'__cxa_throw'),
            (0x33e98, 0x1138e8, b'_Unwind_RaiseException'),
            (0x345d0, 0x113b50, b'_ZNSt3__112system_errorC1ENS_10error_codeEPKc'),
            (0x339d0, 0x113750, b'_ZSt9terminatev'),
            (0x34900, 0x113c60, b'pthread_key_create'),
            (0x34888, 0x113c38, b'_ZNSt3__115__thread_structD1Ev'),
            (0x33b38, 0x1137c8, b'_ZdlPvm')):
        address, info, addend = struct.unpack_from('<QQq', data, offset)
        name, = struct.unpack_from('<I', data, 0x3f8 + (info >> 32)*24)
        require((address, info & 0xffffffff, addend) == (got, 1026, 0)
                and data.startswith(symbol+b'\0', 0x14020+name), 'review worker TLS linkage')
    check_allocator_imports(data)
    check_new_binding(data, provider=True)
    # A nonempty thread object branches to terminate, including after thread exit
    # if its handle has not been cleared by join or detach.
    require(struct.unpack_from('<3I', data, 0xafd78-0x4000) ==
            (0xf9400008, 0xb5000048, 0xd65f03c0), 'review joinable thread destructor')
    require(struct.unpack_from('<4I', data, 0x106ab0-0x4000) ==
            (0xb0000070, 0xf943aa11, 0x911d4210, 0xd61f0220), 'review terminate GOT slot')
    # Weak operator new reloads the handler after another failed allocation.
    require(struct.unpack_from('<3I', data, 0x1068ac-0x4000) ==
            (0xc8dffe88, 0xb4000128, 0xd63f0100)
            and struct.unpack_from('<I', data, 0x1068c0-0x4000) == (0xb4ffff60,),
            'review allocation handler retry')
    # Text file offset is virtual address minus 0x4000.
    for pc, target in ((0x8245c, 0x106f78), (0x82464, 0x82468),
                       (0x10689c, 0x106f18), (0x1068bc, 0x106f18),
                       (0x1068d8, 0x106a38), (0x1068fc, 0x106a68), (0xace8c, 0x1076b0), (0xacea4, 0x106a68),
                       (0xafd90, 0x106ab0), (0xaff28, 0xaff58), (0xaff6c, 0x1079e0),
                       (0xb02ec, 0x107968), (0xb0304, 0x106c18)):
        word, = struct.unpack_from('<I', data, pc-0x4000)
        require(word & 0x7c000000 == 0x14000000 and pc+4*(word & 0x3ffffff) == target,
                'review worker destructor branch')


def fatal_dispatch(chunks):
    check_dependency_graph(chunks)
    check_worker_tls(ext4_file(chunks, [('system', 4096), ('lib64', 4096),
                                       ('libc++.so', 24576)], 1109112))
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

    # The full and named-APEX calls use the same logwrap import.
    for offset, token in ((0x16827, b'/apex/com.android.runtime/bin/linkerconfig'),
                          (0x23cd7, b'--target'), (0x2567e, b'/linkerconfig'),
                          (0x1fab7, b'--apex'), (0x11b28, b'--strict')):
        require(data.startswith(token + b'\0', offset), 'linkerconfig argument')
    for begin, end, expected in (
            (0xa72d0, 0xa7320, 'de15e6698b24e9a94615fc1cbe6e07c4064e96065499e5d891448d99661d866c'),
            (0xea880, 0xea8f8, 'a5694c0286e582372ded19d9bdf1678210cb6594456da558a67971ca662f1772'),
    ):
        require(hashlib.sha256(data[begin:end]).hexdigest() == expected,
                'linkerconfig argv or status check')
    check_new_binding(data, provider=False)

    def word(pc):
        return struct.unpack_from('<I', data, pc)[0]

    require(hashlib.sha256(data[0xe7f4c:0xe7f7c]).hexdigest() ==
            '2a4de3fd49e1f1f88aa9bd8783da72f99b0078c273d1371573005584b6d0e2c7', 'early-init queue producer')
    require(hashlib.sha256(data[0xc50a8:0xc519c]).hexdigest() ==
            '6ec02e4e6516c101850959a79f329672473384431c703270d5d85ff5ae24836a', 'early-init queue producer')
    require(hashlib.sha256(data[0xc6794:0xc6b90]).hexdigest() ==
            'aaeb5994b6d3b134be2822a6faf104d63ce513e762365863e41c853fc4a2e4dd', 'init event queue growth')
    require(hashlib.sha256(data[0xc6b90:0xc6d14]).hexdigest() ==
            '253666a006a120d657ff78367ec0bee150846e56269e0eae5677f2f0d8d7bdd6', 'init deque pointer movement')
    # Event variant at +48 selects event-name, property or action matching.
    require(struct.unpack_from('<3Q', data, 0x2b3100) == (0xc6d14, 0xc6d24, 0xc6d34),
            'init action visitor slots')
    require(hashlib.sha256(data[0xc5960:0xc59e4]).hexdigest() ==
            'c75e9c6790d8eab56b91fc360f21dab0ed7b9841f954d2aca7b570aa6f071c3c', 'init trigger key selection')
    require(hashlib.sha256(data[0xc6d14:0xc6d50]).hexdigest() ==
            'a0f7e4a68d853914719fa562b1ed1487f6600c68e9d12ad468073788bf19440a', 'init trigger key selection')
    require(hashlib.sha256(data[0x81888:0x8197c]).hexdigest() ==
            '948b70f8e0dbc8f4dba8f4404822f7bd9f20ec8c5845025b296fdc8fada4ad81', 'init trigger key selection')
    require(hashlib.sha256(data[0x814b0:0x81504]).hexdigest() ==
            '610f99ccc014c6a36c895e7bd2a10941bc1c88962c658abb435be8ee2db4485b', 'init trigger key selection')
    # Normal init reads other properties with an empty default, then
    # handles a nonempty wildcard or compares length and bytes.
    require(hashlib.sha256(data[0x81690:0x81854]).hexdigest() ==
            '102f3c25437fe3cf07e8069da695ed235288fe320872465586be07e95a761758', 'normal init property match')

    # Action filtering, alias construction, match and independent ownership/mode calls.
    require(data.startswith(b'/sys/bus/\0', 0x1a3d2) and data.startswith(b'/devices/\0', 0x18a63)
            and data.startswith(b'/sys/class/\0', 0x19669), 'uevent path fragments')
    for start, stop, expected in (
            (0xdb20c, 0xdb310, '68a3d98792dbe1771c140c65eb6cc6b08c03dcb9a0257007123e3c96ad0b49cb'),
            (0xdeb40, 0xdeca0, '863762fc84bee5612b65617d85ed233a7d4623735c10e1cbfbfb058cbfb80ca7'),
            (0xdedf4, 0xdf1cc, '209a62addd60637db8142274680fb838cc26c8282a0b9aec52c55fca5edffe54'),
            (0xdf250, 0xdf340, '77a1c5b929862d8b4a1fd560db420acc96ccab66c6ced2cc1333a3fec3cec00d'),
            (0xdf500, 0xdf510, '58667e8bd6c82231610b85db57ffb399b0cd95037c783e1567a910e964d85658')):
        require(hashlib.sha256(data[start:stop]).hexdigest() == expected, 'uevent rule dispatch')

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
    signed, position = relocation_reader(data, 0xbbc4, 0xbdb2)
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
    require(position() == 0xbdb2 and hits == [(9 << 32 | 1025, 0)], 'default aborter relocation')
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
        0x1277c0: (0x94060b70, 0x37004ca0),
        0x1277c8: (0xb0fff7f3, 0x9128f673, 0x2a1f03e1, 0xaa1303e0, 0x94060eba, 0x3100041f,
                   0x540000a1, 0x528000c0, 0xaa1f03e1, 0x94060b65, 0x37004840),
        0x12810c: (0x528000c3,), 0x12814c: (0x9406091d,), 0x128154: (0x17fffda8,),
        0x12816c: (0x528000c3,), 0x128204: (0x940608ef,), 0x12820c: (0x17fffd6f,),
        0x127ac0: (0x9406107c, 0x528000c0),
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
    post_load_logging(data)
    return dict(post_load_dispatch=post_load_dispatch(data), post_load_direct_logging_sites=[], enforce_error_log=0x128158,
                restorecon_error_log=0x1280f8, stage_calls={'selinux_setup': [0x125a6c, 0x125a74], 'second_stage': [0xe60cc, 0xe60d4]},
                second_stage_exec=0x127b58, default_slot=default_aborter_slot(data), default_sites=[calls[0], calls[3]],
                pid_aware_sites=calls[1:3], later_override_excluded=False,
                panic_key='androidboot.init_fatal_panic', panic_flag=0x2ba074, pid1_handler=0x1237c0, conditional_sysrq=True, restart_request=True,
                reader='ReadFdToString', load='security_load_policy', conditional_setenforce=True,
                read_error_log=0x127ef8, load_error_log=0x128090, log_severity=6,
                failure_exit_verified=False, kernel_acceptance_verified=False, enforcement_verified=False)


def post_load_logging(data):
    """Scan the linear load-to-exec window only, excluding out-of-line callees."""
    require(data.startswith(b'/system/bin/init\0', 0x24a3d), 'restorecon target')
    require(b'__android_log_set_aborter\0' not in data and b'_ZN7android4base10SetAborter' not in data,
            'review named aborter setter')
    for pc in range(0x127454, 0x127b58, 4):
        word, = struct.unpack_from('<I', data, pc)
        require(word & 0xfffffc1f not in (0xd61f0000, 0xd63f0000), 'post-load indirect branch')
        if word & 0x7c000000 == 0x14000000:
            offset = ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
            require(pc + offset*4 not in (0x2aa530, 0x8e1fc, 0x8e3f8), 'post-load logging change')


def post_load_dispatch(data):
    """Selected callee sites only. The indirect targets depend on live objects."""
    for caller, target in [(0x127484, 0x12bf7c), (0x1274a4, 0x12bf7c), (0x12751c, 0x170354),
                           (0x1275d0, 0x170354), (0x127654, 0x16faa8), (0x127708, 0x16faa8),
                           (0x127740, 0x13156c)]:
        require(struct.unpack_from('<I', data, caller)[0] == 0x94000000 | ((target-caller)//4),
                'post-load helper changed')
    require(struct.unpack_from('<6I', data, 0x12c034) ==
            (0xf9400660, 0xf900067f, 0xb4000080, 0xf9400008, 0xf9400508, 0xd63f0100),
            'post-load object release')
    sites = [0x1704e8, 0x16fb70, 0x13166c, 0x131698]
    for site in sites:
        require(struct.unpack_from('<6I', data, site-20) ==
                (0x52800508, 0x14000002, 0x52800408, 0xf9400009, 0xf8686928, 0xd63f0100),
                'post-load indirect dispatch')
    return dict(inline_tables=inline_tables(data), selected_calls=sites, release_call=0x12c048, targets_verified=False)


def check_worker_unwind(data):
    """Pinned init uses one zR CIE and pcrel signed 32-bit function ranges."""
    cie = 0x42028
    require(len(data) >= cie+0xfcfc and data[cie:cie+17] ==
            bytes.fromhex('1000000000000000017a5200017c1e011b'), 'review worker unwind encoding')
    for offset, size, start, end in ((0x1624, 0x7c, 0x79ee4, 0x7a108),
                                     (0xf4d4, 0x4c, 0x133bec, 0x133dd0),
                                     (0xf524, 0x44, 0x133dd0, 0x135c0c),
                                     (0xf56c, 0x24, 0x135c0c, 0x135db8),
                                     (0xf68c, 0x2c, 0x135fc0, 0x136014),
                                     (0xf6f8, 0x30, 0x136060, 0x1360cc),
                                     (0xfafc, 0x60, 0x13760c, 0x137cac),
                                     (0xfcc4, 0x34, 0x1389ec, 0x138b84)):
        pos = cie + offset
        length, link, delta, span, augmentation = struct.unpack_from('<IIiIB', data, pos)
        require((length, pos+4-link, pos+8+delta, span, augmentation) ==
                (size, cie, start, end-start, 0), 'review worker unwind or local cleanup')


def inline_tables(data):
    """Resolve only the original stack objects. Helpers may replace the pointers."""
    require(data[0x11eb5:0x11eb8] == b'-1\0', 'review firmware failure marker')
    for pc, words in {
        # Normal-return cleanup follows the enqueue call. Both index
        # helpers are reached from the same enclosing frame.
        0x136094: (0x9400055e, 0x910023e0, 0x97fe9f58),
        0x137b8c: (0x94000398,),
        0x137c44: (0x9400036a,),
        # Both failed opens take local branches. The exhaustion write
        # is followed immediately by a vector load, without testing x0.
        0x13acc4: (0x3100051f, 0x540009e0),
        0x13ad04: (0x3100051f, 0x54000960),
        0x13b264: (0xb94077e0, 0xd0fff6a1, 0x913ad421, 0x52800042, 0x9405bef7, 0xf9402ff3),
        # Close +112 before +116 via fdsan or plain close, preserving errno.
        0x13b2d4: (0x9405bccb, 0xb94073f3, 0xb9400015),
        0x13b304: (0x9405bd4f, 0xb9000295, 0xb94077f3),
        0x13b334: (0x9405bd43, 0x14000003, 0x2a1303e0, 0x9405bd48, 0xb9000295),
        0x13b3f0: (0x9405bd1c, 0xb9000295, 0xb94077f3),
        # uevent_kernel_recv: EINTR retry, first control type, UID copy,
        # source port and multicast groups. Reject clears the caller buffer.
        0x15eaa4: (0xaa0403f6, 0x2a0303f5, 0xaa0203f3, 0xaa0103f4, 0x2a0003f7),
        0x15eabc: (0x910103e8, 0xf90007e8, 0x52800188, 0xad0083e0, 0xb90013e8, 0xd10103a8,
                   0xf9000fe8, 0x52800028, 0xa90227e8, 0x52800408, 0x3c8303e0, 0xf9001be8,
                   0x12800008, 0xa93c0ba1, 0xb9004bff, 0xf90023ff, 0xad3e83a0, 0xb9000088,
                   0x910023e1, 0x2a1703e0, 0x2a1f03e2, 0x940534f0, 0xb100041f, 0x540000c1,
                   0x94052eb9, 0xb9400008, 0x7100111f, 0x54fffee0, 0x14000019, 0xf100041f,
                   0x5400030b, 0xf9401be8, 0xf100411f, 0x540001a3, 0xf94017e8, 0xb4000168,
                   0xb9400d09, 0x7100093f, 0x54000101, 0xb9401508, 0xb94047e9, 0xb90002c8,
                   0x35000089, 0x36000175, 0xb9404be8, 0x35000128, 0xaa1403e0, 0x2a1f03e1,
                   0xaa1303e2, 0x940536c8, 0x94052e9f, 0x528000a8, 0xb9000008, 0x92800000),
        # Receive up to 8192 bytes, distinguish empty/error and full buffer,
        # then terminate the NUL-separated fields and parse selected prefixes.
        0x1333e0: (0xaa0103f3, 0x2a0003f4, 0xf94016e8, 0x9100f3e0, 0x2a1f03e1, 0x52840042,
                   0xf81f03a8, 0x9405e4a9, 0x9100f3e1, 0x9100c3e4, 0x2a1403e0, 0x52840002,
                   0x52800023, 0x9400ad9a, 0x7100001f, 0x5400012d, 0x7140081f, 0x54000243,
                   0x52800080, 0xaa1f03e1, 0x9405dc54, 0x370020a0, 0x52800040, 0x140000f6,
                   0x9405dc70, 0xb9400008, 0x71002d1f, 0x540000c0, 0xaa0003f3, 0x52800080,
                   0xaa1f03e1, 0x9405dc49, 0x37002200, 0x52800020, 0x140000eb, 0x6f07e7e0,
                   0x92403008, 0x9100f3e9, 0x1100040a, 0x3828693f, 0x1280000b, 0x92403548,
                   0x3940026a, 0xb900e26b, 0x3828693f),
        0x1334a8: (0xaa1303f4, 0x38418e88),
        0x1334c0: (0xaa1303f5, 0x38430ea8),
        0x13356c: (0xaa1303f4, 0x38418e88),
        0x13357c: (0xaa1303f5, 0x38430ea8),
        0x1335e4: (0x34001168, 0xa901dfe9, 0x90fff77b, 0x9102337b, 0xb0fff77c, 0x9129bf9c,
                   0x90fff7ba, 0x911a8f5a),
        0x133614: (0x9100f3f7, 0xa900abeb, 0xaa1703e0, 0xaa1b03e1, 0x528000e2, 0x9405e10e,
                   0x340008e0, 0xaa1703e0, 0xaa1c03e1, 0x52800102, 0x9405e109, 0x340008a0,
                   0xaa1703e0, 0xaa1a03e1, 0x52800142, 0x9405e104, 0x34000860),
        0x133748: (0x91001ef7, 0xaa1303e0, 0x1400000c, 0x910022f7, 0xaa1403e0, 0x14000009,
                   0x91002af7, 0xaa1503e0, 0x14000006),
        0x133780: (0xaa1703e1, 0x97fd7234, 0x384016e8, 0x35ffffe8, 0x394002e8, 0x35fff448,
                   0x1400001d),
        0x133810: (0x2a1f03e0,),
        0x133898: (0x52800040,),
        0x1338ec: (0x52800020,),
        # Directory scan and poll dispatch through the current callable.
        0x133acc: (0xaa0203f3, 0x7200011f, 0x9a811520, 0x9405dc7a, 0xb40001c0, 0xaa0003f5,
                   0xaa1403e0, 0xaa1303e2, 0xaa1503e1, 0x97ffff82),
        0x133924: (0xaa0203f3, 0xaa0103f4),
        0x133938: (0xd0fff781, 0x9129e421, 0x72a00102, 0x2a0003f6, 0x9405def6, 0x37f80520,
                   0xf0fff761, 0x911f0c21, 0x52800082, 0x2a0003f7, 0x9405dd3c, 0x2a1703e0,
                   0x9405dbbe),
        0x133998: (0x97fffe88, 0x7100081f, 0x54ffff80, 0x7100041f, 0x54000200, 0xf9401260,
                   0xb40007e0, 0xf9400008, 0x910003e1, 0xf9401908, 0xd63f0100, 0x35fffe60),
        0x133a5c: (0xaa1303e2, 0xaa1703e1, 0x97ffffa5),
        0x133c20: (0xaa0103f5,),
        0x133ca4: (0x9405da7b,),
        0x133cbc: (0x9405da75,),
        0x133cfc: (0x97fffdaf, 0x7100081f, 0x54ffff80, 0x7100041f, 0x54000120, 0xf94012a0,
                   0xb4000580, 0xf9400008, 0x910003e1, 0xf9401908, 0xd63f0100, 0x35fffe60),
        # The dm-user helper builds two successive closures on the same stack.
        0x1321bc: (0xf0fff6f6, 0x912992d6), 0x1321dc: (0xf9400418,),
        0x132208: (0x9405e116, 0x360003e0),
        0x13222c: (0x9405e471, 0x91002300, 0x910023e1, 0x97fe9eff),
        0xd9e88: (0xaa0003f3,), 0xd9f08: (0xaa1303e0, 0x38346adf, 0x97fffe95),
        0xd99b4: (0xaa0003f4,),
        0xd9af8: (0xf0000eb6, 0x9137e2d6, 0x9100a3e8, 0x910093e9, 0x910103f5, 0x91002280,
                  0x910023e1, 0x910103e2, 0xa90453f6, 0xa90527e8, 0xf90033f5, 0x940167e3),
        0xd9b88: (0x9100a3e8, 0x910093e9, 0x910103f5, 0x91002280, 0x910103e1, 0x5284e202,
                  0x52800023, 0xa90453f6, 0xa90527e8, 0xf90033f5, 0x9401680f),
        0xda9f0: (0xf9400808,), 0xdaa34: (0xaa0003f4, 0xf9400415),
        0xdaa80: (0xf94002a0, 0xaa1303e1, 0x52800035, 0xf9400008, 0xf9400908, 0xd63f0100,
                  0xf9400e88, 0x2a1f03e0, 0x39000115),
        # ImportBootconfigFromString and ImportKernelCmdlineFromString load the
        # current callable at wrapper +32, then invoke slot +48 of its own table.
        0x16f420: (0xaa0103f3,), 0x16f690: (0xf9401260,),
        0x16f6bc: (0xb40012a0, 0xf9400008, 0x9100c3e1, 0x910043e2, 0xf9401908, 0xd63f0100),
        0x16fbec: (0xaa0103f3,), 0x16fc0c: (0xa90107e8,),
        0x16fe88: (0xb4000280,), 0x16fe94: (0x54000220,), 0x16fee0: (0xf9401260,),
        0x16fef4: (0xb4000dc0, 0xf9400008, 0xd10103a1, 0xd10163a2, 0xf9401908, 0xd63f0100),
        0x16ff9c: (0xf9400ff3, 0x1400000a, 0xf9400ff3), 0x16ffd0: (0xf9401260,),
        0x16fff4: (0xb40005c0, 0xf9400008, 0x910103e1, 0x910083e2, 0xf9401908, 0xd63f0100),
        # A matching key updates the captured output and found flag.
        0x170a54: (0xf9400409,), 0x170a68: (0xf9400809,), 0x170aac: (0xaa0003f5,),
        0x170ac4: (0x9404e713, 0x3dc003e1, 0x34000220),
        0x170b10: (0xf9400ea9, 0xaa1503e8, 0xf9400136),
        0x170b3c: (0x3d8002c1, 0x52800029, 0xf9000ad3, 0xf9400508, 0x39000109),
        # x20 holds the output pointer, x19 the input key. The last
        # capture points to the saved output pointer, not the wrapper slot.
        0x16fac0: (0xaa0103f4, 0xaa0003f3),
        0x16fb30: (0x9100a3e8, 0x910023e0, 0x9100c3e1, 0x390093ff, 0xa903cfe9),
        0x170378: (0xaa0103f4,), 0x170380: (0xaa0003f3,),
        0x1704a0: (0x9100e3e8, 0x910003e0, 0xa904cfe9, 0x910103f3, 0x910103e1,
                   0x38356aff, 0x3900d3ff, 0xa905cfe8),
        0x16fadc: (0x9100c3f6,),
        0x16fb20: (0xd0000a08, 0x9137a108, 0x910093e9, 0xa902a3f4),
        0x16fb44: (0xa904dbe8, 0x97fffe2d, 0xf9402be0, 0xeb16001f, 0x54000080, 0xb40000e0),
        0x170490: (0xb0000a08, 0x9137a108, 0x9100d3e9, 0xa903a3f4),
        0x1704ac: (0x910103f3,), 0x1704bc: (0xa905cfe8, 0x97fffdbf, 0xf94033e0, 0xeb13001f,
                                         0x54000080, 0xb40000e0),
        0x131608: (0x910043e9, 0xb9001a95, 0x90000c08, 0x911c6108, 0xf9001be9),
        0x131620: (0x910103f5,),
        0x131638: (0xa90153e8, 0xf90033f5, 0xa90453e8, 0x97fe98ab, 0xf94033e0, 0xeb15001f,
                   0x54000080, 0xb40000e0, 0x52800508),
        0x131670: (0xf9401be0, 0x910043e8, 0xeb08001f, 0x54000080, 0xb40000e0),
        0x7a108: (0xd65f03c0, 0x52800201, 0x1408c114), 0xda978: (0x52800401, 0x14073ef9),
    }.items():
        require(struct.unpack_from(f'<{len(words)}I', data, pc) == words, 'init inline object')
    slots = set()
    cursor = None
    for entry, in struct.iter_unpack('<Q', data[0xbdb8:0xbfa0]):
        if entry & 1:
            require(cursor is not None, 'RELR bitmap without base')
            slots.update(cursor+i*8 for i in range(63) if entry & (2 << i))
            cursor += 504
        else:
            slots.add(entry)
            cursor = entry+8
    for table, delete in [(0x2b1de8, 0xda978), (0x2b1718, 0x7a10c)]:
        require({table+32, table+40} <= slots and
                struct.unpack_from('<QQ', data, table+32) == (0x7a108, delete), 'init RELR slots')
    require(0x2b1e18 in slots and struct.unpack_from('<Q', data, 0x2b1e18)[0] == 0x170a14,
            'init config invocation slot')
    require(data.startswith(b'/dev/dm-user/\0', 0x11a64) and {0x2b1748, 0x2b0e28} <= slots and
            struct.unpack_from('<Q', data, 0x2b1748)[0] == 0x13219c and
            struct.unpack_from('<Q', data, 0x2b0e28)[0] == 0xda9e0, 'init device callbacks')
    require(data.startswith(b'uevent\0', 0x25a79) and data.startswith(b'add\n\0', 0x227c3),
            'init device event trigger')
    require(all(data.startswith(prefix, offset) for offset, prefix in
                [(0x1f08c, b'ACTION=\0'), (0x20a6f, b'DEVPATH=\0'), (0x276a3, b'SUBSYSTEM=\0')]),
            'init device event prefixes')
    require(data.startswith(b'SEQNUM=\0', 0x1c36a) and
            data.startswith(b'Uevent overflowed buffer, discarding\0', 0x16cbc),
            'uevent sequence and overflow strings')
    require(data.startswith(b'uevent\0', 0x25a79) and data.startswith(b'add\n\0', 0x227c3),
            'coldboot synthetic add')
    require(data.startswith(b'/sys/devices\0', 0x23313) and data.startswith(b'DEVNAME=\0', 0x276ae),
            'coldboot root and device name')
    for table, target in ((0x2b0db0, 0xda938), (0x2b0e40, 0xdab04), (0x2b0e88, 0xdaf88),
                          (0x2b1760, 0x135fc0), (0x2b17a8, 0x136060), (0x2b18b8, 0x136178), (0x2b1970, 0x136c5c)):
        require(table + 48 in slots and struct.unpack_from('<Q', data, table + 48)[0] == target,
                'init scan callback')
    require(data.startswith(b'ro.cold_boot_done\0', 0x217e2), 'coldboot bypass property')
    require({0x2b19c8, 0x2b19d0} <= slots and
            struct.unpack_from('<QQ', data, 0x2b19c8) == (0x13712c, 0x137304),
            'coldboot start and join callbacks')
    # Inline and heap listener destructor slots resolve to return and sized delete.
    require({0x2b17c8, 0x2b17d0} <= slots and
            struct.unpack_from('<QQ', data, 0x2b17c8) == (0x7a108, 0x7a10c),
            'listener destructor slots')
    # Direct B and BL to the pinned notify, wait, join and detach PLT entries.
    targets = {0x2aad80, 0x2aba20, 0x2ab9d0, 0x2aad90, 0x2ab870}
    calls = {}
    for pc in range(0x133dd0, 0x139000, 4):
        word, = struct.unpack_from('<I', data, pc)
        if word & 0x7c000000 == 0x14000000:
            target = pc + 4 * ((word & 0x1ffffff) - (word & 0x2000000))
            if target in targets:
                calls[pc] = target
    require(calls == {0x137c84: 0x2aad80, 0x137cf8: 0x2ab9d0, 0x1383c8: 0x2aad80},
            'review listener worker notification or termination')
    check_worker_unwind(data)
    # init's returned config starts at sp+240. Its byte +185 selects the
    # threaded listener. Preserve both the parser binding and duplicate exits.
    require(data[0x1a6ed:0x1a708] == b'parallel_ueventd_main_loop\0',
            'review parallel listener option')
    for start, stop, digest in (
            (0x1345ac, 0x1345b8, '16738fd40243e03c511f703e068d3db4c387529d5cc6b2f208fb231b51394c13'),
            (0x141ef0, 0x141f24, '911547acc11e9711087793586e4d90596a1706ad5cd4514fc1a197abc11b7f58'),
            (0x141ec8, 0x141ed0, '9b203c50969ea6c64ab3971af51a7e80016ce6d87e9bf59ea624cdf56859b095'),
            (0x14236c, 0x142370, '2bb70c84edd9b06637393c0b5900b028b4d0567217dc84e9f35193b65ef66286'),
            (0x1425b4, 0x1425bc, '1e30772c2fb6672c1b1860be4d81cc1a1d22bef9e25fb02ca03158320436ae40'),
            (0x142668, 0x1426b8, 'c0fc5f9d3784456a9666ba500ebd3aaecf2e1a48d7afa82037bb0dc0c444cf3e'),
            (0x13f084, 0x13f0f4, '5f411ca1f8f857d06c24741913fa516ae478b609f3a9f7b88dcdbb9bd749c65a'),
            (0x13f328, 0x13f348, '948bdc2e37efecd0938f43b049b485000d4a5bb032cac9ae13ca7d44695e7d0a'),
            (0x13f5a0, 0x13f5a8, 'a68bbf61d1120ea4fc0c82282ebb21c500d5aff563abace817efea101b3df0cd'),
            (0x137b78, 0x137bc8, '2c000c75054062189130c0aba70218d12bca83814f5fa7b2943eedba88de5b5c'),
            (0x138b60, 0x138b84, '1b86c68e3ea9a945207f40d934ecde72608ee6457afd6ded817a0318f55c35fa'),
    ):
        require(hashlib.sha256(data[start:stop]).hexdigest() == digest,
                'review listener parser or index insertion')
    # Two candidate handlers for direct listening. These entries do not
    # establish which handlers were installed or invoked at runtime.
    for got, table, handler in ((0x2b55f0, 0x2b19d8, 0x1394e4), (0x2b5588, 0x2b1a58, 0x13b6a0)):
        require(struct.unpack_from('<Q', data, got)[0] == table
                and struct.unpack_from('<Q', data, table+32)[0] == handler, 'direct handler vtable')
    for start, stop, digest in (
            (0x138bf0, 0x138c18, 'a39c392cba4e54e163e4454ebf4a9eac2238ced002d4b04edfc67bb3a4779dcb'),
            (0x13a1b4, 0x13a1d4, '89384981b2a067f14cf2407cc1fdbddd6637284d0e38511b63526d256689423d'),
            (0x1394e4, 0x139564, 'c11866580ddb0a50dcf0ea53633ef11820b1470dbd7966bfcf98258247df12aa'),
            (0x13b6a0, 0x13b870, 'c1896dfd08f8ebf7ad912af8d98d790bccc626e5a9ada08a12814f21b243efe7'),
            (0x2aa570, 0x2aa580, '7c1382134dd1d67b91439e04a4b3f90e074fdc298d9879dede34780ef1367102'),
    ):
        require(hashlib.sha256(data[start:stop]).hexdigest() == digest,
                'review direct handler or allocator linkage')
    # Direct handlers capture sp+104. The other closure captures shared
    # queue state at fp-240, separate from the x20..x19 thread vector.
    for pc, word in ((0x135188, 0x540000c1), (0x1351a4, 0x911d8108),
                     (0x1351a8, 0x9101a3e9), (0x1351c0, 0xa93127a8),
                     (0x1351c8, 0x97fffa89), (0x135214, 0xd103c3b5),
                     (0x135270, 0xd103c3b5), (0x135484, 0x911ea108),
                     (0x13548c, 0xa91c57e8), (0x1354a0, 0xf900f3f5),
                     (0x1355b4, 0xd1002273), (0x1355c0, 0xeb14027f)):
        require(struct.unpack_from('<I', data, pc)[0] == word, 'review listener capture or vector')
    # pthread_create receives x19 (existing slot) or x25 (new allocation).
    # The intervening listener call polls and invokes a handler via vtable +48.
    for pc, word in ((0x1352b0, 0xaa1303e0), (0x135360, 0xaa1903e0),
                     (0x135448, 0x91002333), (0x13526c, 0xaa1503f4),
                     (0x1354a4, 0x97fff9d2), (0x133ca4, 0x9405da7b),
                     (0x133cbc, 0x9405da75), (0x133d20, 0xf9401908), (0x133d24, 0xd63f0100)):
        require(struct.unpack_from('<I', data, pc)[0] == word, 'review worker slot transfer or poll')
    require(struct.unpack_from('<I', data, 0x79fd0)[0] == 0x1402e780,
            'review listener tail dispatch')
    for pc, word in ((0x135420, 0xf800851f), (0x135434, 0x9405d65b),
                     (0x1355bc, 0x9405d5f9), (0x135bf0, 0x9405d428)):
        require(struct.unpack_from('<I', data, pc)[0] == word, 'review thread ownership on exit')
    # Callback iteration, outer worker back-edge, and empty-queue wait loop.
    for pc, word in ((0x135c28, 0xf9400261), (0x135c2c, 0xf900027f),
                     (0x135c34, 0x9405d44b), (0x135c38, 0x6f00e400),
                     (0x135c90, 0x54ffff41), (0x135db0, 0x9405d1ec),
                     (0x135db4, 0x17ffffa1),
                     (0x137cf8, 0x9405cf36),
                     (0x137d00, 0xb4ffff88)):
        require(struct.unpack_from('<I', data, pc)[0] == word, 'uevent worker loop')
    # Socket setup for the device listener. The passcred return is not tested.
    require(struct.unpack_from('<I', data, 0x2f0e4)[0] == 0xffffffff, 'uevent group mask')
    for start, end, digest in (
        # Borrowed queue and handler addresses, TLS transfer and handler iteration.
        # Second allocation path and shared pthread_create failure branch.
        (0x135320, 0x135378, 'eefae750245cd33c7e5f7b042078537c3e2d62ac842ffa0f84a9f8836d6fdbaa'),
        (0x135be8, 0x135bf4, '5a2a3325a92f8fd462ec7caf3dd394cdf0f842dc0bf1e194b6ba91c971fb3369'),
        (0x143ea, 0x14404, '4352c22949b311590aa772b949e205c5d8cf6490f88c257f7abdcf668f34c191'),
        (0x135260, 0x1352c8, '4514479fdfb0d495ffd6cf6e3deabe3534a54ee36deeafbf6397e052da1a815d'),
        (0x135c0c, 0x135c94, 'c6f48e81ae6bbc9ebe6a21835b710eac41b9608cae3bda127f4aa29569a4efcf'),
        (0x136014, 0x136060, '696129525515d43e724454f2f750c839a3b31fe3cb8c89c7b3f2fbe4d0b48f10'),
        # Path prefix, ancestor scan, signed dependency and queued key.
        (0x137654, 0x1376bc, '8895a45a73f9d019d679084c9ebb29775abb67a61a254ba76d5f04c8d45bd107'),
        (0x1376bc, 0x137734, '5da38be3d177cab2667470245be3304cfd8eefef95d23b7b28fc81472efc6cd9'),
        (0x137734, 0x137750, '004c4db1600074cf0c0141e4c545dc1e7a039f2092605520688bb6d1dd94381c'),
        (0x137828, 0x1378fc, '6c736c4b45bc69a7e18c0caaa8745e4958dfb7a73961a07de00d387c1d6d12b2'),
        (0x1378fc, 0x1379c0, '411a61bf552abd6bb67457e6e2d81dae267e67bedbec23506257e3815df06093'),
        (0x1379c0, 0x137a74, 'b0164a70c61815ff92128b190a74d514a5614ac5b9aceee953b00f0ef5b9d188'),
        (0x137a74, 0x137ab4, '13d6ecf07a52fd57c5ffe3cc8efee8ae3658b2ccb7fec1073fec3bdcf30bd40c'),
        (0x137ac0, 0x137b60, '8fd50f97f9e29a3eea0bef35ec6995dbfbce3c2f3b554d4d92c67e52354824cc'),
        (0x137b90, 0x137bc8, 'aed97350b25c78f5bde2b8fd0faca9715500ec29355a5a01fba6b4c293d5ba1a'),
        # Dependent range, FIFO appends, notification predicate and same-key rebuild.
        (0x137f40, 0x137f98, 'baf002084f0e5ba013cf2cc4de213437f18a4180dbb4b64321acb9dd8b14f3c2'),
        (0x137fe4, 0x1380b8, '8eddd6fcd169aac50c418f9163004948f8bdc3467ddbd6a43fbe542728b9c033'),
        (0x138150, 0x138178, '4ca5350f6113f394fe826e5889ba08560bf1641ff42f81e638870f3340eeab02'),
        (0x138210, 0x138280, '07198ec6febe2e1407ce92cdfab1bec7b3db8077ed6fdf7ac6803f3076de57bd'),
        (0x1389ec, 0x138a70, 'dbec6191771e69867a028a14e8f41ff776c3a3a756c666873e4b0d63cd18ef69'),
        (0x138b50, 0x138b84, 'd699b7884e70e8ad9ff862d64d4fc8f77670e555ca7d2cc30d3c945ded96c20a'),
        # Listener dispatch and post-handler tree deletion.
        (0x133cf4, 0x133d2c, '09a9a20ee678bd0236ee6f997c2c2daaacdfa4168c5a2b47a2be76ec5ef610bf'),
        (0x135fc0, 0x136014, '9bc4147ba130abce3ac06c6318b02f7f7e2928fe044a1db6ddfa556e2009e72c'),
        (0x137fd4, 0x138004, '53e8c7aef144ba3b4fc0169152401a6859bccdb5e1240c76f99b38875a2c3b3c'),
        (0x138314, 0x138380, 'c4e25fd7ca993c2d82819306e8483ed034f68cf41a090517b8398c45825147e4'),
        (0x138380, 0x1383cc, 'f6157c7cd7d82d0ac5060c5e2041de8d9c1018490395de9f24a917092a453e51'),
        # Coldboot bypass and direct versus threaded listener selection.
        (0x134e40, 0x134e90, '072da2a6c633a2622bbdeee82830007cb757117c255f01060ac7bb0f30586d79'),
        (0x13517c, 0x1351cc, 'd18c115ac8fd135ae97230a7d8922087846256fd09a0e2775b9ff98d41fdf698'),
        (0x1351e4, 0x135208, '4ed2bebb094adc5611a00871d91e1cdaed5d61273ffd2380569b8aa67d4c151a'),
        (0x137c48, 0x137c70, 'f1f7dba7f29d57d6d1efba94c976dbd8fb9abcdcaa9dbdc24fe5f38e29b386cd'),
        # Live worker creation, predicate wait, FIFO pop, handler and post-dispatch lookup.
        (0x13501c, 0x13502c, 'd6b1b1524675d6cd43181c54a65cce9b7e47dab1f566ba0083f9984af0715d67'),
        (0x13511c, 0x135148, '68137a597f26f64c0f6477d267f51c2c701c080755732870a0eb8431ac356c79'),
        (0x1352bc, 0x1352c4, '0234df23ba00fcfb4e7e9aac90dee97a9dfd8e89f2a1aaaec43007b3b8c7b35e'),
        (0x13536c, 0x135374, '49c31124de16984330e12ce1cb0462a6849af34e80f76ca85ad0bdb0bf2b4125'),
        (0x135c38, 0x135ca0, 'f774854cfdfabc6cb3f7274a609808224680edcfd3b9cca182d15769964181cf'),
        (0x136458, 0x136464, '6f85546a3d281f4117a26c9a95d473daf57231fe512f94c85fff13c2e402912d'),
        (0x137c70, 0x137c88, 'ca50a3a6089f5e35a8c1496f615b1850c56e6337dc1451ae6b7fcd1a588c348c'),
        (0x137cac, 0x137d54, 'a04f79759355c522e7316447e1227ebebe016e37f05069c5f611ec88d63bf8df'),
        (0x137d54, 0x137da0, '6c8bebdea22d4527faf89be72fe085246efa2f882fa881605dcd486fee29be32'),
        (0x137e78, 0x137e98, '46488e2e26a444f92dcab13d38f53bf93713ccc34c13044030f25a5e7bda5709'),
        (0x137ec4, 0x137f40, '090a13dd05aee81a3c994e47740272c19c23fefc4a5bc9dad9d5cc072435600f'),
        (0x137f98, 0x137fe4, 'b0df2f34146f93743dcd95842f6ac4f8d68527a477c10fc7955569c2afbbb44f'),
        # Coldboot vector, worker stride, child dispatch and parent status checks.
        (0x1369fc, 0x136a6c, '7ba3d24ad4de6d455c2a90ea458a43b062a0860702a953f43dcf7f6ae649590e'),
        (0x136e84, 0x136f94, '71b2b271c67d5c587d9dbb4c2f71e9d8f38ac0ab54b6863378a42ba62c6538d0'),
        (0x13712c, 0x1371c0, 'ea7e829271a180b5da8bb70984acd41245b13c482096b9dfcf4fd3a2ed517eef'),
        (0x1372cc, 0x137304, '443c9635bb803ae023ccc54b9ee6cffcaf01252005727c0c1ec42e36ed208d23'),
        (0x137364, 0x1373b0, '18b045a2f39be30dc68ce118e6b60d529109b192108fc449830c7041ab1c8b7c'),
        (0x13740c, 0x137478, '4c2553440645d84dea4c465e3a6e63ddeba5ef1cb62ab430e553a7cbb54eeda6'),
        (0x1374c4, 0x137510, '42356c0ee1fae281e24acec5d8e8be310175a947a6246ed73d964d887ada7055'),
        (0x137b60, 0x137b90, '611e87adf68248efb6d7a1e7b8a805d590fb31c6e9121ca5e8b13eae3ec37e12'),
        (0x137c00, 0x137c48, '538426a924b7edcfb89475382cded15a8529f3573c12c0cffb14cfadf0f659bf'),
        # An unmatched scan can fall through to a poll using the same callback.
        (0xd97c4, 0xd97fc, '323d92e7a4908dce76ea24a39e0ceb072fb99ad09451f3946ff9ac21452017a6'),
        (0xd9af8, 0xd9b28, '97aee96446dfe46c62dab334a5265bff9af6a76e2dd45c8088433e31ebeed3cc'),
        (0xd9b68, 0xd9bb4, 'a25e711dc9ce62beb25399b040976a52f6b1d9d4a7f5500edb5ca8f5e70170e1'),
        (0xda204, 0xda244, '06bd6b2b7b9375062b85e06d3501fce6cac4ed73e57f1322ce10e8d30c29ca9c'),
        (0xda660, 0xda6ac, 'f9284e311bd0728cfd4179afef7719944e86bbf09f5ddd3ab2e7e52026897346'),
        (0xda6e4, 0xda6f0, '282ae8bcc6bfc4773a039f77a90c8475e839a050f67ae252bc8b895418e68dc8'),
        (0x133c80, 0x133cc0, '783aec73d8e360b901905e94f291bb1d4b22840eb507b28cae573de87c62979c'),
        # Live listener, path prefix candidates and sequence-keyed insertion.
        (0x1354e0, 0x1355d4, '3247c2e62291a678c2006996cbb31a35f3f829bdf4fb49c858886b71c5a70fb3'),
        (0x135ca0, 0x135db8, 'd18c3f4bb10f95b98171e449fcbcb55b0dbbf3e873ab9a4569bd2864dd6354ef'),
        (0x1354a8, 0x1354e0, 'ebbe9b9420afc36c65eabe2d985be94def3197414ce8c62b0f2565933f794a9b'),
        (0x135db8, 0x135e58, 'a22234d8ef63639bc4074521b14fc5e3198d1b4d13e09c47f9f91a6286ebca6f'),
        (0x133d28, 0x133d3c, '1c40b7331142c20964e7850d1cdb8c3a07b25551635b25a182ec6991d617fa01'),
        (0x135480, 0x1354a8, 'cef7b4307081338b73ee34a9fd008b4dbcee32d05503f886ba606bdfe4611f79'),
        (0x136060, 0x1360b4, '907e19fc8e6732f9c64ea46d0de8c7129350c4a2aac820904d6f45939f5cfa75'),
        (0x137630, 0x137658, 'f6659da23c2bc55b5fe70cd0d62f2d6b0a5afedac5615f5b10204ada49e54549'),
        (0x137750, 0x137828, 'e40405bead4e9113c0ecc5c122a63bcc57be9afe2d8e01a34a9205a74e1aeed6'),
        (0x137ab4, 0x137ac0, '28d3341b627392d660b274e529626eb6f48b44fa72c99b045860a56b6d19405e'),
        (0x137b7c, 0x137b90, 'e18ae2abb1317c97da76006ff4c19d08d97c54d814a22f078142e4d8fa794a8a'),
        (0x137c1c, 0x137c48, '309a1d161e7bed2e09f5942087340f98125acb8ce5385f0127c8017fba50392d'),
        (0x138a0c, 0x138a48, '0a9c46d9b510deea25b31b32c9b5852dc532b2e8f6fbb5c4ae29276fd50357ff'),
        (0x138b70, 0x138b84, '623b77c8a25491fec4347108de77cc74f6c0e654bb96d6f1122939a9a1e0eb87'),
        # Full walks and targeted callbacks, including sequence copies on vector growth.
        (0xd9764, 0xd979c, 'c4d6dd7608cdea4dd2f3e4492db6f2ee85b4031edf47d78deeef1027233dee5f'),
        (0xda1a8, 0xda1dc, 'e2195bf851957546af50b2a3ec673c37ee94b5bd2311f16ae07ef518bba1f0f8'),
        (0x134a50, 0x134a74, 'a575baef62976bd0ca3f40c5b1c3bf961f1c5fc57470149240e3f58d4e4f5552'),
        (0x136414, 0x136430, 'ceab32d865b7e0376d8d9f08311690d5d6f2a2e1bbf0f692a9e1d975dd211400'),
        (0x133b28, 0x133bc4, 'b17d83048fbbcdfb2cf2a844528f9de1b3c565ccc97d6359f3370ae49914fb17'),
        (0xda938, 0xda978, 'cedbb84f3c5588b8677b9da0a297ec13e0977c6ae58bf1feb7b7f501f6a15edf'),
        (0xdab04, 0xdab80, '40feea5df7e80836262be74e168882374b8d65b93f027587a377bcd4c0b79f1d'),
        (0x136178, 0x13619c, '8f624372a010491eb53297f0d97d49661eb45081291ab4838debf44110082e8d'),
        (0x136c5c, 0x136c90, 'a426ea43b86745b6a9fbfa78ce06137a1276609122e344f51e8eb63ddfb534a5'),
        (0x136cfc, 0x136d1c, 'bf49b1225b439ab827b1e904e0505b8eccaa604e371e99e0823a2f2223f99a2d'),
        (0x136e04, 0x136e28, '373fa0280843760c6b1ec2f97e7c0c5c391a65e9d547b0b08796dcfd1da7c226'),
        (0x136e60, 0x136e78, '85e2b55b57f1ee9f15542c48c731595b8a6d43cdadaf06ca4fabacce783a4f54'),
        (0xddc04, 0xddc34, 'c28315278fa4e1b859546a78eb83eb8895d2387201f416e2df4271f7c5fffd04'),
        (0xddde0, 0xdddf0, 'b2974788b0d83b04e7d07454e54fa8282e0049d0ff391bf4325f15b259cf33f6'),
        (0xda604, 0xda638, '07e83935ba9493dc6c4e2728fa2e7ad7f687010af35e8cb25826d295b7d8be73'),
        (0xdaf88, 0xdb080, '497cd25f582783305a1cbd6a769739a385316590a00892055cca062cf6fa5fec'),
        (0x1335c0, 0x13361c, 'b13c781521ac4fd2416973d11637cc59c2893720f5f82c698dfa60bd551fcd9a'),
        (0x133710, 0x133728, '779a4f6e75e4c25eb148b8d7450895d85a6c264d56b92351de4d641f5e766e00'),
        (0x133780, 0x133788, 'ba646f42617b02a2a685de37aa9f1a8ae4608f63a102faa3349763719463e82f'),
        (0x133800, 0x13380c, 'e6cf3e4221364eed8faa3f384d43ce78d3a5a26f012fe0aff11477bdccc85e72'),
        # Path match, nested dispatch, stop propagation and post-write receive loop.
        (0xdaa10, 0xdaab4, '41a3e8522023478df848a5207cf62cc7596466d3b331ed878610a9e356aef0ce'),
        (0x132304, 0x13233c, '090e5f52efaf4087a474c08927e3d60367b77eedcdfed5627e36d94adddffaa6'),
        (0xda490, 0xda4cc, 'd6b824fe2b8bdf682ade5f5a772584feae96c9f908136832417a3db2e19788a9'),
        (0x13396c, 0x133990, '97613db5204abd0d86d9ff07ae60580e21eb4ac0842d82d4cdd69823f62755e8'),
        (0x133a68, 0x133a80, '034999c480cecae6a898a86d13e66b4bd90b68021466619150db14ca64775640'),
        # Live listeners return true even after queue handoff. Track depth separately.
            (0x1360b0, 0x1360c8, '97c87aade1d105cfbb7f2cdcbdfde930205f0da0a26f9c83d5327e4b9755ccd7'),
            (0x137c20, 0x137c88, 'de55d4078e5ba7b3dbd35461f423d5ebd40a15ae6bfb05109c6d1fec43ad2918'),
            (0x135c38, 0x135cb0, '2c21d6514a1b44a4af2a3b7af0c739c667c1b9e903962ed3aa981e8b1af44326'),
        # Both logging tails retain the original discard / repoll result.
            (0x133810, 0x133848, 'abc1f2617387ad4bda3463fb3cb7748129201c707c39e4004393ed3310c84818'),
            (0x133848, 0x1338f4, '76216394ba5435519b8475762e30430b9f611bbc03d9ee5065ec63198008015e'),
            (0x133cc4, 0x133cf4, '15154b61d7087b5c98f7f5cfd7731a23898fc764aa95e6e3b8deab022a3d3505'),
            (0x133d3c, 0x133dd0, '170953ce4acebac6b974f8b073c9bc4271e4641570f8077916df15ce70bc8ce3'),
        # Cold walk vs bounded follow-up listener and post-listen tests.
            (0xd97c4, 0xd9840, 'f199099d0280c66ba2fc52a5c5afe67bafec1089d0db867d50dd0921b7d001c7'),
            (0xd98c4, 0xd98e8, '9a2877f4e2c7c4c886edaca044c4d5d6e578d7d8a5d420bbe7052eb34408184e'),
            (0xda204, 0xda298, '23a41445eb467685c97c8fdea4684fd75739f9fb89ebedb02ae69bcc2b2a3ea5'),
            (0xda3a4, 0xda3b0, '9113f782870571605f2997a9787a8e6c91e8cd4d19e3579af13c3eb5893e8efd'),
            (0x134a9c, 0x134aa8, 'e9207cda26fe5aafeea1a6ac8c3fc800de2ce6888d993e84554c2f32878fb72a'),
        # Root walk callers, worker creation, moved-from storage and final destruction.
            (0x133b28, 0x133bec, 'e29de3edc8e072d72e0573d7dc3876525db6215d00cd3c5f0b002a22f5dd4516'),
            (0x134a44, 0x134a78, '0f2cf9f211d90e5e111306b0bc08c7371ce8983d81313363fe1acd72d92e5896'),
            (0xd9780, 0xd979c, '9896f01f7b7d442a0a70d1a52c6edd2855fc9c3f93e03f0074dfff22dfb51d3d'),
            (0xda1bc, 0xda1dc, '3d92027c6fc01a0cf38d31f6705f944c79b122ee67ae417dd1ac761d83ff9aaf'),
            (0x1352a0, 0x1352cc, 'd2a1b238bce0184f4c4fc7d0ac1baaf483421691393f67aa91bc11c4742cdd71'),
            (0x135350, 0x135450, '04b6c7c7696f4f019209f1af5e4a6c2f0e89df296cba28291fa1a43f74b45f5b'),
            (0x1355a8, 0x1355d4, '57c93d71e56dff0c2140a01b75eda85128fdde0eecd7f3a87a968a3c36afc177'),
        # Recursive coldboot walk, synthetic add, callback inputs and stop branch.
        (0x133930, 0x13396c, '0310c63e5d07dcca20a56a147dcb8d3b7843b075940089c5f644c022cd859204'),
        (0x1339c8, 0x1339e8, '376db560f82a7551686bfc7c5bbc5caea97ef4811772bca3e7b589d4684698e7'),
        (0x133a0c, 0x133a78, 'c630a2b360a7ccdedccb84297dc1a2951c9b52af034265ea0f136e1c69305ef7'),
        (0x13219c, 0x1321f0, '4b3c19f8d90920bb8b6c64d76573d6dde4a5a725fcd6223e7897bb5b15355529'),
        (0xda9e0, 0xdaa10, '945d7f1eca092ec676f7fe19c7deb322bc66f1e87754e837f3974a5b52b50478'),
        # Sequence sentinel, signed conversion, discard and retry at two receiver sites.
        (0x13340c, 0x1334a0, '0772de528d026259650179d6e7401760835b6552fa31d5c0fe5b7841c64077f7'),
        (0x1336c8, 0x1336e0, '5515b01eb30d1e993a2a78a7b186842250870a6e1c1a0ef7961130d9a1b48c0f'),
        (0x1337d8, 0x1337ec, 'b3edd569c106d350e35ef6a1261cbef2f591a02948084773ed29bccbe6c50d84'),
        (0x13387c, 0x13389c, '6f7675d1806d11bc2ac9b24c512eee7f3b97fd6e6d8b75fd2cb78407f943ba2c'),
        (0x133990, 0x1339c8, '5750cafe316d76cfcfbe8573c2078151540a33127b82677580550064b1befeab'),
        (0x133cf4, 0x133d30, '41ed3b11a6276fc035359bf56cbd75abd9603b712fb51f9fa5628d90cfd025e8'),
        # One constructor caller supplies 16 MiB.
        (0xd940c, 0xd9424, 'c1cf59f7958215a5ecf6d011f2e83eaa08eb77da3bcb617c6883ae15e35dfa25'),
        # Enable credentials and check returned descriptor.
        (0x1332f4, 0x13331c, '2285c547ae0ce84884c3e9cff1f79a839d89c56abe5ed220627d618cb583f652'),
        # Netlink datagram, receive buffer readback, optional force, passcred and close.
        (0x15ebd8, 0x15ecb8, '191d9d27815a63b8c0e51bb240748f4cb5c026210aa68545376e917845e6447a'),
        # Bind with port zero and all groups. Close on bind failure.
        (0x15ed78, 0x15edbc, '9f5198abd062c7a72562c963d5a19cc373802eef8978326527888016d04e731f'),
    ):
        require(hashlib.sha256(data[start:end]).hexdigest() == digest, f'init socket at {start:x}')
    return dict(socket=dict(requested_bytes=1 << 24, groups=0xffffffff, protocol=15,
                            passcred_checked=False, effective_size_verified=False),
                sender=dict(control_min=16, control_type=2, port=0, multicast=True, reject_errno=5,
                            uid_filter_verified=False), receive_limit=8192, event_offsets=[0, 24, 48], device_calls=[0x1339c0, 0x133d24], helper_invoke=0x13219c, nested_invoke=0xda9e0, nested_flag_stack=0x24,
                boot_stack=[0x24, 0x28, 0x30, 0x50], cmdline_stack=[0x34, 0x38, 0x40, 0x60],
                config_invoke=0x170a14, replacement_excluded=False, config=0x2b1de8, helper=0x2b1718, unchanged_target=0x7a108)
