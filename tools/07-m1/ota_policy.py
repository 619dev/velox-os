"""Verify selected ODM and vendor files of the pinned PJD110 OTA without mounting a filesystem."""
import argparse
import ctypes
import ctypes.util
from functools import lru_cache
import hashlib
import json
import lzma
from pathlib import Path
import re
import struct
import zipfile
import zlib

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


def partition_image(stream, manifest, base, partition, size):
    # Reconstruct only contiguous, digest-checked operations.
    parts = [part for tag, _, part in fields(manifest)
             if tag == 13 and selected(part, {1: 2})[1] == partition]
    require(len(parts) == 1, 'OTA partition')
    info = selected(selected(parts[0], {7: 2})[7], {1: 0, 2: 2})
    require(info[1] == size, 'unexpected OTA partition size')
    image = bytearray()
    for key, _, raw in fields(parts[0]):
        if key != 8:
            continue
        op = selected(raw, {1: 0, 2: 0, 3: 0, 6: 2, 8: 2})
        extent = selected(op[6], {1: 0, 2: 0})
        require(extent[1]*4096 == len(image) and (extent[1]+extent[2])*4096 <= info[1]
                and 0 < op[3] <= 5 << 20, 'invalid OTA partition extent')
        stream.seek(base + op[2])
        blob = stream.read(op[3])
        require(len(blob) == op[3] and hashlib.sha256(blob).digest() == op[8], 'OTA operation digest')
        image.extend(decode(op[1], blob, extent[2]*4096))
    require(len(image) == info[1] and hashlib.sha256(image).digest() == info[2], 'OTA partition digest')
    return image, info[2].hex()


def check_abl_arguments(image):
    """Decode only the pinned ABL firmware section. Never execute the PE."""
    require(len(image) == 278528 and image[0x1028:0x102c] == b'_FVH'
            and image[0x1060:0x1064] == bytes.fromhex('f8040402')
            and struct.unpack_from('<H', image, 0x1074)[0] == 24, 'ABL guided section')
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    try:
        data = decoder.decompress(image[0x1078:0x1060+0x404f8], max_length=1 << 20)
    except lzma.LZMAError as exc:
        raise ValueError('ABL compression') from exc
    require(decoder.eof and not decoder.unused_data and len(data) == 893128
            and hashlib.sha256(data).hexdigest() ==
            'da1c55c77d8666600ba429a1a8e90305c0102840dd6c21b983407cc05e83ee9b', 'ABL decoded volume')
    # PE RVA 5155c calls 1a420. The append at 51570 requires w0 == 1.
    require(data.startswith(b'MZ', 0xb8)
            and data.startswith(b' kasan=on kasan.mode=sync kasan.fault=panic panic_on_taint=0x0\0', 0xb8+0x794f4)
            and not any(k in data.lower() for k in (b'panic_on_warn', b'warn_limit')),
            'ABL conditional warning arguments')
    check_input_markers(data.lower(), 'ABL')
    return data[0xb8+0x99490:0xb8+0x994a0]


def uefi_volume(payload, size, digest):
    decoder = zlib.decompressobj(31)
    try:
        data = decoder.decompress(payload, size+1)
    except zlib.error as exc:
        raise ValueError('UEFI compression') from exc
    require(decoder.eof and not decoder.unused_data and len(data) == size
            and hashlib.sha256(data).hexdigest() == digest, 'UEFI decoded volume')
    check_input_markers(data.lower(), 'UEFI')
    return data


def check_uart_wrappers(volume, expected, commands):
    """Exact cached +48 tail-call wrappers, direct B/BL and selected address references."""
    words = [v for v, in struct.iter_unpack('<I', memoryview(volume)[:len(volume) & ~3])]
    wrappers = {i-12 for i in range(12, len(words)-6)
                if words[i] == 0xf9401902 and words[i+6] == 0xd61f0040
                and words[i-12] == 0xa9bd7bfd}
    # Check two possible address-taking forms in addition to direct branches.
    for entry in wrappers:
        base = volume.rfind(b'MZ', 0, entry * 4)
        require(base >= 0, 'UART wrapper image')
        pe = base + struct.unpack_from('<I', volume, base + 60)[0]
        require(volume[pe:pe+4] == b'PE\0\0', 'UART wrapper PE')
        end = base + struct.unpack_from('<I', volume, pe + 80)[0]
        require(volume.find(struct.pack('<Q', entry * 4 - base), base, end) < 0,
                'review UART wrapper RVA')
    sites = {}
    for i, word in enumerate(words):
        if word & 0x9f000000 == 0x10000000:
            delta = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
            target = i * 4 + (delta ^ 0x100000) - 0x100000
            require(target % 4 or target // 4 not in wrappers, 'review UART wrapper ADR')
        if word & 0x7c000000 != 0x14000000:
            continue
        target = i + ((word & 0x3ffffff) ^ 0x2000000) - 0x2000000
        if target in wrappers:
            require(i >= 2 and words[i-2] & 0xffe0001f == 0x52800000
                    and words[i-1] in (0x52800021, 0xaa1f03e1),
                    'review UART wrapper command source')
            command = (words[i-2] >> 5) & 0xffff
            sites[command] = sites.get(command, 0) + 1
    require(len(wrappers) == expected and sites == commands, 'UART wrapper callers')


def check_uefi_services(image, project_guid):
    """Match static protocol registrations across two pinned gzip sections."""
    require(len(image) == 3158016 and hashlib.sha256(image).hexdigest() ==
            '2e28901b7bf619ee364ad67373579c22ceedfafacb9049101f04da2bcc71fc7b', 'UEFI partition')
    first = uefi_volume(image[0x52148:0x193269], 3903496,
                        'c44d7338547c79c66c29ee8a9bf63bf1be57ebc51405760cc94538d68c86a0ae')
    second = uefi_volume(image[0x1932a0:0x2df57b], 3907592,
                         '96dd3f277a202d2ed5829ba0d57f241d9840b97927766eb7cc310269bb975bc4')
    check_uart_wrappers(first, 53, {3: 53, 4: 1})
    check_uart_wrappers(second, 54, {3: 55, 2: 1})
    require(struct.unpack_from('<Q', second, 0x14afec+128)[0] == 0x387c
            and struct.unpack_from('<Q', second, 0x14b10c+128)[0] == 0,
            'transport notification slots')
    project, charger, glink = 0x14ceac, 0x165f3c, 0x158ef4
    require(struct.unpack_from('<Q', image, 0x40488)[0] == 0xa701a080
            and struct.unpack_from('<6I', image, 0x3cb00) ==
            (115200, 7372800, 64, 3000000, 48000000, 16),
            'UART service method and command 5 rates')
    require(len(project_guid) == 16 and second.startswith(project_guid, project+0x90a8)
            and struct.unpack_from('<Q', second, project+0xaa20)[0] == 0
            and struct.unpack_from('<Q', second, project+0xa6e0+0x50)[0] == 0x164c,
            'ABL OplusProject getter')
    # LocateProtocol and InstallMultipleProtocolInterfaces use the same GUID.
    # SP+232 names the interface whose table address follows at SP+240.
    phy = 0x1e90c0
    # I2C lookup and protocol installation, plus the read and transfer slots.
    require(first[phy+0x37238:phy+0x37248] == second[0x6fb10:0x6fb20]
            and struct.unpack_from('<3Q', second, 0x66ab8+0x90d8+8) == (0x28e8, 0x2b60, 0x2f8c)
            and struct.unpack_from('<Q', second, 0x66ab8+0x90d8+32)[0] == 0x2c70,
            'UEFI I2C service table')
    require(first.startswith(project_guid, phy+0x37328)
            and struct.unpack_from('<Q', second, project+0xa6e8)[0] == 0x14dc
            and first[phy+0x37248:phy+0x37258] == second[charger+0x22188:charger+0x22198]
            and struct.unpack_from('<QQ', first, phy+0x37848+224) == (0x8050, 0x88a8)
            and first.startswith(b'sc8517 read reg 0xa error', 0x219318)
            and second.startswith(b'sc8517 error happen return', 0x17f94c),
            'UEFI SC8517 project gate and status protocol')
    # ADRP is relative to the loaded PE page, not the page of the volume offset.
    def phy_page(pc):
        op, = struct.unpack_from('<I', first, pc)
        require(op & 0x9f000000 == 0x90000000, 'expected PHY ADRP')
        delta = ((op >> 5 & 0x7ffff) << 2) | (op >> 29 & 3)
        return phy + ((pc - phy) & ~4095) + (((delta ^ 0x100000) - 0x100000) << 12)

    require(first.startswith(b'SerialPort Lib\0', phy_page(0x1f5818) + 0xbb9)
            and phy_page(0x1f5820) == phy_page(0x1f5854)
            and second[0x70468:0x70478] == bytes(16),
            'PHY serial sink and initial I2C mode, guard and handle')
    # Outer ELF executable segment, then the two library manager callbacks.
    require(struct.unpack_from('<QQ', image, 0x80) == (0x1000, 0xa7000000)
            and struct.unpack_from('<3Q', image, 0x40440) ==
            (0x10001, 0xa7019574, 0xa701966c),
            'UEFI library manager registration and lookup')
    require(first[phy_page(0x20bcc4)+0x128:phy_page(0x20bcc4)+0x138] ==
            first[0x33a64c:0x33a65c] == bytes.fromhex('6b305ffa7df4c44aa47d882f8204ec30')
            and struct.unpack_from('<QQ', first, 0x33a68c) == (0x10003, 0x3349e0-0x3335f4)
            and struct.unpack_from('<Q', first, 0x16ff5c+16)[0] == 0x1483c8-0x146ea4
            and second.startswith(b'ChargerLibTarget_SetChgEnable\0', 0x186458),
            'SPMI alternate reader, DAL removal and charger callback')
    # Five SDAM history slots. Check aligned image-relative pointers only.
    base = 0x3335f4
    history = 0x7000 + 752 + 488
    require(not any(history <= rva < history + 5 * 64 for rva, in
                    struct.iter_unpack('<Q', first[base:base+0xb000])), 'review SDAM history export')
    require(struct.unpack_from('<4Q', first, 0x1439bc) ==
            tuple(pc-0x13ee3c for pc in (0x140bb4, 0x140c64, 0x140c6c, 0x140c74))
            and struct.unpack_from('<QQII', first, 0x144f54) == (0x1df0, 0x1e20, 1, 104),
            'DAL platform detach and reference callbacks')
    require(tuple(0x15c120 + n for n in struct.unpack_from('<5i', second, glink+0x919c)) ==
            (0x15c130, 0x15c188, 0x15c1dc, 0x15c210, 0x15c268),
            'shared notification dispatch')
    # Direct B/BL targets in the entire outer load segment.
    edges = []
    require(struct.unpack_from('<Q', image, 0x98)[0] == 0x300000, 'outer load size')
    for pc in range(0x1000, 0x301000, 4):
        op, = struct.unpack_from('<I', image, pc)
        if op & 0x7c000000 == 0x14000000:
            target = pc + (((op & 0x3ffffff) ^ 0x2000000) - 0x2000000)*4
            if target in (0x27c14, 0x27ff8):
                edges.append((pc, target))
    require(edges == [(0x27c58, 0x27ff8), (0x27fcc, 0x27ff8)]
            and struct.pack('<I', 0xa702bc14) not in image, 'UART handler and refill entries')
    require(image[0x3ae62:0x3ae66] == bytes((0, 5, 10, 13)),
            'UART control selector offsets')
    require(first.startswith(b'\0PlatformInfoDxe', 0x143604), 'platform unload guard')
    # The outer firmware registers the serial table before writing its +16 slot.
    require(image.startswith(b'SerialPort Lib\0', 0x3ae66)
            and image[0x40340:0x40350] == first[phy_page(0x1f3d54)+0x28:phy_page(0x1f3d54)+0x38]
            and struct.unpack_from('<I12xQ', image, 0x40458) == (0x10002, 0),
            'serial registry key and unpublished callback')
    for start, end, digest in (
            (0x27948, 0x27cac, '6f8a99cfa0ee7a00375f8f2af3ccf7912e318026d5cac019489a0cdf33684016'),
            (0x28134, 0x28178, '5167ba5207c0b431223f125dbab58ba39df00d91e516ff3ac7a518b3525f8c33'),
            (0x282cc, 0x2832c, 'd369499ad452529d41043c8becffb3d880212a5f2507982a4a35725b40639548'),
            (0x285c8, 0x285e0, 'c41074dd69091e005a1f15444d131b53786b8112abfa45a47678a7ed4c48231d'),
            (0x28468, 0x28580, 'dd66c9c6f3a2efee29f9c557186abb148636a584673422c169702abf1885364f'),
            (0x29870, 0x29880, 'e3dd7365477fb160a9f383f85addf2c1dfdc6e72eb3bb4b51760f5a49b998872'),
            (0x29d80, 0x29d90, '0a4f925677301f623977a488867c1dc1c3bf914df4883dd097b1d332c3e11570'),
            (0x1b080, 0x1b134, '21d9afc7e13e5d395ec599d0ae6eba41c4f1fcf356d6c0c2c9a479fd4abfef00'),
            (0x28364, 0x28580, '2063ec0d795d47ffbb1154de65e6c1d2dccb605def7b191a05494618d2cbe3ed'),
            (0x28a90, 0x28bf0, '46ac54d0cd470158cfebd4a12d537f15d06438f38cfc476bfbac58a4f73f2ec1'),
            (0x29388, 0x29474, '1391def71933babbe97b4fcd6338a090858c27c0875e55afc7690ed95613ec0a'),
            (0x27ff8, 0x28134, '8b5a8eda747fd3954c0cdd42ba50e55517a81f7cf649fb4cd6ca139e4a873de5'),
            (0x1a798, 0x1a7e0, '51d956724e8ab7a582216a956e7e581686681c5ce7297adffd0375488527cc3f'),
            (0x1a574, 0x1a780, '931c6b828b0140716ded93eb1438804ac41df9b9783d47f30e3d4d05b35717e6'),
            (0x1b280, 0x1b310, '756e3c657eb7bc29c2f230bdc7e9f47d6894dac91c1b33521af585a89ff512c7'),
            (0x1acc4, 0x1aeac, '10a1ae4606e9b96b2e0d13e7c9072ed7f41df1d3189c038025de3ad6c83b4510'),
            (0x1af14, 0x1b080, 'fd5ca94664973a4ad750f55407e9b4e4239122ee25f1ff4c7e70235447c69635'),
            (0x1b0c4, 0x1b150, 'c45355f0e9e35a94d68574de2160d21c3ed5b62b1fd40dc5b8618f2d0b008e31'),
            (0x27f40, 0x27ff8, 'b9e751b683a2d3c7dd5af7dc1bd39d7e9045376b5c7e5f04ec5059a3a178ac46'),
            (0x282b4, 0x2832c, '93dc848d603de14c669a2cce48a987f5c2f69766455406a8c5dfdf5a06e8223a'),
            (0x2efe4, 0x2f008, '81c173003465263eecc812c11a8eb79e6b453a28b25d7bc57f7071566df4d58f'),
    ):
        require(hashlib.sha256(image[start:end]).hexdigest() == digest, 'serial service')
    require(first[0x16ff0c:0x16ff1c] == first[0x144ec4:0x144ed4]
            and struct.unpack_from('<2Q', first, 0x16ff5c) == (0x10002, 0x14a0)
            and struct.unpack_from('<Q', first, 0x16ff74 + 200)[0] + 0x146ea4 == 0x149d08
            and struct.unpack_from('<2Q', first, 0x144efc) == (1, 0x60a8)
            and struct.unpack_from('<Q', first, 0x144ee4)[0] == 0x4b68
            and struct.unpack_from('<3Q', first, 0x1439a4) == (0x1d78, 1, 0x6110)
            and struct.unpack_from('<Q', first, 0x1439bc+16)[0] == 0x1e30,
            'DAL installer, attach dispatcher and platform device descriptor')
    # Static DAL provider candidate. Runtime protocol selection is unobserved.
    platform_pe = 0x13ee3c
    require(first.startswith(b'MZ', platform_pe)
            and first[0x144ec4:0x144ed4] == second[0x6fb80:0x6fb90]
            == bytes.fromhex('42b937ae7f45914ca196d9669fd347a3')
            and struct.unpack_from('<3Q', first, 0x144f4c) == (0x02000139, 0x1df0, 0x1e20)
            and struct.unpack_from('<Q', first, 0x1439bc)[0] + platform_pe == 0x140bb4
            and struct.unpack_from('<Q', first, 0x1439bc + 72)[0] + platform_pe == 0x140cac
            and first.startswith(b'DAL_PLATFORM_INFO\0', 0x143a2c),
            'I2C platform query and DAL method 72')
    flag = phy_page(0x1f12e4) + 0x5bd
    require(flag == phy_page(0x1f1864) + 0x5bd == 0x22667d and first[flag] == 0
            and struct.unpack_from('<Q', first, phy+0x37848+104)[0] == 0x1f1d58-phy
            and first.startswith(b'sc8517 dump reg 0x%X ok', phy_page(0x1f1b84)+0x2ea),
            'SC8517 control flag, startup slot and register dump')
    config_table = phy_page(0x202d64) + 0x3a4
    require(0x202d84 + 4*struct.unpack_from('<H', first, config_table+12)[0] == 0x202e48
            and first.startswith(b'/sw/pmic/pm/charger\0', phy_page(0x202e6c)+0x3e8)
            and first.startswith(b'ibat-via-ext-sense\0', phy_page(0x204254)+0xa10)
            and first.startswith(b'ext-rsns-adc-scale\0', phy_page(0x204270)+0xa23)
            and first.startswith(b'VBAT: %dmV IBAT: %dmA', phy_page(0x20967c)+0x30f),
            'UEFI charger config 6 and battery current units')
    # Static initializers, before relocation or any runtime replacement. Later
    # tables override earlier slots just as the three loops at 20243c do.
    slots = {}
    for pc, offset, count in ((0x202588, 0x358, 39), (0x2025b4, 0xfa0, 2), (0x2025e0, 0x720, 2)):
        table = phy_page(pc) + offset
        for row in range(count):
            slot, rva = struct.unpack_from('<QQ', first, table + row * 16)
            require(slot < 80 and rva < 0x42000, 'UEFI peripheral slot')
            slots[slot] = phy + rva
    device, block, byte = struct.unpack_from('<IIB', first, slots[16])
    initial, = struct.unpack_from('<H', first, slots[66])
    stride, data = struct.unpack_from('<HH', first, phy_page(0x20068c) + 0xe5c)
    require((device, block, byte, initial, stride, data) == (0, 22, 127, 0x7000, 256, 64)
            and struct.unpack_from('<I', first, slots[61])[0] == 72
            and struct.unpack_from('<I', first, slots[67])[0] == 1
            and initial + block * stride + data + byte == 0x86bf,
            'conditional SDAM selector address for IBAT')
    require(struct.unpack_from('<I', first, phy_page(0x1f43a8) + 0x148)[0] == 0x80000400,
            'initial PHY log mask')
    for start, end, digest in (
            (0x1ea7fc, 0x1ea988, '1b18d621a413260eba2899d20da270324816421576d958be86c124bd2ccdafdb'),
            (0x1ee02c, 0x1ee0ac, '8f5683899c89d1c5587b3e0a160501f4801cdf5d403da7854e1d8dfe9600a4d7'),
            (0x1f7d9c, 0x1f7e30, '082601f84fae2018d80ee72d06d29707688d5b7e4a483f245eadd87fa6d34ce3'),
            (0x1f4368, 0x1f4424, 'd4e60d05bfa9092bc217f4931d461869b362053bd8d0b06b95bd59553c2164f3'),
            (0x1f5844, 0x1f58a4, '13a19861b76ef4cbb02e86a07458a80808bd68f47cf85688f1b25bbf16c00632'),
            (0x1f8a78, 0x1f8b00, '96c85fcb79a917640fac598435ed839f8fbaddc124b3cb28d8e5809ce8316ec4'),
            (0x200374, 0x200480, 'a0dd88ae064f21ef6c9286dfcd2e52f1bc0e8b42d5a4bf1523ee5cf530168491'),
            (0x200480, 0x200a58, '562aead0d31e547bc3b94ef7ecd1b7a8329cab2cda8bd9e1b379d9cf12877f3e'),
            (0x201298, 0x201420, '0a2536d322f6b82e8590580c7fabaf3d9b4663932872a425d02538f7e2ee0b0e'),
            (0x20243c, 0x2025fc, '037336be6a27638001074f921c2cf13ae14e263deed1bd8e6ea69c66084ba14e'),
            (0x208be8, 0x208c14, '6e0b46de47499f78606e05d92d16098c40af0a7ddda40836dddcf40f70d8c322'),
            (0x1f5804, 0x1f5844, 'fc0ed31e9f9e757ea901b0c57f884f6b700b28c9b6ac90edaa92ea18be23a13a'),
            (0x20f808, 0x20f89c, '8eac0b2c24e5e943a0923b4b6d2f07c370b22110ad87751c9bc20e378f324663'),
            (0x20bd24, 0x20bd7c, 'e51f889af8689317c7af10e273f5e5a4f95718f698b76ba96b855307018c641b'),
            (0x2022d4, 0x202430, '8725ffb532a23c7523dcd43191dde43c62afe11fda10a003c37bda47197b25ac'),
            (0x1f3f7c, 0x1f409c, '00e108b4d364a457c7d7dc9403e845bab8e26f2aa00e0b1c986283916366c413'),
            (0x1f3e9c, 0x1f3edc, '0555cd403fc3fffcaedd34ce9f0100a959877445552da5a120f3d1e04f3500a3'),
            (0x1f80a8, 0x1f80b8, '3afc9eb2681c7881cd5a06f8c7c2b707c0a22106da98d2580a99cb8c774023e2'),
            (0x20158c, 0x2015f4, '06821464475381364bbb39b7e49b77854156f71d49219e3afa247729c01065e5'),
            (0x1f87c4, 0x1f8848, '13304a659a3f02da1e40ff04be0fa8c2eea611143cddc5584ea8ef8cb2323a43'),
            (0x1f8638, 0x1f86e0, '3e7febaabe517e6d547e3def49891c73d23986c7f2cd7a3234ed2ef48fd54e33'),
            (0x1f8300, 0x1f8394, 'c2b69aebf1e00023aff36456afadee3e3135d177eb50cd469a4d4e1070058a4d'),
            (0x1f4424, 0x1f4448, 'd6d579acc474342063dcdfb46acbe9bf8160cb98dc48f13f353a978dc695d9ac'),
            (0x140efc, 0x140f58, 'db708b548c26b98897f81fa75051ef8c4943246a42dc8c1a927970224677ffbb'),
            (0x140d08, 0x140e10, 'ed3e922f21bc9dc72d04cee0bae587da75368ccd493f0c4bf9cd5d834c333d7c'),
            (0x140cac, 0x140ce4, '63c97d8a5e4885a512a9933dd904fe916fb28b4859af3c87787db3b93fe0590b'),
            (0x336c5c, 0x337070, '00b750d23a6ca5a0ce8a72f7d9ea2ad7cc2bb0e5c8de8e5e407413e13ae2addc'),
            (0x1eb23c, 0x1eb278, 'cfe01fdc0ac786be2d0d05278d6205ebead918b808f71f91a5f63ecc8ad59081'),
            (0x1f8294, 0x1f8300, '76c710ef4c4d5b2032d64b426b1fcd45eff52cf105c7f721fca97747caa3081d'),
            (0x1f85ec, 0x1f8638, 'ebbcb965104628ebacf041ed3e47867ef600d3f6628bc3ba8fa114636df7bf37'),
            (0x3367ac, 0x336bdc, '588ff943281b913366fa01f392e8031202598b953811cc5d923a707767165935'),
            (0x33714c, 0x3373a0, '31be90340420a4cf78b952e897849aae79a025e4919295b59cf03d52e5d13d73'),
            (0x140bb4, 0x140c7c, '2786ae77111de047e1362e410a0443afd5af7881af9396f397aac7b7573ea065'),
            (0x14113c, 0x141324, 'e4713d7c5bf47818bfecbdbd9c4cb301d8e6a268801bc47c16ba16311d0dd6d3'),
            (0x1f86ec, 0x1f8750, '61d044844f645ba1ed127cd9a8d1b156ea8779196b2a9122a60dfc9f4bfbba57'),
            (0x33663c, 0x3367ac, '4b0df570a00cb5eb296dac48f9661008e3a70038d34b5d6da5d2f1f0ac75d10f'),
            (0x309958, 0x309994, '96af540980c041a4a4c63d0d08ac21762b7abf6f2d6f6a35022dcadeea6e2280'),
            (0x334d60, 0x334da4, 'f72cabe918c4cd1c65d136d770494eba99eb969bb7b80bfd32a6d78efcebd738'),
            (0x335f6c, 0x336128, '46c6d21ef1588ab0ec9dadfa3d68906ffdcec7e40021bc2ec3486da2aa70f5da'),
            (0x1f58a4, 0x1f5904, 'ed8019f5cb53a07d62bad494d0711fbbb2007664265aa96c0d8717d529932f7f'),
            (0x1f5948, 0x1f5954, 'e3ec5dc6059db2b748b8acc508cf3e14f8c508e57e0ac906fadb0a4963cc8d96'),
            (0x1f44bc, 0x1f44c8, '65545d1e7f66872a3e09fe0c9556bf5c439d262f9136a0f19fc48488b04d2ae0'),
            (0x336128, 0x336148, 'a0ca434066fbbfb5f508f843de133fef6b4c8b7feef7f2f758e9ca138e6aa78a'),
            (0x149d08, 0x149e0c, '957aaed803b1f083bd0e0207930786028a6a58cdb9d5580f6f2cb1f8aac46ec1'),
            (0x336314, 0x336330, '3399ea9cf44aa09957631abf03fe71fc92e96893e6d4abc87eafb3051d232412'),
            (0x336410, 0x33643c, '2b90e410ec4e5f968b3cd6323120040d01e794bb3ab1840f866e64a585c9098c'),
            (0x335c74, 0x335d40, '656b37a22fa9680fe64c2c33a30f8aa2e86c0cf502f949d75a6f3bcf990e17df'),
            (0x140f58, 0x141118, 'aa1c95d63b63b7aa98d0b7648f6c6f245fbc8e12b270bc3ece29c33d6d91c1ae'),
            (0x149e68, 0x14a0ac, '3272a618a415d0087589fc2a4ccac0e7ee79c768a0634180349431272efeb334'),
            (0x13ff48, 0x14006c, '457a188083ab505d39002f70b78eb97fd918d8c55eb08244b366b9cc2c4c9fa8'),
            (0x140218, 0x14021c, '110f46b5b35c069160560c6ad6786f647dd44e8760a52a46fc22dbbcd7630b91'),
            (0x2029c0, 0x2029d0, '11964cd802b4a04439533b05995e41f3e774e1f42687f934d85291f4e98f24d8'),
            (0x335d40, 0x335fa4, '8c776f4817c3d42ceef32a2c318a9d6621db05e521a5fcce92a80921534de22d'),
            (0x3349e0, 0x334aa0, '670e3923a928de108ad301e89ecdf158b19caf22d33692822f79067db9e30922'),
            (0x334d60, 0x334dac, '6e66416d88ee61f62a11c08b75eab785f8e6b477f9d3669834fafba14a38c291'),
            (0x2029b4, 0x2029c0, '33642ae7017619948945e7df3aaa51f463131fb885e70341dac4d9ac720bd552'),
            (0x1ec510, 0x1ec550, '85ba69df072e422b639498336f27ca42604da9977edf42f3dc9f2517eae10ba4'),
            (0x1f8b20, 0x1f8b4c, '886ae5f34312052187eb054f7d73a81701dc77d9b4d40260fa776a40301f20b5'),
            (0x1f8750, 0x1f87c4, '88bdd329ed94ada3fb79befad7c439ea5d8120f36c44cb7f4fa90ab250740a18'),
            (0x20bcb8, 0x20bd24, 'f49f89358ca79b11228871c7b404b72b5f33953e3b355ffb25946b23bc87dba3'),
            (0x14aec0, 0x14af1c, 'f1377a000c18e7c027d91b170524b731f7b52b7abcdf0ebcc93962024d44060f'),
            (0x14021c, 0x140360, 'f84a1e8336f3f6cca2b86d639014c77f9066cfaa7b1b7c3070e582947984feec'),
            (0x140e10, 0x140f28, '0cf79e94e4039a5684bdce1e74a87486ba23b903f93ce6081cfb31f859b3058b'),
            (0x140f58, 0x141118, 'aa1c95d63b63b7aa98d0b7648f6c6f245fbc8e12b270bc3ece29c33d6d91c1ae'),
            (0x148344, 0x148444, '3f9c69043bc55a6b6f78ff94d0e1b8477569b3cdc9a4aafe90c5bae5fa829df2'),
            (0x149c60, 0x149e68, '56357ac30270007169e2e155c7b605f14fb3b356f8b405b7b2abb51a96f8c371'),
            (0x14a0ac, 0x14a150, 'f8605be1ed784eb2854a526dc1cc08eb34615d83b1928b48aec21422de5dcfd4'),
            (0x1f80d8, 0x1f828c, '7bfd11277268af255ead64c49e53367063080d683ea6628d073b15555a20ccab'),
            (0x20f89c, 0x20fb90, '22b4bdcfc798ad57a68bb42369281bf2f4455ab4a900c63d73de910bd5bed268'),
            (0x2100fc, 0x2103c4, '399bdd391824fc083b837347fd4bcfba13aa2d90b107347f6e220e70ba9c3aff'),
            (0x1f44e8, 0x1f4518, 'ad4b7f28c1ce04b0f08a30888f57bb65665c2422cc4dad98e232891f89c6cb96'),
            (0x1f5904, 0x1f5948, 'c1cbfed6fa954ab18bedf76a22835d8ac853c4ccb9c326c4ce62792949f08d00'),
            (0x140bb4, 0x140c60, 'c5589e18011f28a5c34f139645da3287ae0bc0900085d87a283263abe535c89d'),
            (0x1f3d4c, 0x1f3d70, '8774011edf17725a500e723238f605e0578acb90b8328b58f2eac6189fe9b7ec'),
            (0x1f1364, 0x1f159c, '58336531f15cea1c2a8dbc823b9bbfed369571c5df7c693f7f886715a6f3a3e1'),
            (0x1f1b54, 0x1f1c2c, '18e6d143c51174fc089fd489238b36a3f4e5476195a52eeb6dc22ef2b782ecd3'),
            (0x1f1d58, 0x1f1e6c, 'b531be3a1d88a0607f4661c835e5b9dfdefd08a72e4f556097a4e1231d78800b'),
            (0x202d24, 0x202d84, '9f99199744245cf712538530c9a708f63ccb1b745ad88d994c18e7469b980567'),
            (0x202e48, 0x202e94, '104d6a325961e73832e6cc49975d4a6c7e13c8b0b0e768e214123831a34aff45'),
            (0x204250, 0x204308, 'e98f70aca72a239afddc01260e2f8d41b2f8f9865086ec7aae20e317bb423b0d'),
            (0x2049d0, 0x204a50, '008ee3030d3cf60b7809e7c3609e96bcc1c62f9eaafd0fa690ee28cb0736d22c'),
            (0x2075e4, 0x207728, 'd5a6ef1acf52b3bedec6c84f0da5a2a23b1ad5a67ac3dd371fab268779060b8c'),
            (0x207c94, 0x207cc8, 'c5b82ba3e42de1667084826b951175014ea5c4c43ba0b1a95a3df19654659c77'),
            (0x20967c, 0x2096bc, '8da5717b04489ef05990c3b32f977d295f2611842e79a1149ece72ba421a0ec3'),
            (0x210620, 0x210668, '08ea66d53ab559000501dc287c741216b420fd332eb4fd26db18bf83e7c15ca3'),
            (0x1f159c, 0x1f1968, 'c192a6da05a358bf9bc4b38c2d4bddc1516a3e4e5633f56242dfc4cea746d264'),
            (0x1f1110, 0x1f1364, 'ce831c3daba40082738020fb735c7e041a9a5a64d99ff7a2b14892a2b2e33036'),
            (0x1f1968, 0x1f1af8, '5b8487ef39d9cc03d516546487e61a3fd0f7934dd0d0b1c83ad12af6b77b3451'),
            (0x1f7e6c, 0x1f7ea8, 'e2e2285bce5a0dd9eeb2a7c6f6aaab8e14d94dca0868f61757abdfbcdc73b7d8'),
            (0x1f7e30, 0x1f7e6c, '2513bc58e31f6011d067a3b14b1589119e0ed27f3a88717be81549ed8bf1283a'),
    ):
        require(hashlib.sha256(first[start:end]).hexdigest() == digest, 'UEFI PHY provider')
    for start, end, digest in (
            (0x67ef0, 0x67f24, 'dcf119e5be6a5487bd546e8f0be86c3442c2e45c4652aae6bc2c798b08679b4c'),
            (0x69618, 0x69728, 'c95b121e29a633848546a81aabc5c25b318985a9fa1d4d90378ab097cd83c971'),
            (0x69728, 0x69a44, '57e6d000e44224b2d5d280341c0c2e147061325d272553169f2c0deba98c9387'),
            (0x69a44, 0x69b98, '304b35086b328f1025f9086846e5427b897855f121a7f688e0e5da6b5ef7abdc'),
            # FIFO progress, descriptor total, completion and status propagation.
            (0x6a064, 0x6a254, '8d42cf1d342236e6ddefef21c10d5ae2415630cfec8f7cc65e83a3dd4929fc57'),
            (0x69524, 0x6952c, '4c35419f9a7dadf29e0d7880f2b0926ed1d1464e3a931105da280b6210f887b7'),
            (0x6b6bc, 0x6b6d8, 'a0020f03794a846e8fc858c73aad1fd4d2ca6907bfb61ccbba0a4d05cc836d85'),
            (0x6b570, 0x6b62c, '62ffea008f3263bf1c5f3797794a03a7e18ddc7113b3211ca2fec38b3548df69'),
            (0x693a0, 0x6941c, '437eb7174efd7c21741d3a9548bc2c040b47ba61f6f23e71acf03cc63ebcfe35'),
            (0x6a254, 0x6a384, 'b57cabc9c451d35643d92b8e044d7cf9f3359b109fc676956d2fdb78a6d6750d'),
            (0x6a384, 0x6a87c, '3c2a6cf3249cdcbd6f4ec2e7e9840cdd8e5f839ad83820849ee9d2babf79f292'),
            (0x6a9d8, 0x6ac7c, 'e4bfb1d65de2336aad52a3e3b0fb9b51e377fe0696c603367449952e8b6ceed9'),
            (0x14e388, 0x14e3a4, '9d129cdcf51824b8adb4419cefbd834b928d2c14a32a5eb4dcb1a164ed5b7722'),
            (0x167930, 0x167a10, '2820f4ff4228e3ba21d56c1bb5c87ecaad4098b8596a76d22ab6953144438c17'),
            (0x177bcc, 0x177d10, '4bedede63fcce4a95e2be875d9ab91922d0168599b04093c0e6aca4306371797'),
            (0x15a5f4, 0x15a65c, '016fd4bd02cf0de47a01505a328a5d89bdfa8ba831067849a918e0e33b6cf883'),
            (0x15acc4, 0x15ace8, '5cafc10efa8fd19f5fff3d67db5e0d6adc3b7e4ef4927d1755db550593392fe6'),
            (0x15c704, 0x15c7fc, 'b9c8763d23259498715171a81319bea7cf92fc3be8758c4935571478eaf4e0dc'),
            (0x15ba94, 0x15bd68, '8cf34fbab9ffc5f58b22a47014f306865a4c6b79384e86f49138321f97735e88'),
            (0x15bf48, 0x15bfbc, 'eb3f7312ebc4aad90f53bc7117cec16bec5ec337301490f90ddd7a4d18fea190'),
            (0x15b5b0, 0x15b668, 'fc46d8c47d974a06b5aa2613d1325622c1b862144b05265f5c0afb126e16a541'),
            (0x15c3e4, 0x15c410, '692b48493280210105f39e39ab2ec6ce84c2f4cb9f82fe54c8b481112393fbb6'),
            (0x15bfbc, 0x15c004, '0eb0cde076e180cfd8d8908c329cab451a60db9ca4a53285a6a88042c388457d'),
            (0x15c0d4, 0x15c2c4, 'aca16b7e4a6f58be77b1dac64dd19d61f08b6b9d0fe5401f7a107117aba2ed9d'),
            (0x15b174, 0x15b1a0, '0f2f26726a9fca7a74d483d7445eae306bbbace180f73d01fef019faac1a4bb3'),
            (0x15b374, 0x15b458, '8a4d54348abc1f9908b6309c2f4e979ccb8ea4842535fac7e8535a5e17340e6e'),
            (0x15b674, 0x15b7b8, 'f5d264e8bd433d95e8b2ea21b15578f8eec7225eb127fc8da745824ccd9568f3'),
            (0x15b8a4, 0x15ba94, '2dc94bf679c0c74af38ae721f2030ea60cbcc73290f5fc7989827f694094d6a9'),
            (0x132f60, 0x132fa4, '5fba72fcf7474cc3b780731ba5e9b50026723ad990210b28445d2940ecb3c35b'),
            (0x1423a8, 0x142404, '3a0e4fdff09cfa7054123d443d81d39359581faf6e07ca3615064f971bd40429'),
            (0x142dc4, 0x142dd4, 'd5917ee8c7657011e9d177b511f0bc6364ecc1a0dd6e23d2192cf2423c2222e9'),
            (0x1431b0, 0x143208, 'e7fe22e969f92adc18aa921b445e5b4a8b82a093322aaf90afe64ccf9f6e4a19'),
            (0x13f384, 0x13f3b4, '3c806f598c91733a1599d3c0a81b99dde6b817fde2b33178531e77c8a0cf52a9'),
            (0x13f3f8, 0x13f430, '1daa72dddd5b144b2324e94d7c141846b446002f3c481eece46d3746d59dfa5b'),
            (0x13f468, 0x13f4a0, '6b12b58c998ef295ab50131fffe4d39259b98d9fc7f55e382dacd8ba34832596'),
            (0x13f6d0, 0x13f708, 'b95711551d1f9463a713e0e33a93b2a3a7a7f9ab30ab7e33b231b42688616da0'),
            (0x13ff18, 0x13ff80, '00dcb490039678319fe95a9859a408da5a6a8e318d292f112fa258956f5912a3'),
            (0x1403e4, 0x1404c4, '808809ee2189a8419922eeaddb726d9969b046c1796c324cb6a970e25f8c08dd'),
            (0x140b34, 0x140c24, '87c7565794a4b798764466382425b58c0274c6598d8bb61cfca3b0a630c702b0'),
            (0x142c9c, 0x142cac, '79407ce1e8a2dab45980a3287e450f0671cac465c767e9afb43213bbdb775045'),
            (0x15ae94, 0x15aeac, 'd319de7da5606dba6aeb04d547b65fe158d5bdf14f59e8ae3575863a167089de'),
            (0x15af14, 0x15af74, '4481ad3a15b2cfbb4c4bee8b4830f83076e1795892e27afb24b95b1479dfd40d'),
            (0x1402e4, 0x1403e4, '05c93361f4fb3e4eeedb68f40e4214518c82d1cdb1f83bd502526bdea413e6c5'),
            (0x1416d8, 0x141774, 'f18d6cafecdebecf0e3e347ac261b1e7a2a85133daee1fd056cbcc9478599c3a'),
            (0x141aec, 0x141d20, '29042087fc3220d43c500ce52b44c8277f6dbf43177988266c6e158f374fd7f0'),
            (0x1420d8, 0x14223c, '818c942c49ffb8892683a0b3308da6a2533053fa5bfc2ee7e0ffcfa54609aff4'),
            (0x143ad4, 0x143b08, 'aed31b13b5a4cb9d1b678ec30f2ac34544e17befee7808da12c8635de7e02dc4'),
            (0x1433b0, 0x143558, 'a245b6db5789b36562b8d91165a923537c66266e052c61143c84d24b7f8033f6'),
            (0x143880, 0x1438f8, 'f906a65df4fda7d6eb3d210473b4949ceac52fea0b3fe88058db37ce88497e79'),
            (0x143b08, 0x143bcc, '9bf05e2cf5c897b85a82f8998401065931aabeba496ca1186550ef9ea148c843'),
            (0x143c70, 0x143d18, 'b7de367af8b6496356950cabadfed3be4140c3b2de9ccdae6de9bb377666a932'),
            (0x143d4c, 0x143dcc, '009b4a944b092d970ceab45acc8993646d3b40e8f6a7a07df5ca922f68740f7b'),
            (0x1437a8, 0x143880, 'c88f8c1f439e1dab08fd71716eb3bd107ea843542b3b9c023cef5867bb7ac64a'),
            (0x143d18, 0x143d4c, '5b7169bde88ca603b6c3d1d131344744501d8931f44b0f5e552784b151d10ef2'),
            (0x143dcc, 0x143df8, 'dbe201bdc9ce01c500ba84207dc0cdd2ea5d4c56d2200c8a219a3fb9ae3c6224'),
            (0x143ed4, 0x144390, '2b385fb7c976b3db57748f4bef43ad6fa714dc68672cfe3ac60ea21571ca7b08'),
            (0x144a98, 0x144d08, '90216f247dca9242daf1764fe263be4ff42ed99d6a125ca66d373f9c70e8039c'),
            (0x146424, 0x146488, 'c5ccc50932f98d28cf2ef2edfc891ffd0edfb039fe8bf8d57e519f4a2005ebb0'),
            (0x146a20, 0x146a38, '1c9f168c80afce38a23fb6c63ca5801bbfad5202e259dfe52f64e38b936f8b52'),
            (0x146abc, 0x146b1c, 'cd7ad0b9dffe804cd0c643c9992d85fb66ba05da9eb7ebf5f65bf914e456ce2c'),
            (0x15b024, 0x15b16c, 'b08debd8db347faaa6288f0ca8f571f66fa9e88ca9bf47bf429b195072054ce7'),
            (0x15b1a4, 0x15b32c, '3049ae0c9eca86112b9eb27662629718e57e2c0ad024d8d7e32946c685be6674'),
            (0x15b458, 0x15b590, '2b9ae54418c6a892dc927f9defa5c485964af86b53980fb0ff854dd21e7a7975'),
            (0x17b724, 0x17b7e0, '16261770662d77b947002a701ca32e50e14888e9a59e00ed03110792cce14101'),
            (0x177bcc, 0x177d18, 'e4c3a958e419b7038016a95bc60582ec18ed06267098eb5a13c05ef986978132'),
            (0x176220, 0x176224, '1b91ae6ed1f5957ad6a73674f4b73a2d6e9f68163f9f30c44760e59fa3da29cd'),
            (0x1699cc, 0x1699e0, 'bfca3b434958dd920e5dd686969c98ae7e40d40cf13bd4afd152cc74c90b7896'),
            (0x169758, 0x1697a4, '35528c19613c755c6cdefabfb8301126d6234b8042f07262cf46f2b3be12beb4'),
            (0x169610, 0x169634, 'bcc5034c733ba9fee95c73ac2b72ac6451a537cb0282186dca5dfe181c2de41a'),
            (0x1699e0, 0x169a04, '05a91239ae3fd7a3e0d53cef28ceaa69eb723254648420e8f39bee7c8d323b60'),
            (0x169b3c, 0x169b50, '2419e20ab02c43f4cbc2caaa9ad18333f803e3123e5fbc7ea8ec6d8bd5f97f91'),
    ):
        require(hashlib.sha256(second[start:end]).hexdigest() == digest, 'UEFI PHY consumer')
    require(second.startswith(project_guid, charger+0x22138)
            and hashlib.sha256(second[charger+0x686c:charger+0x68b8]).hexdigest()
            == '2d7991b0f50d5d3129ac06a945646ff8c0ec6669db08512b4fdfcfb95685ca0e',
            'UEFI charger project lookup fallback')
    require(hashlib.sha256(second[charger+0x1508:charger+0x1538]).hexdigest()
            == 'a3421aec341ce91bbaecbd574900e7ebd142172c482d106252894ae23c0fd95b', 'UEFI charger lookup caller')
    require(struct.unpack_from('<Q', second, charger+0x22820)[0] == 0
            and hashlib.sha256(second[charger+0x68b8:charger+0x695c]).hexdigest()
            == '439ab3c1fd4a61dc97d1258f3e3e2877bcd46448e02311d8f32d162897774bc3',
            'UEFI project cache and repeated getter loads')
    # Project protocol lookup through the +56 byte getter. Offsets
    # below are in the second decoded volume, not relative to one PE.
    for start, end, digest in (
            (0xccb4c, 0xccb68, 'e764dd32fa05e18f77e7a82a3d2fe91daabbbd2e30172902f33ebade42f6735e'),
            (0x99510, 0x99528, 'f080f5d958c6c9832e5a085d07e2713e47c659c09c042295bffe69162a97c08c'),
            (0xb2428, 0xb2458, '50d6b488080c69c18fecd8a12fd6bfd008d44bfbd9a8f2dab98a30b51324d4df'),
            (0xb2610, 0xb268c, 'dd6fd52a07c67c84c4a7a940c8e6ff6208ff349c2fce2d2515b698fc921c68ae'),
            (0xa4044, 0xa4058, 'e70c0567b3bcca35c109429df8284b45953fde53dcd6c1062ccb929fccbc7f62'),
            (0xb33f8, 0xb3418, 'df4dbf770dfcdab706dfca0d6e06e3f858e634de542592b3c0503783c8fdc4a0'),
            (0xcae18, 0xcae30, '88908dfc95412e299f2e01f0007a198cf5273ab7107b725697f7c56c38deed81'),
            (0x18c7c8, 0x18c7e8, 'f477c473d8751a0ea5b47e0558d18ab9c1f52bf06169a2b0ad8013416098a185'),
            (0x1a9854, 0x1a9858, '5c786333991d7d8eaa78c42b79d245c8b909395c2b0c6b3678785861e1c2eba8'),
            (0xb23bc, 0xb242c, 'a6f20d7d5dc1a76006dcc668d52a86b5acf8c6ff7e54bfe047e181734f84e3c7'),
            (0xcadb8, 0xcae04, '7e781e61a2e771d1239cdd44ab6076b2693f2ef1524c4c15f8b8c66b511b914c'),
            (0x18c528, 0x18c574, '84c56d6e59e237366531d1de3268288c096131d9a042b17664000a58581a31ad'),
            (0x18c770, 0x18c7c8, '33ecc2c7354d7a2f7e130cb578547de085bbdab0e7ca2ae26b063e1aa4b88362'),
            (0x19e930, 0x19e9dc, '26ec8af8724ba9e00d31ea6b0d66d20d7cc8b766cfef08b973a01ba44c9f47da'),
            (0x1a97a8, 0x1a97f8, 'bcf5c0cb2fb8f4b9f432ba55d584717eb4d8ab36658836b6e9f93abb4bbd5ede'),
    ):
        require(hashlib.sha256(second[start:end]).hexdigest() == digest, 'project byte consumers')
    # Decode ADRP using the PE page, not the containing volume page.
    pe = 0x97c2c
    for address in (0xb2620, 0xa4044, 0xb33f8):
        insn = struct.unpack_from('<I', second, address)[0]
        pages = ((insn >> 5 & 0x7ffff) << 2) | (insn >> 29 & 3)
        require(insn & 0x9f000000 == 0x90000000
                and ((address-pe) & ~4095) + pages*4096 + 244 == 0x610f4,
                'project getter destination page')
    require(second[pe+0x610f4:pe+0x610f8] == bytes(4), 'initial platform output')
    # Bounded scan for an explicit page-relative store overlapping
    # the getter word. Include up to three aliases. Loops and indexed stores remain open.
    for address in range(pe+4096, 0xe3ed4, 4):
        insn = struct.unpack_from('<I', second, address)[0]
        if insn & 0x9f000000 != 0x90000000:
            continue
        pages = ((insn >> 5 & 0x7ffff) << 2) | (insn >> 29 & 3)
        if ((address-pe) & ~4095) + pages*4096 != 0x61000:
            continue
        words = struct.unpack_from('<12I', second, address+4)
        require(not platform_cache_store(words, insn & 31), 'review platform cache store')
    # SmemDxe supplies the protocol that OplusProject queries for item 135.
    # 34ec28 reads a 32-bit base followed by eight offsets and two address words.
    require(struct.unpack_from('<11I', first, 0x3529cc) ==
            (0x1f00000, 0, 0, 0x42000, 0x43000, 0, 0, 0, 0, 0xd4000, 0xd4004),
            'SMEM lock address seeds')
    smem = 0x34b69c
    # ADRP is relative to PE pages. Volume offsets straddle a different
    # boundary. Both the guard and the store resolve to image RVA 0x8218.
    require(((0x34d680-smem) & ~4095) + 7*4096 + 536 ==
            ((0x34d9f0-smem) & ~4095) + 6*4096 + 536 ==
            ((0x34d6e8-smem) & ~4095) + 6*4096 + 0x204 + 20 == 0x8218
            and struct.unpack_from('<I', first, smem+0x8218)[0] == 0,
            'SMEM initial state word')
    require(struct.unpack_from('<4Q', first, smem+0x60d0) == (0x2570, 0x2674, 0x278c, 0x2810)
            and struct.unpack_from('<4Q', first, smem+0x6208) == (0x2afc, 0x2b5c, 0x2bb0, 0x2e04),
            'SMEM backend allocation and lookup slots')
    require(first[smem+0x8058:smem+0x8068] == second[project+0x90b8:project+0x90c8]
            and struct.unpack_from('<3Q', first, smem+0x8098) == (0x10001, 0x143c, 0x1468),
            'SMEM protocol GUID or storage slots')
    for begin, end, digest in (
            (0x34d268, 0x34d2d0, '91a28cd5fb0c3c0ad7e5d447379d14209b397d5c83aa1432e2bf9b66e01e5a02'),
            (0x34eafc, 0x34eb2c, '2d53297002dd3ecd4e5b9c9cd01ee81c0a13ca77267657c1f6e1eb98e62068c4'),
            (0x34d8ec, 0x34d938, '322ff2d69ae85e076ec35a1df52697f1137c9fac175824d9a19346390778e53e'),
            (0x34d9dc, 0x34dae0, '704e097ba97788decea635c27b3315fd624ad43c9014266103acf07d0fc6efa7'),
            (0x34ec9c, 0x34ed04, '12e22f4baa13a72ea9bc572e0d9d6edffff78290af18f448336a4190966804b3'),
            (0x34ec04, 0x34ec9c, '34fc86976e09d2a74133065315317ceb0bdfef9273278fdc0256595a366adcad'),
            (0x34eb2c, 0x34ebac, '75e517eabd37b3c5f8e97648d904237b1a4e6d2b42acf44f95421daa650396c9'),
            (0x34ed18, 0x34eeac, 'd48495c7f7144723041968208425dc511a4c3cb07c7952c615d94647d1bc4a01'),
            (0x34cb48, 0x34cb94, '07e52370fcbbf883d31c843ce570252ea985efc40a1398d36ea9fbcf40afd907'),
            (0x34ca90, 0x34cb48, '830ea23a7390f8cb8a44cdd0bfbe5b5f02a780df9d14012112c5346393e68484'),
            (0x34d5a4, 0x34d674, '80960c28e4324d5a472fd4e7894c26838b470d27220d30462278c1ef4676c8a1'),
            (0x35074c, 0x3507c8, '8f40549218ecfa45f355ec702378d718231d60949f1bfcb90282be29d1f30424'),
            (0x350bc4, 0x350bf8, '830cd8764c61f9db89cb250d6d322ffc4eba48a93da60fab6d487cc7b98e384f'),
            (0x34d674, 0x34d7ec, '0823c5bb9d49762cb9d7109ab5216ce70a1a31e38fa0c27ca83de884aac6d580'),
            (0x34dc0c, 0x34de20, 'e6b12cdfa2dcf60688c94712aba52441d0ceba85cdc4b8aa687fe1e958515593'),
            (0x34e24c, 0x34e4a0, 'f929b45c9683078f7e97fac493902ccf8094e97823e88ba5d82f8279b539b122'),
            (0x34e4a0, 0x34e654, '78222b88e1c3ae0e9daf66bdda799a392a554e087fcd727f5725e3ca99c52775'),
            (0x34e654, 0x34e6d0, 'f5ace6c3c3baf0785a2ed44db49ddfd710c513a96b477cc56b3154284d9ca01b'),
            (0x34eeac, 0x34eec4, '006419c4f870d5d38c9d7710afaa7bef930e0eaca982b378b9b79ae942e3a1ea'),
            (0x34e80c, 0x34e924, '12c343ad1518e97daa0f38b8294b50eaf61aedaeb50c45f5a48366693ec43519'),
            (0x34e970, 0x34eafc, 'd61575d1a1dff72cd5491e6e2b16b0df967c5dd333d404bd36351a0b035576c7'),
            (0x34e924, 0x34e970, '8ce74ccbbd18d6546fab14eec56a4998636801601b801fb1b1254506ba351ce4'),
            (0x34e6d0, 0x34e80c, 'd48900378994e6303d35fece442a8d0e8e8d88475eca3c0b7e265b516ff65179'),
            (0x34e198, 0x34e24c, '2fa0c22511a5ff39e26807d24cf469d375b8d1592bb88a6a5a76d2049ecffaf7'),
            (0x34d7ec, 0x34d8a0, 'c130c6f8c251cec27d812be59cbf1d09ad149b0a43a184059d92c5d4d48e7007'),
    ):
        require(hashlib.sha256(first[begin:end]).hexdigest() == digest,
                'SMEM allocation or lookup wrapper changed')
    # Stable protocol functions can reload a different record 135 on every call.
    require(tuple(struct.unpack_from('<Q', second, project+0xa6e0+slot)[0]
                  for slot in (8, 24, 40, 48, 56)) == (0x14dc, 0x1508, 0x1540, 0x1578, 0x1590),
            'project protocol getter slots')
    for start, end, digest in (
            (0x1578, 0x15ac, '191d33889d02ad51470ffb2a2d4110187365d020777b17a0daf45dd53c3af22d'),
            (0x14dc, 0x1508, 'd8c24aac2d69daef43c628cf6c8d4573595605b7fceb7a32897ed3521bcb1149'),
            (0x2064, 0x20a8, 'bd7f007b2c50edffeb238fda4d80da76e807fe59685c4a10debbadc0424af3eb'),
            (0x213c, 0x2174, '63ecd433401ac5a34b013b103041765e34e556aed600c2fc239965ac4be023c0'),
            (0x1578, 0x15ac, '191d33889d02ad51470ffb2a2d4110187365d020777b17a0daf45dd53c3af22d'),
            (0x14dc, 0x155c, 'af13e5bc5ca83a2e6feb71131f4ded271d1e35f62c2821d4ade5e8db3687f173'),
            (0x1ff8, 0x2050, 'ddc8e87af43e42dee25bf092f1f420ac82e810d137477036cba1316d41c31f93'),
            (0x2050, 0x20a8, '62629bf3cd705d472687ae4542fd908549910a24b3e212eaf773d8b75a3ead0d'),
            (0x2140, 0x2180, '338c6413fcfcef407ae7b19d3d8bcd44405e531b88acbb9bf623d2889ca0f6c7'),
    ):
        require(hashlib.sha256(second[project+start:project+end]).hexdigest() == digest,
                'project record publication or getter changed')
    # Project +92 is populated by a 15-entry engineering name lookup.
    names = [struct.unpack_from('<32sI', second, project+0xa758+36*i) for i in range(15)]
    require([v for _, v in names] == list(range(15))
            and [name.rstrip(b'\0') for name, _ in names[:2]] == [b'release', b'aging'],
            'OplusProject engineering version table')
    # Link-state callback 2780 posts six 4 KiB intents via GlinkDxe.
    # These capacity requests are independent of the 80-byte parser gate.
    transport = 0x13de5c
    transport_guid = bytes.fromhex('4df6fc3bcd00cb41bea5a76c3a243ded')
    require(first.count(transport_guid) == 1 and first.startswith(transport_guid, 0x31b630)
            and second.count(transport_guid) == 3
            and all(second.startswith(transport_guid, off) for off in
                    (0x13bedc, transport+0xd068, glink+0xb078))
            and tuple(struct.unpack_from('<Q', second, transport+0xd0c8+off)[0]
                      for off in (0, 16, 32, 128)) == (0x10001, 0x159c, 0x160c, 0x1874),
            'GLINK protocol consumers and close provider')
    require(struct.unpack_from('<Q', second, transport+0xd190+0x58)[0] == 0x8ab4,
            'UEFI receive dispatch')
    for start, end, digest in (
            (0x38d0, 0x3910, '5001bac536179680d3136eb6e436805b347d6339fa7acaaa31a9e22aa864ce03'),
            (0x3a08, 0x3b94, 'd3081dd870efad86d2c63bae4086d9e3d859d88d4899294c4590c187d345ce1b'),
            (0x6540, 0x66d0, '7322d950de37c5ed36c8c3fcd930e28fafdf62652fe8caaf7bd6c6de2372885e'),
            (0x66e8, 0x6828, '3f39a96b06e325ece664e10e27c09a111234607d1a558fcc587e319b4c0b9d24'),
            (0x8ab4, 0x8b38, '9a899d49852b1f1ac1094c02be618460bca1ac3c42dda26e75bedc66400bbdaf'),
    ):
        require(hashlib.sha256(second[transport+start:transport+end]).hexdigest() == digest,
                'UEFI GLINK receive fragments')
    require(second.startswith(second[glink+0xb078:glink+0xb088], transport+0xd068)
            and struct.unpack_from('<Q', second, transport+0xd0c8+0x38)[0] == 0x16b4
            and struct.unpack_from('<I', second, glink+0x2810)[0] == 0x52820009,
            'UEFI GLINK receive intent dispatch')
    # Charger slot 17 conditionally forwards to PmicGlinkDxe slot 20.
    require(first.startswith(second[charger+0x220a8:charger+0x220b8], 0x372728+0x19128)
            and struct.unpack_from('<Q', second, charger+0x22298+0x88)[0] == 0x18fc
            and second.startswith(second[charger+0x22268:charger+0x22278], glink+0xb068)
            and struct.unpack_from('<Q', second, glink+0xb0b8+0xa0)[0] == 0x1d10
            and struct.unpack_from('<Q', second, glink+0xb0b8+184)[0] == 0x15acc4-glink,
            'UEFI charger GLINK telemetry')


def check_feedback_offsets(base, part):
    """Aligned 32-bit displacements relative to segment start or word VA."""
    targets = (0x60302021, 0xfe533b58)
    offsets = tuple((target-base) & 0xffffffff for target in targets)
    for index, (word,) in enumerate(struct.iter_unpack('<I', memoryview(part)[:len(part) & ~3])):
        if word in offsets or (word + index*4) & 0xffffffff in offsets:
            raise ValueError('review relative FCC or trap reference')


def check_feedback_references(index, part):
    # Specific ready-byte materialization and two absolute pointer stores.
    require(struct.pack('<I', 0x603d6998) not in part, 'review scan ready pointer')
    for high, low, sites in (
            (0x060375a6, 0x3c42c018, (0xc046c, 0xc057c, 0xc0fb0)),
            (0x06037b40, 0x4880c00c, (0x1c73a8,)),
            (0x06034c19, 0x4880c02c, (0x8389c, 0x83bf8, 0x8478c, 0x84c6c))):
        pattern = struct.pack('<II', high, low)
        expected = sites if index == 17 else ()
        require(part.count(pattern) == len(expected) and all(part.startswith(pattern, a) for a in expected),
                'review scan or passthrough binding')
    if index == 17:
        # Adjacent +352 base load and add of 0x110 only.
        hits = []
        for pos in range(0x1ef000, 0x1f5600, 4):
            x, y = struct.unpack_from('<II', part, pos)
            if x & 0xffe0ffe0 == 0x9180cb00 and y & 0xffe0fe00 == 0xb000e200:
                hits.append(pos)
        require(hits == [0x1f17b4, 0x1f1a04, 0x1f49cc], 'review passthrough status accesses')
    if index in (3, 4, 9, 17, 18):
        # Neighboring FCC words, ring cursor and reason-13 side records.
        for alias in (0x60302020, 0x60302024, 0x60302028, 0xfe0115b8, 0xfe0122b8, 0xfe0122c0):
            require(struct.pack('<I', alias) not in part, 'review adjacent firmware pointer')
    # Full literals and aligned Hexagon extenders only. Computed aliases remain open.
    for address, expected in ((0xfe011540, {3: 2, 4: 4}), (0x60302021, {17: 680}),
                              (0x148f9eb0, {})):
        require(struct.pack('<I', address) not in part, 'review feedback pointer')
        high = (address >> 20 << 16) | ((address >> 6) & 0x3fff)
        count = 0
        for bits in range(4):
            key = struct.pack('<I', high | bits << 14)
            pos = part.find(key)
            while pos >= 0:
                count += pos % 4 == 0
                pos = part.find(key, pos+1)
        require(count == expected.get(index, 0), 'review feedback extended operands')


def check_xbl_sense(image):
    # Both embedded trees describe external sensing. Zero-valued options
    # cannot distinguish an unused profile from a physical board decision.
    require(len(image) == 237568, 'XBL configuration length')
    for start, size, strings, charger, trim in (
            (0xcb18, 0x7697, 0x68b8, 0x46bc, 0x4974),
            (0x141b0, 0x13cac, 0x1236c, 0xdf64, 0xe21c)):
        tree = image[start:start+size]
        require(struct.unpack_from('>4I', tree) == (0xd00dfeed, size, 56, strings),
                'XBL configuration header')
        # Both sources match the embedded fallback. OEMDevices has no children.
        require(tree.startswith(struct.pack('>I', 1)+b'OEMDevices\0\0'+struct.pack('>I', 2), 0x290),
                'XBL OEM devices')
        for pos, key, expected in ((0x25c, b'PlatformInfo', bytes.fromhex('05080100000000')),
                                   (charger-16, b'ibat-via-ext-sense', b'\0')):
            tag, length, name = struct.unpack_from('>3I', tree, pos-12)
            require((tag, length) == (3, len(expected)) and tree.startswith(key+b'\0', strings+name)
                    and tree.startswith(expected, pos), 'XBL source field ' + key.decode())
        for pos, key in ((charger, b'ext-rsns-adc-scale'), (charger+16, b'ext-rsns-installed'),
                         (trim, b'apply-rsns-trim'), (trim+16, b'rsns-trim-value')):
            tag, length, name, value = struct.unpack_from('>4I', tree, pos-12)
            require((tag, length, value) == (3, 4, 0) and tree.startswith(key+b'\0', strings+name),
                    'XBL sense field ' + key.decode())


def _xbl_advance(code, nxt, reg, count):
    remaining = count
    while remaining:
        if nxt + 2 > len(code):
            break
        middle = struct.unpack_from('<H', code, nxt)[0]
        if middle & 3 != 3:
            # C.ADDI / NOP only. Other compressed forms may change control.
            if middle & 0xe003 != 1 or (middle >> 7) & 31 == reg:
                break
            nxt += 2
        else:
            # Integer ALU, LUI, AUIPC, load or store. A store has no rd.
            op = middle & 127
            if nxt + 4 > len(code):
                break
            if op != 0x23 and (op not in (3, 0x13, 0x17, 0x33, 0x37)
                               or (middle >> 7) & 31 == reg):
                break
            nxt += 4
        remaining -= 1
    return None if remaining else nxt


def _xbl_copy(code, nxt, reg):
    """Return (next offset, destination) for one register-preserving copy."""
    if nxt + 2 > len(code):
        return None
    move = struct.unpack_from('<H', code, nxt)[0]
    dest = (move >> 7) & 31
    if not dest or dest == reg:
        return None
    if move & 0xf003 == 0x8002 and (move >> 2) & 31 == reg:
        nxt += 2  # C.MV
    elif nxt + 4 <= len(code):
        move = struct.unpack_from('<I', code, nxt)[0]
        # ADDI rd, rs, 0 or ADD/OR with the other operand x0.
        operands = ((move >> 15) & 31, (move >> 20) & 31)
        if not ((move & 0xfff0707f == 0x13 and operands[0] == reg)
                or (move & 0xfe00707f in (0x33, 0x6033)
                    and operands in ((0, reg), (reg, 0)))):
            return None
        nxt += 4
    else:
        return None
    return nxt, dest


def platform_alias(word, reg):
    """One A64 ADD immediate or MOV alias of a page base."""
    if reg == 31 or word & 31 == 31:
        return None
    if word & 0xffc003e0 == 0x91000000 | reg << 5:
        return word & 31, (word >> 10) & 4095
    if word & 0xffffffe0 == 0xaa0003e0 | reg << 16:
        return word & 31, 0
    return None


def _xbl_stack(code, pos, load):
    """Return next PC, data register and byte offset for SP-based RV32 word access."""
    if pos+2 > len(code):
        return None
    half, = struct.unpack_from('<H', code, pos)
    if half & 0xe003 == (0x4002 if load else 0xc002):
        if load:
            return (pos+2, half >> 7 & 31,
                    (half >> 7 & 32) | (half >> 2 & 28) | (half << 4 & 192))
        return pos+2, half >> 2 & 31, (half >> 7 & 60) | (half >> 1 & 192)
    if pos+4 > len(code):
        return None
    word, = struct.unpack_from('<i', code, pos)
    if word & 0xff07f != (0x12003 if load else 0x12023):
        return None
    if load:
        return pos+4, word >> 7 & 31, word >> 20
    return pos+4, word >> 20 & 31, (word >> 20 & ~31) | (word >> 7 & 31)


def _stack_sites(code, pos, protected):
    """Up to three intervening ALU/load instructions, preserving SP and the live register."""
    for gap in range(4):
        yield pos
        if gap == 3 or pos+2 > len(code):
            break
        op, = struct.unpack_from('<H', code, pos)
        if op & 127 == 0x23 or op >> 7 & 31 == 2:
            break
        pos = _xbl_advance(code, pos, protected, 1)
        if pos is None:
            break


def xbl_stack_calls(code):
    """Bounded word load, spill, reload and indirect call. No cross-frame inference."""
    for pos in range(0, len(code)-3, 2):
        word, = struct.unpack_from('<i', code, pos)
        if word & 0x707f == 0x2003:
            reg, base, offset = word >> 7 & 31, word >> 15 & 31, word >> 20
            nxt = pos+4
        elif word & 0xe003 == 0x4000:
            reg, base = 8+(word >> 2 & 7), 8+(word >> 7 & 7)
            offset = (word >> 7 & 56) | (word >> 4 & 4) | (word << 1 & 64)
            nxt = pos+2
        else:
            continue
        if reg in (0, 2) or base in (0, 2):
            continue
        for store_pc in _stack_sites(code, nxt, reg):
            spill = _xbl_stack(code, store_pc, False)
            if not spill or spill[1] != reg:
                continue
            for load_pc in _stack_sites(code, spill[0], 2):
                reload = _xbl_stack(code, load_pc, True)
                if not reload or reload[2] != spill[2] or reload[1] in (0, 2):
                    continue
                start, rd, slot = reload
                for pc in _stack_sites(code, start, rd):
                    if (code[pc:pc+2] == struct.pack('<H', 0x9002 | rd << 7)
                            or code[pc:pc+4] == struct.pack('<I', 0xe7 | rd << 15)):
                        yield pos, base, offset, slot, rd


def platform_cache_store(words, base):
    """Conservative candidates. Retain older aliases even across possible clobbers."""
    aliases = {(base, 0): 0}
    for op in words:
        span = platform_store_range(op)
        for (reg, bias), depth in tuple(aliases.items()):
            if span and op >> 5 & 31 == reg and bias+span[0] < 248 and bias+span[1] > 244:
                return True
            alias = platform_alias(op, reg)
            if alias and depth < 3:
                key = alias[0], bias+alias[1]
                aliases[key] = min(depth+1, aliases.get(key, 4))
    return False


def platform_store_range(word):
    """ADRP-relative unsigned STR or signed offset STP, excluding writeback."""
    if word & 0x3fc00000 in (0x39000000, 0x3d000000) or word & 0xffc00000 == 0x3d800000:
        size = 16 if word & 0x800000 else 1 << (word >> 30)
        offset = (word >> 10 & 4095)*size
        return offset, offset+size
    if word & 0x3bc00000 == 0x29000000:
        scale = word >> 30
        if scale == 3 or (not word & 0x04000000 and scale == 1):
            return None
        size = 4 << (scale if word & 0x04000000 else scale//2)
        offset = (((word >> 15 & 127) ^ 64)-64)*size
        return offset, offset+2*size
    return None


def xbl_slot_calls(code, *, skip=0, transfer_at=None, second_at=None):
    """Follow a loaded RV32 call target, allowing two copies at cumulative gap counts."""
    if (type(skip) is not int or not 0 <= skip <= 3
            or (transfer_at is not None and
                (type(transfer_at) is not int or not 0 <= transfer_at <= skip))):
        raise ValueError('invalid XBL slot gap')
    if second_at is not None and (transfer_at is None or type(second_at) is not int
                                  or not transfer_at <= second_at <= skip):
        raise ValueError('invalid second XBL transfer')
    for pos in range(0, len(code)-3, 2):
        half = struct.unpack_from('<H', code, pos)[0]
        if half & 0xe003 == 0x4000:  # C.LW
            rd, base = 8 + ((half >> 2) & 7), 8 + ((half >> 7) & 7)
            slot = ((half >> 7) & 56) | ((half >> 4) & 4) | ((half << 1) & 64)
            call = pos + 2
        elif half & 0x707f == 0x2003:  # LW
            word = struct.unpack_from('<i', code, pos)[0]
            rd, base, slot = (word >> 7) & 31, (word >> 15) & 31, word >> 20
            call = pos + 4
        else:
            continue
        if not rd or not base:
            continue
        remaining = skip
        if transfer_at is not None:
            move = _xbl_advance(code, call, rd, transfer_at)
            copied = None if move is None else _xbl_copy(code, move, rd)
            if copied is None:
                continue
            call, rd = copied
            remaining -= transfer_at
        if second_at is not None:
            move = _xbl_advance(code, call, rd, second_at-transfer_at)
            copied = None if move is None else _xbl_copy(code, move, rd)
            if copied is None:
                continue
            call, rd = copied
            remaining = skip-second_at
        call = _xbl_advance(code, call, rd, remaining)
        if call is None or call + 2 > len(code):
            continue
        if (struct.unpack_from('<H', code, call)[0] == 0x9002 | rd << 7
                or (call + 4 <= len(code)
                    and struct.unpack_from('<I', code, call)[0] == 0xe7 | rd << 15)):
            yield pos, base, slot, rd


def xbl_address_pairs(code, *, skip=0, transfer=False, delay=0, second=None, call=False, indirect=False):
    """RV32 address materializations scanned at halfword alignment.
    Skip up to three fall-through instructions preserving the tracked base.
    Copy after delay skipped instructions and optionally again after second
    total skipped instructions. Both moves preserve the original PC.
    With call=True follow one JAL ra using an unchanged argument register.
    With indirect=True resolve an adjacent AUIPC/JALR ra at the call site.
    Yield offset, instruction widths, PC-relative flag and signed-add result.
    A matching encoding alone does not establish an instruction boundary.
    """
    if (type(call) is not bool or type(indirect) is not bool or (indirect and not call)
            or (call and transfer) or type(skip) is not int or not 0 <= skip <= 3
            or type(transfer) is not bool
            or type(delay) is not int or not 0 <= delay <= skip or (delay and not transfer)
            or (second is not None and (not transfer or type(second) is not int
                                        or not delay <= second <= skip))):
        raise ValueError('invalid XBL instruction gap')

    def immediate(half):
        return ((half >> 2) & 31) - ((half >> 12) & 1) * 32

    for offset in range(0, len(code)-3, 2):
        word = struct.unpack_from('<I', code, offset)[0]
        reg = (word >> 7) & 31
        if not reg:
            continue
        if word & 127 in (0x17, 0x37):
            high, width = word & 0xfffff000, 4
        elif word & 0xe003 == 0x6001 and reg != 2 and immediate(word):
            high, width = immediate(word) << 12, 2  # C.LUI excludes C.ADDI16SP
        else:
            continue
        nxt = _xbl_advance(code, offset + width, reg, delay if transfer else skip)
        if nxt is None:
            continue
        if call:
            if not 10 <= reg <= 17 or nxt + 4 > len(code):
                continue
            jal, = struct.unpack_from('<I', code, nxt)
            if indirect:
                base = (jal >> 7) & 31
                if jal & 127 != 0x17 or not base or base == reg or nxt + 8 > len(code):
                    continue
                branch, = struct.unpack_from('<I', code, nxt + 4)
                if branch & 0x7ffff != (base << 15) | 0xe7:
                    continue
                high_pc = nxt + (jal & 0xfffff000)
                low_pc = (branch >> 20) - ((branch >> 31) << 12)
                nxt = (high_pc + low_pc) & 0xfffffffe
            else:
                if jal & 0xfff != 0xef:  # JAL with link register x1
                    continue
                displacement = ((jal & 0xff000) | ((jal >> 9) & 0x800)
                                | ((jal >> 20) & 0x7fe)) - ((jal >> 31) << 20)
                nxt += displacement
            if not 0 <= nxt < len(code):
                continue
        gaps = () if not transfer else ((skip - delay,) if second is None
                                        else (second - delay, skip - second))
        for gap in gaps:
            moved = _xbl_copy(code, nxt, reg)
            if moved is None:
                break
            nxt, reg = moved
            nxt = _xbl_advance(code, nxt, reg, gap)
            if nxt is None:
                break
        else:
            if nxt is not None and nxt + 2 <= len(code):
                half = struct.unpack_from('<H', code, nxt)[0]
            else:
                continue
            if half & 0xe003 == 1 and (half >> 7) & 31 == reg and immediate(half):
                low, size = immediate(half), 2  # C.ADDI updates its own source
            elif half & 0x707f == 0x13 and (half >> 7) & 31 and nxt + 4 <= len(code):
                add = struct.unpack_from('<I', code, nxt)[0]
                if (add >> 15) & 31 != reg:
                    continue
                low, size = (add >> 20) - ((add >> 31) << 12), 4
            else:
                continue
            yield offset, (width, size), word & 127 == 0x17, (high + low) & 0xffffffff


def check_platform_publisher(image):
    # The embedded AArch64 ELF maps file 0xb8f70 to 0x148ab000.
    # The ADRP/ADD at 5c834/5c83c therefore addresses 0x148b010a.
    require(len(image) == 1118208 and image.startswith(b'\x7fELF\x02', 0x31f70)
            and image.startswith(b'DAL_PLATFORM_INFO\0', 0xbe07a), 'XBL platform record')
    # Outer ELF32 uses machine 1. The following ELF32 is RISC-V.
    # Neither header describes the AArch64 handoff argument.
    require(struct.unpack_from('<H4xI', image, 18) == (1, 0x22126000)
            and struct.unpack_from('<5I', image, 52) == (1, 0x74, 0x22126000, 0x22126000, 4096)
            and image.startswith(b'\x7fELF\x01', 0x1300)
            and struct.unpack_from('<H4xI', image, 0x1312) == (243, 0x20412d00)
            and struct.unpack_from('<III', image, 0x1334+5*32) == (1, 0xd00, 0x20412d00)
            and hashlib.sha256(image[0x2000:0x204c]).hexdigest() ==
            "02da36d2d2e7932b1ffc38fcd0342bf4f6c01a150fc50969c41f7d9ea5acda74", 'XBL outer layout')
    # Nested ELF32 file offsets use 0x1300 as their origin. Test only
    # explicit address domains, without assuming a runtime load bias.
    loads = [struct.unpack_from('<6I', image, 0x1334+i*32) for i in range(5, 9)]
    require(all(kind == 1 and va == pa == 0x20412000+off and size == mem
                for kind, off, va, pa, size, mem in loads)
            and [(x[1], x[4]) for x in loads] == [(0xd00, 0x24a50), (0x25750, 0x5a14),
                                                   (0x2b164, 0x1414), (0x2c578, 0x19d4)],
            'XBL executable and data ranges')
    # Zero-based triples are ambiguous. Count them separately and
    # check for aligned direct consumers in the same data segments.
    candidates = set()
    for pos in range(0x26a50, 0x2f44c-52, 4):
        slots = struct.unpack_from('<I8xI8xI', image, pos+28)
        if (all(0 < v < 0x24a50 and v % 2 == 0 for v in slots)
                and all(struct.unpack_from('<II', image, pos+4))
                and all(image[0x2000+v:0x2002+v] not in (bytes(2), b'\xff\xff') for v in slots)):
            candidates.add(pos)
        for base in (0xd00, 0x2000, 0x20412d00):
            require(not all(base <= v < base+0x24a50 and v % 2 == 0 for v in slots),
                    'review XBL callback table candidate')
    refs = {pos-0x2000+base for pos in candidates for base in (0, 0xd00, 0x20412d00)}
    require(len(candidates) == 23 and all(word not in refs for word, in
            struct.iter_unpack('<I', image[0x26a50:0x2f44c])), 'XBL relative table candidates')
    code = image[0x2000:0x26a50]
    require(not any(xbl_stack_calls(code)), 'review XBL stack handoff')
    for gap in range(4):
        for copied_at in range(gap+1):
            for second in range(copied_at, gap+1):
                require(not any(xbl_slot_calls(code, skip=gap, transfer_at=copied_at,
                                               second_at=second)), 'review XBL twice copied target')
            require(not any(xbl_slot_calls(code, skip=gap, transfer_at=copied_at)),
                    'review XBL copied indirect call')
    for gap, count in enumerate((144, 29, 20, 88)):
        calls = list(xbl_slot_calls(code, skip=gap))
        require(len(calls) == count and not any(slot in (28, 40, 52) for _, _, slot, _ in calls),
                'XBL dynamic slot calls')
    for gap, expected in enumerate((
            {(4, 4): 1059, (2, 4): 546, (4, 2): 127, (2, 2): 115},
            {(4, 4): 10, (2, 4): 4},
            {(4, 4): 7, (2, 2): 1, (2, 4): 1},
            {(4, 4): 3, (2, 4): 1})):
        counts = {}
        for off, widths, relative, value in xbl_address_pairs(code, skip=gap):
            counts[widths] = counts.get(widths, 0) + 1
            if relative:
                require((0x2000 + off + value) & 0xffffffff not in candidates,
                        'review XBL PC-relative table reference')
            else:
                require(value not in refs, 'review XBL absolute table reference')
        for indirect in (False, True):
            for off, _, relative, value in xbl_address_pairs(code, skip=gap, call=True, indirect=indirect):
                target = (0x2000 + off + value) & 0xffffffff if relative else value
                require(target not in (candidates if relative else refs),
                        'review XBL argument consumed at callee entry')
        for delay in range(gap + 1):
            require(not any(xbl_address_pairs(code, skip=gap, transfer=True, delay=delay)),
                    'review XBL copied base address pairs')
            for second in range(delay, gap + 1):
                require(not any(xbl_address_pairs(code, skip=gap, transfer=True,
                                                  delay=delay, second=second)),
                        'review XBL twice-copied base address pairs')
        require(counts == expected, 'review XBL address pairs')
    # Distinct RISC-V paths for a1 == 2 and the default handoff.
    require(hashlib.sha256(image[0x244c:0x248e]).hexdigest() ==
            'bb527ad6802b5307d29e4a4774eecf0ab1dffb2387eeb56c4fd47660e1d03a06', 'XBL argument path')
    require(hashlib.sha256(image[0x3658:0x36ae]).hexdigest() ==
            '2539fb4023cefdc9b95db3bdb9641147b17ee550080466645d317a117b841c1a', 'XBL argument path')
    # Entry check and the nested record's +28 publication and first reader.
    require(hashlib.sha256(image[0x23c2:0x242a]).hexdigest() ==
            'dc807032bfaf7e3117ccd9723d3229d85def3ac8b27a27a98f3089a876e125cf', 'XBL record handoff')
    require(hashlib.sha256(image[0x154ac:0x1555e]).hexdigest() ==
            'de5147bc69e9ecd2d8f2e6a59b968f733ac7896271513807ceb4280eb2088a71', 'XBL nested table consumers')
    require(hashlib.sha256(image[0x15422:0x154ac]).hexdigest() ==
            '28ab08a0bcabe83f7255742293c29f8267dd13541a6adec96aa51b4c3b072091', 'XBL record handoff')
    require(hashlib.sha256(image[0x24fa:0x257c]).hexdigest() ==
            '9d049bce7f2e224f6eeeb0222d2f46566c7f8511d471dd3a3a5a7e3a8c7091d8', 'XBL downstream fields')
    # e_entry maps to file 0x33f18. Both branches preserve incoming x0.
    require(struct.unpack_from('<Q', image, 0x31f70+24)[0] == 0x14825fa8
            and struct.unpack_from('<QQ', image, 0x31f70+64+2*56+8) == (0x1000, 0x14825000)
            and image[0x33f18:0x33f38] == bytes.fromhex(
                "02000014000000004101005862010058030080d2230040b9430000b90b000014"), 'XBL entry handoff')
    # File-backed copies in XBL segment 6. The live +232 source remains external.
    require(struct.unpack_from('<5Q', image, 0x31f70+64+56*6+8) ==
            (0xc9000, 0x148f0000, 0x148f0000, 0x13000, 0x13000)
            and image[0xfc840:0xfc9c8] == bytes(392)
            and image[0xfc9c8:0xfddc8] == bytes(5120), 'XBL log staging buffers')
    # 8e7ac dispatches through five byte offsets. Each provider publishes
    # 17 pointers. Resolve read and close against the executable segment.
    require(image[0xc2528:0xc252d] == bytes((0, 3, 6, 12, 10)), 'CDT type dispatch')
    for slot, (read, close) in enumerate(((0x8e960, 0x8e9d8), (0x8ef90, 0x8f04c),
                                          (0x8f3c0, 0x8f428), (0x8f96c, 0x8f974))):
        table = 0xcaf70 + (0x148e9a08 - 0x148c0000) + slot*136
        pair = struct.unpack_from('<Q8xQ', image, table+24)
        require(tuple(pc-0x14825000+0x32f70 for pc in pair) == (read, close),
                'CDT read and close providers')
        require(image.startswith(bytes.fromhex('e0031f2ac0035fd6'), close), 'CDT no-op close')
    for index, mapping in ((2, (0x1000, 0x14825000, 0x14825000, 0x86000)),
                           (4, (0x87000, 0x148ab000, 0x148ab000, 0x12000))):
        require(struct.unpack_from('<4Q', image, 0x31f70+64+56*index+8) == mapping,
                'XBL platform mapping')
    require(image.startswith(b'/soc/PlatformInfo\0PlatformInfo\0', 0xbe04b)
            and image.startswith(bytes.fromhex('05080100000000'), 0xcf6f0)
            and struct.unpack_from('<4Q', image, 0x31f70+64+56*5+8) ==
            (0x99000, 0x148c0000, 0x148c0000, 0x30000), 'XBL platform fallback')
    for pos, name in ((0xbaaad, b'apply-rsns-trim'), (0xbaabd, b'rsns-trim-value'),
                      (0xbb030, b'ext-rsns-adc-scale'), (0xbb043, b'ext-rsns-installed')):
        require(image.startswith(name+b'\0', pos), 'XBL sense consumer')
    # Platform method +104. Selector 6 returns the 200-byte charger profile.
    require(struct.unpack_from('<Q', image, 0xbe0a8+104)[0] == 0x1484ee2c
            and image.startswith(b'/soc/OEMInfo/OEMDevices\0ADC\0PMICGpio\0SOCGpio\0', 0xc3623)
            and 0x40bb0 + 4*struct.unpack_from('<H', image, 0xba9bc+6*2)[0] == 0x40c48
            and struct.unpack_from('<QQ', image, 0xcd2e8) == (0x148442bc, 0x148442c8)
            and image.startswith(b'OEMVariant\0', 0xc3693)
            and struct.unpack_from('<H', image, 0xba9bc)[0] == 0
            and image.startswith(b'ibat-via-ext-sense\0', 0xbb01d), 'XBL OEM and IBAT dispatch')
    # Task descriptors are in separate lists. Resolve the read selector
    # from the ADRP page and segment six, not the adjacent ready byte.
    require(struct.unpack_from('<QQ', image, 0xcbbe0) == (0x148262ec, 0x148ac14d)
            and image.startswith(b'sbl1_hw_platform_pre_ddr\0', 0xba0bd)
            and struct.unpack_from('<Q', image, 0xbe108)[0] == 0x1484ee24,
            'XBL early platform callback')
    offset, va, _, size = struct.unpack_from('<4Q', image, 0x31f70+64+56*6+8)
    require((offset, va, size) == (0xc9000, 0x148f0000, 0x13000)
            and image.startswith(bytes(2), 0x31f70+offset+0x148f8134-va),
            'XBL SPMI selector and ready flag')
    # 350ac visits 136-byte records. The first callback list (+56)
    # is passed to service zero, then consumed in 16-byte steps at 53834.
    for index, task, pointer in ((6, 7, 0x148c0c70), (7, 29, 0x148c0fc0), (8, 2, 0x148c0ec0)):
        require(struct.unpack_from('<II48xQ64xI', image, 0xcc1b0+136*index)
                == (31, task, pointer, 0), 'XBL task list order')
    require(image[0xbe348:0xbe351] == bytes((0, 3, 7, 10, 16, 10, 10, 10, 19)),
            'XBL media selector table')
    # 34b58 supplies 53 records to 383c8. Only the final static record
    # publishes key 23. Its absent initializer selects borrowed storage.
    services = [struct.unpack_from('<II16xQ8xQ', image, 0xcafd8+48*i) for i in range(53)]
    require(struct.unpack_from('<Q', image, 0x31f70+24)[0] == 0x14825fa8
            and struct.unpack_from('<QQQ', image, 0xcbed0) == (0x1482f044, 0x148ac545, 0)
            and image.startswith(b'sbl1_pm_aop_pre_init_wrapper\0', 0xba4b5),
            'XBL entry and task 2 final callback')
    # Request 4 reads a cached 64-bit entry. Service 34 is a separate
    # directory lookup whose slot +0x90 leads to the SPMI stage gate.
    require(struct.unpack_from('<2Q', image, 0xccce8) == (0x1483b440, 0x1483b4c8)
            and [row for row in services if row[0] == 34] == [(34, 0, 0x148c23d8, 0)]
            and struct.unpack_from('<Q', image, 0xcd348+0x90)[0] == 0x1483212c,
            'XBL request 4 and SPMI dispatch')
    require([(i, kind, table, init) for i, (key, kind, table, init) in enumerate(services)
             if key == 23] == [(52, 0, 0x148c1f80, 0)]
            and struct.unpack_from('<Q', image, 0xccef0)[0] == 0x1487ebb0
            and struct.unpack_from('<Q', image, 0xccef0+16)[0] == 0x1487ec68
            and struct.unpack_from('<Q', image, 0xccef0+56)[0] == 0x1487ed9c
            and struct.unpack_from('<Q8xQ', image, 0xccef0+72) == (0x1487e9f8, 0x1487e7d0),
            'XBL block service publication')
    require(struct.unpack_from('<Q', image, 0x104e20)[0] == 0, 'SPMI initial override')
    # 82908 follows the writable pointer at VA 148e0ac8. Both 72-byte
    # controllers have the same initial base but different channel limits.
    require(struct.unpack_from('<Q', image, 0xeba38)[0] == 0x148e0aa8
            and struct.unpack_from('<B5xQ', image, 0xeba18+18) == (2, 0x148e0a18),
            'SPMI controller directory')
    for index, limit in enumerate((896, 128)):
        record = 0xeb988 + 72*index
        base, bus, caps, start = struct.unpack_from('<Q8xB31xQ12xI', image, record)
        require((base, bus, caps, start) == (0xc400000, index, 0x148e09dc+36*index, 896*index)
                and struct.unpack_from('<H', image, 0xeb94c+36*index)[0] == limit,
                'SPMI initial channel geometry')
    # Static service records point into the writable segment. Check the
    # callback name and the slots separately from the runtime lookup.
    require(struct.unpack_from('<QQ', image, 0xcbf50) == (0x14826474, 0x148ac5b4)
            and image.startswith(b'sbl1_hw_platform_smem\0', 0xba524), 'XBL platform callback')
    for record, key, table, slot, target in (
            (0xcb698, 48, 0xcba60, 16, 0x3bcf4), (0xcb698, 48, 0xcba60, 8, 0x3bc24),
            (0xcb308, 25, 0xccfe8, 40, 0x5dd8c), (0xcb488, 33, 0xcd2e8, 8, 0x52238)):
        require(struct.unpack_from('<I20xQ', image, record) == (key, table+0x147f5090)
                and struct.unpack_from('<Q', image, table+slot)[0] == target+0x147f2090,
                'XBL service method')
    # Versioned source, allocator, then fixed payload, count and expanded pairs.
    for start, end, expected in (
            (0x4135c, 0x41390, 'ec424bb661c5bee7d3b50448b3ecf067cc6fcd535280f74fd3c33b22ff57af2d'),
            (0x41cf4, 0x41d38, '2f8325756c2f98f84a80ace520f8cb0fd8f9f103287d2c141d3e32b833c1db2d'),
            (0x422f8, 0x42338, 'bd917b18a0e0a501761432e1527cd2e5263532f1eae6b6e38ff0c509df918536'),
            (0x423f8, 0x42404, 'f4b56002feec755508d0ec855417ae0d0bb5e67bfce5498fd4ffb798f6dc8936'),
            (0x42434, 0x42440, 'e1225c4fec963df5904933ecffe124b612670e97e46c9f2dc9490ed95ce717a2'),
            (0x5dafc, 0x5db04, '91762f1cca13218a5ca7bb94c32f09bd589a2a51703bd4836c973196e2542e8e'),
            (0x5da7c, 0x5da90, '8ea9d34a1e1ad08e74b79deb10cd79564ccf8e032a8ea30c7b8857b8411d667c'),
            (0x5ce14, 0x5ce50, '133eb6801530789b6c9760740907356e55d917991ec2bb0dd6b296bca6ff5af8'),
            (0x5c7d0, 0x5c7d8, '3a583ce20eee6e5c93ff15f4026b319c0818b2a6b9615d48000969b0877d8a82'),
            (0x5cd9c, 0x5cda4, 'ce27951293b4b1a5c7af79efe764961731dbd89c77ffd6977929966714bd4879'),
            (0x94c6c, 0x94c94, 'f9a4aef46900d315119e646e66e19469085391274d831391d1e3cb0e62d9f1a8'),
            (0x5c448, 0x5c4c0, '4747a701886ca4fb6b07c74429f16f603942652971bbd6e69eaf74fb598d2fac'),
            (0x40bb0, 0x40be8, 'd953f4e7a6d3bfb14b5d0fac2a8c573a0a618dc7fc13417a8f486b4d25408153'),
            (0x414c4, 0x414cc, 'd00dcd0e7674ee8fcd2837c083cfd6ee31f77e22d996304754f005393af3d7f1'),
            (0x42bd4, 0x42bf0, '3ae093479bc8a9348b24e4152b6a512992c6091d61d35da573b4ecf812f57407'),
            (0x436fc, 0x438d4, 'a5e95e0e2b0a1273228d375edea9a96d435d63b7c40b2199070d4126249df597'),
            (0x73068, 0x73080, 'f234f2eb738ce6b67c66b5a865e2a3951871cc81c4391e1cd609007e31d2c438'),
            (0x730d0, 0x73120, '8c91b85eec7291dcaeeee566b84438cf31aff04d35f8e95a05a20db7ca04bd2f'),
            (0x3ff30, 0x3ffcc, '6fc9fffee3716c42163d5785efdc870e1d55f65401218d7ba5ae9d493a17d08b'),
            (0x4014c, 0x40160, '2f7a565261337908da833c8e2612ddf07abf3402d7db134f24b6134417eb6f84'),
            (0x816ec, 0x81708, 'da03900cd376c210a730197fa9695e652ec30c553f9ec0efaa57b5b92f7dbee3'),
            (0x825f8, 0x827a0, '553b4088ac55f0736282976b405ef60a01a0754052feaedf66d4fe6c3dda2f6e'),
            (0x8d640, 0x8d6e0, 'bc4e04027c1e4ce06ff3f94fa667b29ee46d28cffce4e20444fb0086b08465e5'),
            (0x5fb14, 0x5fcac, '2496ea84253d38c8b8973348eaaa418c6e22db7cfe766faf8df81f64ee1db8d1'),
            (0x33f18, 0x33fb8, '323374f786e65bbfe5570b7e47fee32b52bc1041c3450e0f320b7d1aa9bec142'),
            (0x34a60, 0x34ab8, 'a61a2ade46a2df045516f36ec6021d5d31a98f65c878ba16469768baae026205'),
            (0x350cc, 0x35148, '166609a464f234e64821d1b50e27cd8fd60126f150581d04991e9177ee876cfc'),
            (0x354d0, 0x354d8, 'c844d748d2c6d0cf2c1ff3e38d60bee1e1f6644b4121974c674d4d7168a9f0e1'),
            (0x34d10, 0x34d3c, 'd9b6fa3ed501c64255485bf1ec531149508f8e769a42fbe8c5918caf279ae982'),
            (0x387a0, 0x38810, '9f0087abac93cfe064028f847dc098b7f43d0e23e705095b4c3820a540d99288'),
            (0x38ef0, 0x39228, '0d143ab579cf43a76d348d99e85c66dd9e90cd807bb1e127d274805baca051d3'),
            (0x35b1c, 0x35b54, 'afa143efb781ae75a3bd6ba838369aff6bc4692d265afbc506348b70904f536c'),
            (0x4936c, 0x49390, 'e9ed64b5b1e20dda1ae7f1dcfee5ac7e854f6312137f240108535235a6ccbbb1'),
            (0x35c18, 0x35c20, '6078b20767be45133a005bed80b962ff9bd5e177fbdc50c7811c3ee4e69fa6f9'),
            (0x3874c, 0x387a0, '8c77f096cfc0ccf2690c620fa20679808fb1709af39de5c147255da63093535f'),
            (0x493b0, 0x49490, '6044ea0b65bd31a0498b0e0bc1bdd060ec6be69b8043ac957320030643d0764a'),
            (0x3cfb4, 0x3d000, '7f1182dd9266f5ca6022831659217743acce5501ab938c8db53f38741f0e478e'),
            (0x3d298, 0x3d2a0, '221ba48a1156b94e7bbe04d3f7d7b33e4f7ac0293bf0ee99bf29be6f056c960f'),
            (0x38180, 0x38204, '484dc6456d06642fd19a5552e64247fbe3ed4e0d3a78e534dc3c36044e98b385'),
            (0x38684, 0x38698, 'caeb7c1991a7d7b321bd34a3c2b4c0e64c08407f1902496742b6b4e17134dde0'),
            (0x4009c, 0x400dc, '8ebd1e10ca7ecafffa13949f6c374b306b81af692574ac6d3b69b7216d98f2af'),
            (0x40168, 0x401f4, '42629a9f16e07424a955b5993cb575194e564ca905ca903da82a94a0e8df2af5'),
            (0x81b2c, 0x81b48, '25154663f741592eee5e317c8d7e53a008879a9cd6f0cde548b69f7b67c362d2'),
            (0x81c84, 0x81d04, '6aa689aad7e7a3f228caa518194fc34c561cbd488fdb2a77a67cff1acce913d1'),
            (0x8c740, 0x8c854, 'daa0ba77965cb27a34cb2b74192e9c60f1c66ccdba9e95557c55154bf1119d0d'),
            (0x8c968, 0x8cacc, '4647130c99667645fe8e989a97dfd1705e4e0e4b4427a93356f1f051ff9f1d53'),
            (0x8d23c, 0x8d2bc, 'ed0e4e1244749cb04966c78f51b3ee1ef4dc38ea87cee57b735dc9e5df800e1d'),
            (0x8e574, 0x8e5f0, 'b2e39ac7983c7c47f5958b88c359c967e0c2b1c834abde3379eab2405bb2d344'),
            (0x8e7ac, 0x8e81c, 'b70e5d61b2686ea0bc273f3a5103e01cdb178a7dcd72a35e66fcd441326cca8f'),
            (0x8ee04, 0x8ee10, '1d8a1080d4993bc8df41ef469306da25e075e76324ad9adfd75a2562cc8f3a0d'),
            (0x8f32c, 0x8f338, 'e6664b2540f86bf84e1cd950d4f883109e3dc1b24c1a2469f1a08bfa77ff6c11'),
            (0x8f954, 0x8f9b0, '79718472108b0a9ac9ddce1c70ec5cafd8515db5b4957de83d4f7094cafed63d'),
            (0x40160, 0x40170, '9f2fe14053f1e62f5e0acfd288fd78581c26e198979fd6b2168248247b98c840'),
            (0x4083c, 0x40848, '70663c4029af796a9ad8ecaa4142674424ec76d3582f3dad2ef054b9f89d51f6'),
            (0x817c0, 0x81844, '294fd57e081f1eb82cec7c3fd1e8c645af16ef57804eb5e8640eb165b75f0a2a'),
            (0x8d970, 0x8da20, '03711e38375b5924369ca58d6d7944470ef283e08fae72e73229730cb9775f87'),
            (0x8e6b0, 0x8e76c, '57ff1999b6cbfa77b011076b41e3c5bc58b24c7168d75b324c8cddede856d54f'),
            (0xc20e4, 0xc20ec, '1dafb266f534f3d6a39bb506a233520b9bf3150f8681620db56ee3b50a826c04'),
            (0x80538, 0x8060c, 'e8e93efdf75d9b24123a93e45611856166a4637ff9914a19f989d5d3b051362a'),
            (0x81844, 0x819d0, 'd321b38d6d35254d5de9e73b8978d949900a53fccaefddda687d6140412d9d6c'),
            (0x82938, 0x82a10, '6cf095f3809f995ea6220dbead7e14a918d3194f5ee184d587cd4ca0451cb61c'),
            (0x5ff44, 0x5ffc0, 'ce28b23c2febdb735f73cc724440dcf75a5fdeff78cdfcffdaa9c2f59d69f872'),
            (0x8cbd8, 0x8cc34, 'b3612688b6c381a41e17ce6a8150f8e1c2de5777f878b56ca361887a7adfc68d'),
            (0x8d0e4, 0x8d0fc, '4f5f3dde27d8d1bee5ab2329e00b71ff1cd429b13ddc27d717e9d1f540b602dd'),
            (0x8d4a0, 0x8d558, '323ebcccd2419e63744e8833c828463b7e61cdc14d8536fb6d36fb8fedb75be0'),
            (0x8d5fc, 0x8d628, '9c5fc9ddfe1f60e3334bfcd37c33e9f9d169ecf02bd0c5c5662f38fffe34d3c5'),
            (0x8d6e0, 0x8d7a0, '617d9e0ba8a79f0e798568a57377bad83a6544f837aad9d274eb22cd5ce57fd9'),
            (0x8d858, 0x8d89c, '2af3f34ce09da63d2d2929d1accca1e23ff76f40f4d2b08daf9dfa9be19286d5'),
            (0x81738, 0x817ac, 'fdbce306d5f83ac8e6c8915a17569a9bb5085a5028af1ce33e0451ff5614a870'),
            (0x34b58, 0x34b70, '9bfad4ba24131d322b719c937e5809198713a660a5d73a8f55312893234a1bb8'),
            (0x38100, 0x3813c, '6988721e4006344bf664ff34a1a3e45a393ad0186cefe297e98b8729a1b44424'),
            (0x383c8, 0x3847c, '5792863d5de8d1e5a10eaa95fb6ad60f85e1b95bb270587057f7fc3c16dd722e'),
            (0x384b8, 0x384c8, '11e32ed3006cc21c8b6d64a0d0373e8c9ef7b554f5917b847f13385aeca23778'),
            (0x38684, 0x38698, 'caeb7c1991a7d7b321bd34a3c2b4c0e64c08407f1902496742b6b4e17134dde0'),
            (0x60860, 0x60868, '12c566753565830090afeb3b06543ca16b4553340399336d780616e5055b1d36'),
            (0x8cb20, 0x8cb40, '71786c4ca53b1ee5e0254973e81d4a11802fb9387ec0c137575a4b2865305011'),
            (0x8cd0c, 0x8cd78, '4bdd11fe0c21d8b7d37c75f76ae3121b1c0bb6634aaadabe821b9b1f11eb37a6'),
            (0x8d89c, 0x8d934, 'b50605f661e38f48f86fb8e35b5dbf4bf5413262ff96a391bff4e469779fb036'),
            (0x8d58c, 0x8d5fc, 'c5a0f9e9202d616c811c729abe79062cdfc70b18abe4d74e45437a3671a1367d'),
            (0x5cf00, 0x5cf2c, '0eb323650f39ac70c1d905027be15c597db735466bdf2deebbd2f12608d16dd7'),
            (0x80c18, 0x80fc8, '3db972848cc8be8e41adacdd752588e7682f5654a98d1e86d4f76bb40352db8a'),
            (0x81708, 0x81738, '5746d7fb39640645644f00b46f1516d3bf42e7c67b69f30f2b609076e2be8f90'),
            (0x37fe4, 0x38070, 'a3de16649fb0e0d6b16a1def8933c5cfa40cf0ef7daf60385dffdcb5c161619f'),
            (0x3824c, 0x382e4, '5552accd2c9ca13136ce76beb8d85fda8baf76b029e0fe6f8138e9f25bbcfefb'),
            (0x3847c, 0x384b8, '197b8a8f2023b82090a61e2f418c836745ec756d2a639b6d532cdb2699c2cef3'),
            (0x38598, 0x385f4, '0b6011676be67a40ae9495e5e39f1804feede7f797eade1ce4b307d8300735d8'),
            (0x5ff08, 0x5ff44, '72fc0c0023392a47d0952c08bab7d5fbf0c7683999740083b10acc5de0659764'),
            (0x802c0, 0x80388, '62b0ec41c84f4e930bf694f0239d5e16d52a3b4633b5e6c1a224973abf942618'),
            (0x80a38, 0x80bb8, 'ebac77502a6ceffc420ba55012edcc9397b69bfcefb3f61dd00ee4cbb3b2d1b3'),
            (0x82908, 0x82938, '4887b3dc32ca257048bc54a17165388032c2d61616e049293b80aae4048a7ca8'),
            (0x350ac, 0x35158, '821120ac1ddcd407ce7a6a113fbba1320ee61e5363700fbde3c79263b08164eb'),
            (0x354c8, 0x354dc, 'ddfc46a68148212505d04563bc29cddf0a7f189edcb65c0832ac50a77b5979da'),
            (0x534d4, 0x5353c, '8cc709247ff65bfa3272f3211070a79bf5954456e6aa4c003c69277c5cfe4a34'),
            (0x53800, 0x53880, '2f0dbfbb5d269a9788a7dcf4a32f64463698fe297ddbbb4c60d2fedc0f04136d'),
            (0x393dc, 0x3944c, 'c8470e331ac7a3200b73485093cf0eb331db46ef60c4baa7540f60f01acda490'),
            (0x39560, 0x39574, '83c8fd4aae67685393e1e92e085f610856179b7238865522aeeac42f2e907e0d'),
            (0x5fa20, 0x5fa8c, '2fbf5514696e0845b4376c99a9e4ba5d4f4c457ff49ede964bbcb7f2d992220d'),
            (0x5fd0c, 0x5fe58, '717f109367636762860c77c0f9b5c1b8fce2f5d42566afbb9890288391e1f9b5'),
            (0x5ffc0, 0x60084, '0d8e7a46c39a6430d14da1a031a18b06b19e42c6759c8126944ec3742706833f'),
            (0x60664, 0x60704, 'afa71ac5a34ee395ef4dea786837a7d4c5b5cdfc13e01b4675a37b7506f49c05'),
            (0x73240, 0x732b8, '2e9de87f0b80197365ab433c1af6178c925452aea71ac030ce91a73678fe31ba'),
            (0x73368, 0x73378, '39036ad82564b5bcf022c213acd2451eaaf045b4e9024ed0a169dcf01e7be1fb'),
            (0x3425c, 0x343e4, 'ce1cc8be0cf05911ea3344c9319f4d49e347f61d59fc6d83df57fe0dbad93cf3'),
            (0x3be4c, 0x3bfe4, 'cedcabee415262eed38a4b56170a6b2232f7a1c6e50941fe56f3050f814e27f4'),
            (0x3c144, 0x3c31c, '44f8a5d785e634837445d9a960dcb4fc6119ad9d9b056d68ec03665ef3d0910f'),
            (0x5c57c, 0x5c600, '488c569e4b0a36c2e765359f31d6ffeb5b1824089109d3b26ce1f21374dedd0e'),
            (0x5cd94, 0x5cd9c, 'e58eb2090084cb3b1a9176e09acbc602b73f72d10e9c2e32833a53278b1d0072'),
            (0x343e4, 0x344b8, 'e52165166366039cabde2b3d025b9785823cd6e8a5ef7d107d52555bb6b387b3'),
            (0x35574, 0x35610, '2f379cd8389e871e3a3f4210f1b4346b7d78ef70d4806c1a6ebb81ecd8e159b0'),
            (0x38100, 0x3813c, '6988721e4006344bf664ff34a1a3e45a393ad0186cefe297e98b8729a1b44424'),
            (0x3bb64, 0x3bbdc, '79e58dfa5290aa5dfe7951d467470fd328647008ff8440540be1acd8504ea3de'),
            (0x3bc24, 0x3bd24, '52b8559c2b546f3e50c4f1ee64a28b7a56e2ea363f3084f5a353683a26cc2030'),
            (0x5cc04, 0x5cc10, '60a7ee80af0cdd6800251829b2d883366a0f001f1d6fdd0a52c2f1db0116b06d'),
            (0x52238, 0x52244, 'c47b4ec49a537160230fb7a7d9c607fe0d37d7eea2d9ff383f1da2325e1187c7'),
            (0x7301c, 0x73120, '2da45519377ad12e898b777410bb137031304dbc21ac611dea052e7e58780c3b'),
            (0x731b4, 0x73220, '495547575fe8ab2a47036423dfa1b06fba5a380603bb54c9ba061c9c34f81edf'),
            (0x7331c, 0x73368, '5c28083ec8b3b43449b599a35046b567558e3b3055466872a476b2c1fae5a28c'),
            (0x801ac, 0x801c4, '7dbc653409904539aab6645504cf2733ae687b2cf20c8f89267dddb99117374f'),
            (0x80824, 0x808e4, '0615a390e5315a0b679450e0286ea7a263723897d89570c030a6657907c938ed'),
            (0x73198, 0x731b4, '40e3ac45935a97d3826683c276127972fb010cb3cef1481aad40fcf20b831217'),
            (0x94c54, 0x94c5c, 'fc7e563d707011fc98dbdf8438a1874ffdde7884496fcd231404114ca9366757'),
            (0x5cc1c, 0x5cc94, 'ed3b9981dcf976af2c7d89a79cc9885a76960ef19670d59268a19fcb9332048a'),
            (0x9438c, 0x944f8, '0573e13cc1413cbfb90d29a3c4e77bdd2148d49015b326326f808e0a13556f22'),
            (0x94598, 0x94654, 'b11984d089127f69c759865447569a17020e4aa6c2382cea5dc6e1fdda6e3e87'),
            (0x948a0, 0x948f4, '00987d457e782962c1fa67da7e4f4ce73868bbf3d0a13f0b1668458074cb0397'),
            (0x94a90, 0x94ab8, '89293daca360cfee6d679e379f8eee5e19927421472db47e9e670c2861369467'),
            (0x94c34, 0x94c54, 'f563372687c6a0370283644158180c425528003373c1d0dfa55ae3f62189db7f'),
            (0x94c94, 0x94c9c, '14531775bd779282c7de27cf745a06739db9a48c36d9a9e57be302716d7de814'),
            (0x40b84, 0x40bb0, 'c213742b4475525c8d4f03812e473161af3cc65c1be69de9f41092a8b3cc5bff'),
            (0x40c48, 0x40c8c, '39814e9062391f91006b7f4c6923d0d94c8cbd7e312f14797ddb7d1f34f859f4'),
            (0x417e0, 0x417fc, '7ad67f629d7377db4a652714729af7758aa569a4c9bf29c4ee6cfbd4569468e6'),
            (0x41cd8, 0x41cf4, '51cb0764b05438933643a0c930eb0795027559cc74887dec9b7853556ab604ad'),
            (0x41d90, 0x41d9c, 'e7bdc2ff167478a5ee0e0693e199ce7d27898e7a992b020ec2628257bd78ba64'),
            (0x42338, 0x42374, '5439235e19f0ceee6a67be8130bf1a05f6f4d29b6f7290b4e88681e0a5b4db2e'),
            (0x426f0, 0x4275c, 'e145050924d2dd1423dc6d5060a0474d5cff0882e245041d14ab71245b95ba28'),
            (0x435b4, 0x435bc, '1438c84c2595e57d2db75f87fb9cafa38f074dd3da86770d319c90bdcc83b11d'),
            (0x73120, 0x73198, '96efd41dcbd7671cf4647c88adc3547f6d188ce0d4024a4366b305bbc6873e30'),
            (0x5c600, 0x5c7d0, 'ac6d940fac3f7c06048f13a1d3c72732331fc7fff5f8ceea53a5bd973631c491'),
            (0x5c7f8, 0x5c88c, '0e2d17b6e413d39e66b610f4593df7fbfa3d582cfa6ae61d61f4c57763f02b14'),
            (0x5cc04, 0x5cc10, '60a7ee80af0cdd6800251829b2d883366a0f001f1d6fdd0a52c2f1db0116b06d'),
            (0x5dfd8, 0x5e09c, '041c8d699a6e380e0e95b20859460d0d134ef13e8aa2f1b22bfbb83498f97264'),
    ):
        require(hashlib.sha256(image[start:end]).hexdigest() == expected, 'XBL platform publication')


def adsp_platform(container):
    """Read only reviewed FDT properties in the pinned ADSP configuration container."""
    require(hashlib.sha256(container).hexdigest() ==
            '507d06b89f7ab47ca7bb3d69a229c9326fcba8f0af8834922af6d4c68740b623'
            and container[:4] == b'CFGL' and struct.unpack_from('<I', container, 8)[0] == 0x11c,
            'ADSP DT container')
    tree = container[0x11c:0x11c+48706]
    require(struct.unpack_from('>4I', tree) == (0xd00dfeed, 48706, 0x38, 0x975c), 'ADSP DT header')

    def field(offset, key, size):
        tag, length, name = struct.unpack_from('>III', tree, offset-12)
        require((tag, length) == (3, size) and tree.startswith(key+b'\0', 0x975c+name),
                'ADSP DT property ' + key.decode())
        return tree[offset:offset+size]

    require(field(0x651c, b'port-idx', 4) == bytes(range(4)) and
            all(field(offset, name, 4) == bytes((1, 0, 0, 0)) for offset, name in (
                (0x652c, b'en-pd'), (0x653c, b'en-pan'), (0x654c, b'en-dp'))), 'LPM port selection')
    # Separate sink, source and liquid detection policies, all in mA.
    for offset, key, value in ((0x65cc, b'snk-max-current-ma', 5000),
                               (0x660c, b'src-max-current-ma', 1000),
                               (0x6838, b'mitigation-current-ma', 500)):
        require(field(offset, key, 4) == struct.pack('>I', value), 'USB policy current')
    # Option zero retains the register-derived step if this profile loads.
    require(field(0x60e8, b'fcc-step-size', 1) == bytes(1), 'review ADSP FCC step override')
    # These are AICL, timing and voltage settings. None provides a shunt calibration.
    require(field(0x5bd8, b'dam-aicl-cfg', 1) == b'\x01' and
            field(0x691c, b'vbus-rampdown-wait-ms', 16) == struct.pack('>4I', 20, 0, 0, 0) and
            field(0x6938, b'vbus-default-mv', 16) == struct.pack('>4I', 5100, 0, 0, 0),
            'USB PD input configuration')
    return dict(model=field(0x4c, b'model', 15).rstrip(b'\0').decode(),
                platform_id=field(0x5fe8, b'plat-id', 1)[0],
                ovp_fet_cfg=field(0x6128, b'ovp-fet-cfg', 1)[0],
                trace_resis_setting=int.from_bytes(field(0x6158, b'trace-resis-setting', 4), 'big'),
                live_selection_verified=False)


def check_gauge_literals(part):
    """Check each segment independently. Computed addresses remain unresolved."""
    for address in (0x6032b8b8, 0x6032b8bc, 0x60055350):
        require(struct.pack('<I', address) not in part, 'Gauge callback literal references')


def check_startup_segment(header):
    require(len(header) >= 52 + 19*32, 'short ADSP program headers')
    base, _, filesz, memsz = struct.unpack_from('<4I', header, 52 + 18*32 + 8)
    require((base, filesz, memsz) == (0x602ee000, 0xa908, 0x110000)
            and all(base + filesz <= addr <= base + memsz - 4
                    for addr in (0x60324688, 0x60324698, 0x6032b2f4, 0x6032b2f8)),
            'ADSP startup storage')


def check_timer_dispatch(server, traps, kernel_table):
    """Resolve byte selectors after the high-byte check in b9+14d74."""
    require(len(server) >= 0x25be48 and server.startswith(b'/dev/timers\0', 0x25be3c),
            'timer service name')
    for method, target in ((266, 0x6cf0), (272, 0x14dfc), (283, 0x6d44), (295, 0x14ef4)):
        slot = 0x25bca4 + (method & 255)*4
        require(struct.unpack_from('<I', server, slot)[0] == 0xf0104000+target, 'timer dispatch slot')
    require(len(kernel_table) >= 0x5078 and len(traps) >= 0x200e8
            and struct.unpack_from('<I', kernel_table, 0x5060+5*4)[0] == 0xfe532058
            and struct.unpack_from('<I', traps, 0x200c8+7*4)[0] == 0xfe525088,
            'close or IRQ operation table')
    for offset in (0x1fa20, 0x1fc20, 0x1fe20):
        require(struct.unpack_from('<I', traps, offset+31*4)[0] == 0xfe532009,
                'GLINK close trap vector')


def check_type26(record):
    """71340 walks pairs until a zero low word. 71350 then checks the
    following low word for a second, unadjusted list.
    """
    require(len(record) == 600 and struct.unpack_from('<HH', record) == (596, 26),
            'configuration type 26 header')
    words = struct.unpack_from('<149I', record, 4)
    require(all(words[0:144:2]) and words[144] == words[146] == 0,
            'configuration type 26 terminators')


def check_config_aliases(directory, config):
    """7e258 uses a 16-bit word index for selectors above each group's
    direct range. Compare the three cached targets with heap words 20-22.
    """
    require(len(directory) >= 0x2604 and len(config) >= 0x25f7c, 'short selector tables')
    first, _, third = struct.unpack_from('<III', directory, 0x25f8)
    require((first, third) == (0xf0101000, 0xf03d8f60), 'configuration groups')
    for selector, expected in ((52, 0x6f1), (74, 0x78f), (83, 0x16c)):
        if selector < 76:
            table, base, position = directory, first, 4*selector
        else:
            table, base, position = config, third, third-0xf03b3000+4*(selector-77)
        index, = struct.unpack_from('<H', table, position)
        require(index == expected and not first+80 <= base+index*4 < first+92,
                f'review cached configuration selector {selector}')


def charger_process(directory, config):
    """Follow b9's static selectors 79 and 84 through b10 -> b8 -> b10."""
    require(len(directory) >= 0x2604 and len(config) >= 0x26b3c, 'short process tables')
    root, = struct.unpack_from('<I', config, 0x231c8)
    require(root == 0xf01035f8, 'process directory pointer')
    table, = struct.unpack_from('<I', directory, root - 0xf0101000 + 2*4)
    require(table == 0xf03d8f60, 'process group pointer')
    base = table - 0xf03b3000
    count, = struct.unpack_from('<I', config, base + (79-77)*4)
    offset, = struct.unpack_from('<H', config, base + (84-77)*4)
    pos = base + offset*4
    require(count == 3 and pos == 0x269c0, 'process descriptor selector')
    name, entry, maps, copies = struct.unpack_from('<36sI12xII', config, pos)
    require(name.rstrip(b'\0') == b'charger_process' and entry == 0x60000000
            and (maps, copies) == (15, 5), 'charger process header')
    start = pos + 60
    rows = tuple(struct.unpack_from('<4I', config, start + i*16) for i in range(maps))
    require(rows[0][:3] == (entry >> 12, 0x1400, 0x100)
            and all(a[0]+a[2] == b[0] and a[1]+a[2] == b[1] for a, b in zip(rows, rows[1:]))
            and all(size and not flags & 0x100 for _, _, size, flags in rows)
            and start + maps*16 == 0x26aec, 'charger mapping descriptors')
    return dict(name=name.rstrip(b'\0'), entry=entry, descriptor_words=tuple(r[3] for r in rows),
                copies=copies, runtime_verified=False)


def check_startup_ranges(part):
    """Bound the observed descriptors only. Loader zeroing is not inferred."""
    require(len(part) >= 0x26b3c, 'short startup descriptors')
    ranges = tuple(struct.unpack_from('<II', part, offset)
                   for offset in range(0x26af0, 0x26b31, 16))
    require(ranges == ((0x602ee000, 12), (0x602ee00c, 12), (0x602ee020, 0x190),
                       (0x602ef000, 0x9908), (0x603fe000, 0x110)), 'startup descriptors')


def check_startup_extenders(index, part):
    # Known aligned high bits for 0x60324680. Include packet parse-bit variants.
    expected = {0x6984: '08308028', 0x69dc: '00410078', 0xe920: '00410078',
                0xe938: '052a8068', 0xe98c: '00c10078', 0xf464: '02438049',
                0xf4b4: '02d6919b', 0xf4dc: '1cd2a048', 0xf4ec: '20d2a048'}
    hits = {}
    for bits in range(4):
        key = struct.pack('<I', 0x0603091a | bits << 14)
        pos = part.find(key)
        while pos >= 0:
            if pos % 4 == 0:
                hits[pos] = part[pos:pos+8].hex()
            pos = part.find(key, pos+1)
    require(hits == ({pos: '1a490306' + tail for pos, tail in expected.items()} if index == 17 else {}),
            'SPMI startup extended operands')


def check_gauge_extenders(index, part):
    """Pinned aligned Hexagon extender forms only. Other address computations are unresolved."""
    # High parts for the slot pair and external deinit. Check the following
    # instruction as well, distinguishing address construction from a load.
    for prefix, expected in (
            ('e24a0306', {0x2b518: '02c70078', 0x2b528: '82c70078',
                          0x2b7d0: '02c70078', 0x2b7e0: '82c70078',
                          0x2ba48: '02c70078', 0x2ba58: '82c70078',
                          0x2bc7c: '02c78049', 0x2bc90: '02c78049'}),
            ('4d550006', {0x2b7e8: '10c0423c'})):
        key = bytes.fromhex(prefix)
        hits = {}
        offset = part.find(key)
        while offset >= 0:
            if offset % 4 == 0:
                hits[offset] = part[offset+4:offset+8].hex()
            offset = part.find(key, offset+1)
        require(hits == (expected if index == 17 else {}), 'Gauge extended operands')


def usb_alias_words():
    """Aligned addresses for the two table copies and all eleven runtime records."""
    words = set()
    for base in (0x602f53e0, 0xe0f53588):
        words.update(base + 24*i + field for i in range(25) for field in (0, 4, 8))
    for base in (0x602f5c20, 0xe0f53dc8):
        words.update(base + 124*i + field for i in range(5) for field in (0, 28, 88))
    words.update(0x603d6cb8 + 12*i + field for i in range(11) for field in (0, 4, 8))
    return frozenset(words)


USB_ALIAS_WORDS = usb_alias_words()
# A Hexagon extender supplies the high 26 bits. An aligned hit can also
# belong to unrelated data or a neighboring object in the same 64-byte range.
USB_ALIAS_PREFIXES = frozenset(0x4000 | ((v >> 6) & 0x3fff) | ((v >> 20) << 16)
                               for v in USB_ALIAS_WORDS)


def check_usb_aliases(index, part):
    hits = {}
    for (word,) in struct.iter_unpack('<I', memoryview(part)[:len(part) & ~3]):
        if word in USB_ALIAS_WORDS:
            raise ValueError('unexpected USB pointer literal')
        if word in USB_ALIAS_PREFIXES:
            hits[word] = hits.get(word, 0) + 1
    expected = {0x60375b2: 116, 0x60375b3: 2, 0x6027d4f: 2, 0x6027d58: 2,
                0x6027d70: 2, 0x6027d72: 1, 0x6027d74: 1, 0x6027d76: 1, 0x6027d78: 1}
    require(hits == (expected if index == 17 else {}), 'USB alias extender set')


# The peripheral table contains one distinct teardown slot per row.
PERIPHERAL_TEARDOWN = (
    0x600ddeb0, 0x600dd020, 0x600e9dd0, 0x60101820, 0x600e21e0,
    0x600e5600, 0x600df130, 0x600ee6b0, 0x600eed30, 0x600f3110,
    0x600f4cc0, 0x600f54b0, 0x600f6ce0, 0x600f7830, 0x600f7d40,
    0x600f8610, 0x600fc600, 0x600ff630, 0x600fd6f0, 0x60103300,
    0x601036a0, 0x601089e0, 0x60105e90, 0x60106780, 0x60107df0,
)
TEARDOWN_PATTERN = re.compile(b'|'.join(re.escape(struct.pack('<I', x)) for x in PERIPHERAL_TEARDOWN))


def check_teardown_slots(index, part):
    start = {6: 0x6590, 18: 0x73e8}.get(index)
    expected = [] if start is None else [(start+24*i, address)
                                         for i, address in enumerate(PERIPHERAL_TEARDOWN)]
    require([(m.start(), int.from_bytes(m.group(), 'little')) for m in TEARDOWN_PATTERN.finditer(part)]
            == expected, 'peripheral teardown references')


def check_usb_references(index, part):
    """Exact little-endian literals and selected aligned Hexagon extender forms."""
    delta = {6: -0xe58, 18: 0}.get(index)
    for address, offsets in (
            (0x600e9a00, (0x7414,)), (0x600e9dd0, (0x7418,)),
            (0x600e5eb0, (0x7c3c, 0x7cb8)), (0x600e7750, (0x7d34, 0x7db0, 0x7e2c)),
            (0x600e6b50, (0x7c78, 0x7cf4)), (0x600e86f0, (0x7d70, 0x7dec, 0x7e68))):
        literal = struct.pack('<I', address)
        expected = () if delta is None else tuple(offset + delta for offset in offsets)
        require(part.count(literal) == len(expected) and
                all(part.startswith(literal, off) for off in expected), 'USB method references')
    # A prefix identifies a 64-byte range, not a unique address or a call.
    check_usb_aliases(index, part)
    for prefix, count in (('7a790006', 0), ('dd790006', 0), ('777a0006', 0)):
        key = bytes.fromhex(prefix)
        pos = part.find(key)
        hits = 0
        while pos >= 0:
            hits += pos % 4 == 0
            pos = part.find(key, pos+1)
        require(hits == (count if index == 17 else 0), 'USB extended operands')


def check_remote_dispatch(segment):
    """Bounded b17 checks for direct branches and USB table loads."""
    wrappers = (0xc85b0, 0xc8800, 0xc8a20, 0xc8c50, 0xc8e60, 0xc9070, 0xc92a0, 0xc94b0,
                0xc96e0, 0xc98f0, 0xc9b00, 0xc9d10, 0xc9f20, 0xca160, 0xca390)
    targets = {addr: [] for addr in (*wrappers, 0x1ed730, 0x1ed6c0, 0x1ed650, 0xbdb20,
                                     0xbaf10, 0xbf410, 0xbd8e0, 0xbda80, 0x1ef2c0, 0x6a5f0, 0x6a750,
                                     0x172830, 0x173170, 0x187b18, 0x187d00, 0x129630, 0xc0460, 0x159e50, 0xc0fa0, 0xdbcb0, 0xb67c0, 0x113df0,
                                     0x122200, 0x122260, 0x122580)}
    # Multiword packets with a leading direct call or tail jump. These
    # encodings are candidates only. The reviewed packet ranges are pinned below.
    waits = {addr: [] for addr in (0x8d98, 0x8df8, 0x17f654, 0x24f2c)}
    require(segment.startswith(b'pt_overcurrent\0', 0x2cc32c)
            and struct.unpack_from('<2I', segment, 0x1f0a40) == (0x06017d26, 0x3c42df90)
            and struct.unpack_from('<2I', segment, 0x1f4a60) == (0x0602730c, 0x3c42c02c),
            'passthrough overcurrent method +252 and diagnostic')
    scan_edges = []
    for index, (word,) in enumerate(struct.iter_unpack('<I', segment)):
        kind = word & 0xfe00c001
        if kind not in (0x5a00c000, 0x5a004000, 0x58004000, 0x5800c000):
            continue
        # Signed 22-bit displacement in words, split around the packet bits.
        raw = ((word >> 16 & 511) << 13) | (word >> 1 & 8191)
        target = 4 * (index + (raw ^ 0x200000) - 0x200000)
        if target in (0x25fec, 0x2b030, 0xc0fa0, 0xdc2e0):
            scan_edges.append((4 * index, target))
        if kind == 0x5800c000:
            continue
        if kind != 0x5a00c000:
            if target in waits:
                waits[target].append((4 * index, kind == 0x58004000))
        elif target in targets:
            targets[target].append(4 * index)
    require(scan_edges == [(0x26004, 0x2b030), (0x2b0fc, 0xc0fa0), (0xc1128, 0xdc2e0),
                           (0x24e9fc, 0x25fec)], 'PMIC rescan direct transfer candidates')
    require(struct.unpack_from('<2I', segment, 0xbbe68) == (0xbffeef82, 0x3c42c000)
            and struct.unpack_from('<4I', segment, 0x1ff698) ==
            (0xbffeffc2, 0x00004008, 0x3c22c000, 0x5800c066),
            'property 24 output initialization and error 512')
    require(targets[0xc0460] == [0x4a6fc, 0x159e84] and targets[0x159e50] == [0x1599e8],
            'PMIC scan copy consumers')
    require([targets[x] for x in (0xc0fa0, 0xdbcb0, 0xb67c0, 0x113df0, 0x122200, 0x122260, 0x122580)]
            == [[0x2b0fc], [0xc1550], [0xb27bc], [0x113330], [0x1133a0], [0x12222c], [0x122450]],
            'PMIC registration or LPM thread calls')
    require(waits == {0x8d98: [(0x8e04, False)],
                      0x8df8: [(0xede4, False), (0x24f2c, True),
                               (0x17f660, False), (0x190c10, False)],
                      0x17f654: [(0x17f544, False)], 0x24f2c: [(0x193390, False)]},
            'thread wait calls and tail jump')
    require(targets[0x1ed730] == [0x1a1a04, 0x1a1f24, 0x1a33fc, 0x1a48b4, 0x1b1f64, 0x1b514c,
                                 0x1b552c, 0x1b8148, 0x1b9e6c, 0x1c3370, 0x1c5ce4, 0x1c889c]
            and targets[0x1ed6c0] == [0x1a48f8, 0x1b818c]
            and targets[0x1ed650] == [0x1a4b18, 0x1b5554, 0x1b8434], 'AICL direct calls')
    require(len(targets[0xbdb20]) == 46 and targets[0xbdb20][18:22] ==
            [0xbc288, 0xbc398, 0xbc4ac, 0xbc5a8], 'GLINK shared reply sends')

    require([len(targets[w]) for w in wrappers] == [5, 5, 2, 2, 3, 2, 2, 16, 3, 1, 5, 1, 1, 2, 4],
            'USB wrapper direct calls')
    require(targets[0xbaf10] == [0xbaeb4] and targets[0xbf410] == [0xbd5f4]
            and targets[0xbd8e0] == [0xbd828] and targets[0xbda80] == [0xbd9c0],
            'GLINK queue and worker entry points')
    require(targets[0x1ef2c0] == [0x3623c, 0x5580c], 'AICL object cleanup')
    require(targets[0x6a5f0] == [0x554a4] and targets[0x6a750] == [0x6a5fc],
            'shared lock teardown callers')
    # The OR 0x50 reader is a candidate only until its base is resolved.
    # All five bound tables reference the same method at byte offset 72.
    branches = {32: 0xe5480, 41: 0xe549c, 46: 0xe5480, 50: 0xe54b8,
                71: 0xe54d4, 76: 0xe54f0, 89: 0xe54f0}
    require(struct.unpack_from('<58I', segment, 0x29456c) ==
            tuple(0x60000000 + branches.get(model, 0xe550c) for model in range(32, 90)),
            'PMIC registration jump table including unsupported models')
    for start, end, digest in (
            (0x209f0, 0x20a48, '3c7592f176a4a0fa5132ff97ab69f1c0e436cd1976693fe051383f8b96b07522'),
            (0x209c0, 0x209f0, 'd995cd804875db331e260c977b79ab9b69033e454d8ac2bdc8b46a4bab874d00'),
            (0x21428, 0x21510, '53bb1022be13aee5a4267022f3da08e0232c9d29a15db37b8221f4941d6b0822'),
            (0xc1558, 0xc168c, '99f58010f3dd4ea309bf5297c3891d4e17a80549c0c6e7e609b1ae6182a65582'),
            (0xdbf90, 0xdc230, 'a71e71052e618e7607f3b84408a176a1b4b0fc8b9d081b73eab716917e0faecf'),
            (0x2b3cc, 0x2b3e0, 'ba6cf264e67cb003f98917c97b458227384574ca6dcdfd225563fcb465bf7937'),
            (0x25fec, 0x26034, '7e5aeaba9890d2faf93f1896646b6bb3f567348118b53e41bf99ad613cba650b'),
            (0x2b030, 0x2b094, '7a9ea4760c7264adea4297c56584d608ceb25ed08e5851fcc22a99422e8f4aff'),
            (0xe56d8, 0xe5700, 'fa51b51f014290d6108b6d7e828e4b5f91da4990668f09739fc4dae6f6ccb287'),
            (0x24ea20, 0x24ea98, '2d1b2b7b90b3f2276b995250acdb179aa87546bc5314732ce40dd82530274c3c'),
            (0xb92c, 0xb9f0, 'c7ffd56299dacbbec945ba81493ccce07181b14a5bfe36df36b70e428adba528'),
            (0xbb38, 0xbbb8, 'c77037cc4bd8e90c40fd9da2c573f0c3299e51a68bc3b42f0b183bb48c78714c'),
            (0x8130, 0x8134, 'cb6cb7025cb1d8d91d66a4d2b43c70b397af95ec3cd60b6d09d370ccb368fcc5'),
            (0x16cc, 0x1738, '7c70a054e39ab958de46735a0dda1c2cd7900640ecc1434cf2a986c3b2f7d235'),
            (0x22a54, 0x22b3c, 'c5c6ee287b34fd94802b37e4ad7682f4e9c43496881fe4fd873a01a5f36fb7d1'),
            (0x17e8b4, 0x17e914, '739704fb0f1507c24ca7c2a00fd84d66ea29628c15c44f5c5405dff32e74e0b5'),
            (0x22780, 0x22940, '0e306fa3a990c28fdbef7cdbd34a4c09284bb46e11786deeb021225fc55093d3'),
            (0x23d84, 0x23ddc, '3d79fd270e0109681ec154fade685ec5103e692bf0e23b7b662df27100c5e29d'),
            (0x20944, 0x209c0, '70590057a5bf8e1e393891bb71403e3d215323793c661eec831dde94c3dabb07'),
            (0xe2300, 0xe23c0, '4026906f75deaa024356e9e7a10118f605b13386a7e471c0723ed9cfa822902f'),
            (0xe2a90, 0xe2ba0, 'f346d1b93abd76a3b35910a70cc24e6fc4bfc2f31ab575e164e75cd26ecb2dbb'),
            (0xe52b0, 0xe52e4, '7adabcc9d9347cc8dedd5fc52e07a6712a0354aaef1453a00bc4ddb0bd30ee2a'),
            (0xe538c, 0xe55f4, '2ae95e690b80c40c48e27f84afd35dfacfd22198862376b016f45e96e38f92b9'),
            (0xe5600, 0xe5714, 'e326eb732dc38fa96c0628f136022f4f5563f8a111f8787b34e58635731e34af')):
        require(hashlib.sha256(segment[start:end]).hexdigest() == digest,
                'PMIC bus registration, dispatch and removal')
    require(targets[0x129630] == [0x125760, 0x1426d8], 'TCPCI 133 request producers')
    require(targets[0x172830] == [0x1592bc] and targets[0x173170] == [0x176a3c]
            and struct.unpack_from('<I', segment, 0x2b1610+4*(133-25))[0] == 0x601740f8,
            'TCPCI byte 133 dispatch')
    require(targets[0x187b18] == [0xba6a4, 0xbd7a8] and targets[0x187d00] == [0xba7f0, 0xbd9d0],
            'GLINK channel close and listener removal')
    # Exact indexed pointer/length loads and stores, excluding register aliases.
    for pc in (0xbe17c, 0xbe194, 0xbf49c, 0xbf4b0):
        require(segment.count(segment[pc:pc+8]) == 1, 'GLINK queue entry accesses')
    require(segment.count(bytes.fromhex('397b030680c28049')) == 17,
            'fourth saved AICL pointer loads into r0')
    # Each call immediately follows an extended absolute load into r0.
    loads = [segment[pc-8:pc] for pc in targets[0x1ed730]]
    require(loads == [bytes.fromhex('2a7b030600c38049')]*4 + [bytes.fromhex('347b030600c68049')]
            + [bytes.fromhex('367b030680c78049')]*3
            + [bytes.fromhex(x) for x in ('397b030680c28049', '3d7b030680c68049',
                                          '3f7b030680c68049', '427b030600c08049')],
            'AICL trigger object cells')

    # Match the absolute word-store encoding for each cached pointer,
    # ignoring the source register. This does not cover computed stores.
    stores = (0x1a16f0, 0x1b18e4, 0x1b44c0, 0x1b9640, 0x1c2b4c, 0x1c54e0, 0x1c8368)
    for pc in stores:
        prefix = segment[pc:pc+5]
        hits = [m.start() for m in re.finditer(re.escape(prefix), segment)
                if m.start() % 4 == 0 and m.start()+8 <= len(segment)
                and struct.unpack_from('<I', segment, m.start()+4)[0] & 0xffffe000 == 0x4880c000]
        require(hits == [pc], 'AICL absolute object cache stores')

    # Six neighboring cleanup sites materialize a pointer cell, then
    # clear one word through r2. Compare effective addresses, not pages.
    for pc, cell, gap in ((0x1a2d64, 1614727832, 12), (0x1b389c, 1614728496, 8),
                          (0x1b76dc, 1614728636, 4), (0x1c45bc, 1614729076, 8),
                          (0x1c737c, 1614729204, 4), (0x1ca11c, 1614729344, 12)):
        prefix, low, clear = struct.unpack_from('<III', segment, pc)
        address = ((prefix & 0xfff0000) << 4 | (prefix & 0x3fff) << 6 | (low >> 5 & 63))
        require(prefix & 0xf000c000 == 0x4000 and low & 0xfffff81f == 0x7800c002
                and address == cell-gap and clear == 0x3c42c000, 'AICL adjacent word clear')

    # r2 = memw(r2 + 0x603d6cbc). Each wrapper loads the table three times.
    loads = [m.start() for m in re.finditer(bytes.fromhex('b275030682c78291'), segment)]
    slots = (0, 16, 36, 40, 44, 48, 76, 80, 88, 92, 100, 104, 108, 112, 116)
    require(len(loads) == 3 * len(slots), 'USB runtime table reads')
    for index, slot in enumerate(slots):
        first, check, use = loads[3*index:3*index+3]
        require(check-first == 28 and use-check == 32, 'USB table reload spacing')
        reg = segment[use+8] & 31
        require(reg in (2, 3, 4) and struct.unpack_from('<I', segment, use+8)[0] ==
                0x9182c000 | (slot << 3) | reg and
                struct.unpack_from('<I', segment, use+8+4*reg)[0] == 0x50a0c000 | (reg << 16),
                'USB method and indirect call')


def diagnostic_rings(directory):
    """Follow group zero selectors used by b9+81f40 before any runtime changes."""
    require(len(directory) >= 0x2604 and struct.unpack_from('<I', directory, 0x25f8)[0] == 0xf0101000,
            'ring selector group')
    descriptors, count, channels, active, base = struct.unpack_from('<5I', directory, 9*4)
    require((descriptors, count, channels, active, base) ==
            (0xf04b1b70, 3, 0xf04b1c00, 8, 0xf04b1dc0), 'diagnostic table bases')
    offset, entries = struct.unpack_from('<HH', directory, 58*4)
    require(entries == count and offset == 0x705, 'ring size selector')
    sizes = struct.unpack_from('<3I', directory, offset*4)
    require(sizes == (1024, 1024, 8192), 'diagnostic ring sizes')
    return tuple((base + sum(sizes[:i]), size) for i, size in enumerate(sizes))


def check_root_mappings(header, directory, record, count):
    """Compare the root region list to ELF physical addresses using b1 as a candidate base."""
    require(len(header) == 1876 and 0 <= record and count == 46
            and record+60+count*16 <= len(directory), 'invalid root map data')
    base, = struct.unpack_from('<I', header, 52+32+12)
    require(base == 0x9df00000, 'root relocation base')
    regions = tuple(struct.iter_unpack('<4I', directory[record+60:record+60+count*16]))
    # Check every page, including the b10 zero-fill tail. Reject an alias
    # even if its physical destination happens to match.
    for index in (7, 9, 10):
        va, pa, _, size = struct.unpack_from('<4I', header, 52+index*32+8)
        require(0 < size <= 0x1000000 and (va | pa) & 4095 == 0, 'invalid root segment')
        for offset in range(0, size, 4096):
            page = (va+offset) >> 12
            matches = [(physical+page-start, flags) for start, physical, pages, flags in regions
                       if start <= page < start+pages]
            require(len(matches) == 1, 'ambiguous or missing root mapping')
            relative, flags = matches[0]
            require(flags & 0x200 and base + (relative << 12) == pa+offset,
                    'inconsistent root relocation')


def root_directory_record(data):
    """Follow b1+4970's group 4 for keys 247, 264 and 266 in the pinned b2."""
    require(len(data) >= 0x201cc, 'short root directory')
    base = 0xfe106000
    groups, = struct.unpack_from('<I', data, 0x1e638)
    require(groups == base + 0x201b8, 'directory group pointer')
    table, = struct.unpack_from('<I', data, groups-base+4*4)
    require(table == base+0x20, 'root group base')
    offset = table-base
    count, = struct.unpack_from('<I', data, offset+4*(247-246))
    def span(key):
        index, words = struct.unpack_from('<HH', data, offset+4*(key-246))
        start = offset+4*index
        require(index and words and start+4*words <= len(data), 'directory span')
        return start, start+4*words
    mappings, limit = span(264)
    record, end = span(266)
    require((mappings, limit, record, end, count) == (0x4578, 0x45d0, 0x45dc, 0x50cc, 1)
            and data[limit-8:limit] == bytes(8), 'root record layout')
    kind, entry = struct.unpack_from('<II', data, record+32)
    regions, = struct.unpack_from('<I', data, record+56)
    require(data.startswith(b'root_process\0', record) and kind == 0 and entry == 0xf0100008
            and regions == 46 and record+60+16*regions <= end, 'root launch record')
    require(not any(data[0x1f1a0:0x1f9a0]), 'review static TLB snapshot')
    return record, entry, regions


def root_clear_target(header, directory, startup):
    """Decode only the pinned b7 extended relative call packet, without executing it."""
    require(len(header) == 1876 and len(startup) == 240 and len(directory) >= 0x4604,
            'short root startup metadata')
    bases = []
    for index, expected in ((7, (0xf0100000, 0x9e400000)), (9, (0xf0104000, 0x9e404000))):
        base, physical = struct.unpack_from('<II', header, 52+index*32+8)
        require((base, physical) == expected, 'root segment bases')
        bases.append(base)
    data = struct.unpack_from('<4I', header, 52+10*32+8)
    require(data == (0xf03b3000, 0x9e6b3000, 0x5a844, 0xaeb000)
            and data[0]+data[2] <= 0xf040d880 < 0xf0e9d400 <= data[0]+data[3],
            'root clear outside b10 zero-fill tail')
    entry, = struct.unpack_from('<I', directory, 0x4600)
    require(directory.startswith(b'root_process\0', 0x45dc) and entry == bases[0]+8
            and startup[0xec:] == directory[0x4600:0x4604], 'root process entry')
    prefix, call, reload = struct.unpack_from('<III', startup, 0x60)
    require((prefix, call & ~0x7e, reload) == (0x6008, 0x5a004000, 0x91ddc000),
            'root clear call packet')
    displacement = ((prefix & 0x3fff) << 6) | ((call >> 1) & 63)
    target = bases[0] + 0x60 + displacement
    require(target == bases[1]+0x7c274, 'root clear target')
    return target


def trace_symbol_index(image, name):
    """Walk the pinned ELF32 DT_HASH bucket and compare full string names."""
    base = 0x1e9004
    buckets, count = struct.unpack_from('<II', image, base)
    require(buckets == count == 1706 and base+8+4*(buckets+count) == 0x1ec55c,
            'trace symbol table bounds')
    value = 0
    for byte in name:
        value = (value << 4) + byte
        high = value & 0xf0000000
        value = (value ^ (high >> 24)) & ~high
    slot = value % buckets
    seen = set()
    while True:
        index = struct.unpack_from('<I', image, base+8+slot*4)[0]
        require(0 < index < count and index not in seen, 'trace symbol missing or cyclic')
        seen.add(index)
        entry = 0x1ec55c + index*16
        offset = struct.unpack_from('<I', image, entry)[0]
        require(offset < 0x5756, 'trace symbol name outside string table')
        if offset+len(name) < 0x5756 and image.startswith(name+b'\0', 0x1f2ffc+offset):
            return entry
        slot = buckets+index


def check_gpio_directory_name(code, data):
    """Resolve the initial +4, +8, +12 configuration chain used at 10ea38."""
    require(len(data) >= 0x4a9bc, 'short GPIO config')
    count, _, config = struct.unpack_from('<III', data, 0x4a9b0)
    require(count == 210 and config == 0xf03fd91c, 'GPIO directory config')
    name = struct.unpack_from('<I', data, config-0xf03b3000+12)[0]
    require(name == 0xf0365058 and code.startswith(b'GPIOINTADSP\0', name-0xf0104000),
            'GPIO directory name')


def check_spmi_profile(segment, tables):
    """Resolve the static DAL record, independently of a live device lookup."""
    require(len(segment) >= 0x2572ac and len(tables) >= 0x14ec, 'short SPMI profile')
    props, pointers = struct.unpack_from('<II', segment, 0x256b78)
    offset, = struct.unpack_from('<I', segment, 0x2572a8)
    require((props, pointers, offset) == (0x60256c78, 0x60256b88, 0x46c), 'SPMI property bases')
    directory = props-0x60000000
    names, = struct.unpack_from('<I', segment, directory+4)
    owner, value, devices, index, end = struct.unpack_from('<5I', segment, directory+offset)
    require((names, owner, value, devices, index, end) ==
            (0x38, 0x02800189, 3, 0x1280018f, 23, 0xff00ff00)
            and segment.startswith(b'owner\0', directory+names+(owner & 0xffff))
            and segment.startswith(b'spmi_devices\0', directory+names+(devices & 0xffff)),
            'SPMI property values')
    kind, ptr = struct.unpack_from('<II', segment, pointers-0x60000000+index*8)
    require((kind, ptr) == (4, 0x602ef4dc)
            and struct.unpack_from('<4I', tables, ptr-0x602ee000) == (3, 0, 2, 0x602ef480)
            and all(struct.unpack_from('<I', tables, 0x1480+40*i)[0] == 0xb000000 for i in range(2)),
            'SPMI initial controllers')
    for i, (descriptor, first, count) in enumerate(((0x602ef450, 0, 896), (0x602ef46c, 896, 128))):
        record = 0x1480+40*i
        require(struct.unpack_from('<I4xI', tables, record+20) == (descriptor, first)
                and struct.unpack_from('<H', tables, descriptor-0x602ee000)[0] == count,
                'SPMI primary channel window')


def check_mask_dispatch(parts, vectors):
    """Only vector zero routes trap 111, selector two to the mask writer."""
    require(all(struct.unpack_from('<I', parts[2], v-0xfe106000+66*4)[0] == 0xfe004d01
                for v in vectors), 'trap 66 lock wait')
    methods = struct.unpack_from('<81I', parts[9], 0x22c0b8)
    require([i+3 for i, target in enumerate(methods) if target == 0xf0112008] == [10],
            'diagnostic slot acquisition route')
    require(tuple(struct.unpack_from('<I', parts[2], vector-0xfe106000+111*4)[0]
                  for vector in vectors) == (0xfe1030c8, 0xfe0013bc, 0xfe0013bc)
            and struct.unpack_from('<I', parts[2], 0x20060+2*4)[0] == 0xfe52bfa0
            and struct.unpack_from('<I', parts[2], 0x20060+6*4)[0] == 0xfe52c05c,
            'GLINK mask trap dispatch')
    for segment, start, end, digest in (
            (3, 0x905c, 0x9080, 'ecfae5e62e346aff2f6ce20e29728f8b8ffe74fb5b4613966c13771734d2b51a'),
            (3, 0x52cc, 0x5340, '08f42a2675440e96e09fa157c21691b79d8193d34c632a2538fa62243d73ddc4'),
            (3, 0x8ea0, 0x8eb0, '47c66ddf577bef3e79609924ad3cfa7f51f918cf822a920d50e821cc4b97b61e'),
            (9, 0x86548, 0x86554, '85a1eb2c78831c45c8e603433062bb727c79d3aa151e90706e227eceda77c3a5'),
            (9, 0xb603c, 0xb6044, 'abd25ecbad716192f2b4d55ceae64114b04e633e62e9cca90e5ccc6aa2d16db9'),
            (9, 0xb6120, 0xb6128, '80a9690c867ed18abff815c8be30c65db8314fbbdca2b80220e33fd2acaf5d57'),
            (3, 0x5308, 0x533c, 'e8f22886c70f7bd3ee37f01d2a140ca7ed0b14c2de3e793137832d5e276b91dd'),
            (3, 0x9244, 0x9274, '76cd1ca86fb698a5e57f8ba4a131b5e33c8bedfd46443f18f029b6bfc4949fc9'),
            (4, 0x4e6c, 0x4f24, 'b95a159eb275226b7d9f06369458c8fe5a99efceaa89ab61edd6b3f3e44c8a35'),
            (17, 0xdcc24, 0xdcc38, '59176325c75a6715b1c138c712b2bea6cba578a4c6efd6d14727647cafec8a9d'),
            (17, 0xdc88c, 0xdc8a0, '37ad1fc67b0e5f13712c0a987235a1c18f84c7654966b5813abff37b626f945a'),
            (3, 0x8e14, 0x8e30, '1cf027368cb6f62a51898a7ad0cdae411d9190c8d180ce10f51e9e68b984fd85'),
            (3, 0x91c4, 0x91ec, '6daeb1cedebf7ce72a08586b4ced39e1f947b3a0e94de5bb67fc3950cc06c63b'),
            (3, 0x91f8, 0x9244, '500d42bab0b6aadff7553df24f1ad14a5c0867159432b85912260fc3b87d206d'),
            (3, 0x9274, 0x92b8, '4579a9834c675888495436567054c68179c774ad493c18ee6651365ee7a60da0'),
            (3, 0x33d0, 0x3400, '99c30d7555a4b135dd08c8329b36b59a47a58fdce05f3adb1765fe2886f47266'),
            (4, 0x4f30, 0x5004, 'ebbea9210bfe41a6986f31ead00b65ec77746b1bb00ec7a98cf5f6fd20a055c3'),
            (4, 0x16bc, 0x1784, '648b81682df51e33487e5faec194dc1e5d0fbb6d6ca277a993d7b4f7baeac5b6'),
            (17, 0x174e40, 0x174e9c, '59a7363d091f931d0a205b6ccd231214561aadbaa3211689df05f963225bc1dc'),
            (17, 0x173030, 0x17308c, '50080ebac721e6bb22b2527e3cef71b65b575d2fa0cc99566ff95e73dd34d311'),
            (17, 0xb89b0, 0xb89e0, '36c44f0bc58641f7ee50843f256a8f7e943c5c0ab3202cedef2c3febb569b86e'),
            (17, 0x318c, 0x31a8, '28501812e6b7dee56863dec041a769e8eff173c6fd5ff471b7639388e9dceded'),
            (17, 0x163d0c, 0x163d60, '1d55ebbdfc33296c2f811893500aa216835bc031b074bc1fcf8260aa5f2b7042'),
            (17, 0x164694, 0x1646c0, '35f6d3685ef02ddde812d49745d7817b3223edc02c4ff5245b07764f9d7118de'),
            (17, 0x1648ec, 0x164900, 'c0457386532475f0db1cab759049299e9b98b84ca40a3463b9364f4c7dc32e4e'),
            (17, 0xc42b8, 0xc4310, '077fc22c3c1b0c2f16d92cd724b13fd28c69a774dfaaee0c1b5e7bb4848bf392'),
            (17, 0xc53b8, 0xc5420, '56a7920aeb94cf01eb652f1cf0f6827fcddbddd02ea71255fe0e6e7781b8f306'),
            (4, 0x4dc8, 0x4de0, '7768383650523dfa5c10b316d162924cea2f999bf68b73417599a392a23d0b30'),
            (4, 0x4e50, 0x4e64, '6ec333b7018c2dca3c4a0441fff99833b8912f2597a7a2e4369ffb99d7eb8107'),
            (4, 0x50e0, 0x513c, '343054cccf26e539441ecb5ed24417f084fea98345cc3523772bc830a6402119'),
            (3, 0x1ac0, 0x1ad8, '4fde02344ad7c9fcde0d79ef3e0cb62c229c199e18eb66d6bb340c0f93d52322'),
            (3, 0x91e4, 0x91f8, '656bea02147ad0c3d4216fe16367621f7f4a7eeb1b7acd4a167d1be38fd97672'),
            (17, 0x15ad50, 0x15ae5c, '8ff2c5b8f785d94caef33840e5d34f6c7a7b4ca337f6f867dcb9f3d69034d6fc'),
            (17, 0xdc408, 0xdc4bc, '3663d27e0f41462f05762fc3fde82dc935b81bdf1e53d185f234e1120e4f83db'),
            (17, 0xdca60, 0xdcb20, 'f652f18cb3be80461b75b88ad01120c9b0944966b1771354ff74d2ae03934211'),
            (3, 0x5220, 0x529c, '15d37fa4377def4e698e7009c479a213c838021aeeb4f8c9ddf40bddedc5dbb9'),
            (4, 0x3b0, 0x3c0, '9412bfd547f1bd28aee09043361267686f1c9fd47d311b0b2f72a6141b41cfc0'),
            (4, 0x18c4, 0x18fc, '2f3b42f3155348ec3412e3949a7f0ca1b42b0f12bb8385eb70581f89703ed289'),
            (9, 0xec944, 0xec968, 'b2fe198aa8413eed145d3fdc09941610a0edd57e5a50ed920e89c41c3b9a976a'),
            (9, 0xecb68, 0xecb94, '74a822e3378a4a2e2cbcbda2d2310259dfbaafe71da28e0df5961f446e60086c'),
            (9, 0xecce0, 0xecd08, 'c407a7b8e124a10bd3a4aa6c6bc4234c1facb7fff8fdf1fb5da5a0fc5ca2b9ab'),
            (9, 0xed050, 0xed06c, '5f4b0f86bbfa1440d989f280790fa165eda1312abc1df498d9b891b01bd613cf'),
            (9, 0xed2ec, 0xed304, '4433ce4059aaea1df83bf829b21035aa59652d1a98d149c9ea868b42b279c168'),
            (9, 0xed61c, 0xed630, '9cef1107a5efe6ae992472e271b33fa72a7f61c338181d7df8f0ad1aa5d9d151'),
            (4, 0x4e60, 0x4f28, 'efe4339a4ce1076596ce98c70a951188951f93b722d1616303bdb722f815c792'),
            (4, 0x33b0, 0x347c, 'dab9f402ad1b36574a4d0c47e1bc4d47f0e0ca51dcdc5942d4d68cd4e72b030a'),
            (4, 0x1420, 0x1424, '7fd02d8ea42519fc421672bef6f06969234eb320e888db5c685e134979422a96'),
            (15, 0x5a24, 0x5a88, 'be20b6b5664335d418eea296db04b7adf883c50a47e3736cebef9902034835e0'),
            (4, 0x4d00, 0x4e08, '7d60955bc26bb6ec9e42d5ec6cd34fa11a9ea36e6b720a7384611991195ee576'),
            (4, 0x1864, 0x18c4, 'a415fface215a7e4019a40609d7447b44c14cac702085455333782e411ebfcea'),
            (9, 0xdf5c, 0xdfac, 'bd6670c7b7f1171302bd8ce2985b76e16b36c7208a099b69b5e09d652cebbc6e'),
            (9, 0xe008, 0xe050, '5961305adfc5029c3c37b3a487b918e738f7ef5cc3631fddb5d11f1b419ae8a1'),
            (4, 0x45ec, 0x461c, 'eb26de40935bc6d4b430b0621ccc7f2d59c8613c8be8f37686968ea7f644bb2e'),
            (9, 0xef70, 0xefb8, 'f9a9cfe961d1e83886e34464112c87b989e6e6c766d643cae82d6c4eb384ce97'),
            (9, 0xe0f0, 0xe110, '65f30880a4d60c3855eafd10611589185345666b5eeda018182560dc0817ad4b'),
            (4, 0x17b0, 0x17fc, '07d9baa7843bfd74ac0823631af848d9558eb9180f630e5dbcb217b364f63c04'),
            (15, 0x4ed8, 0x502c, '7cb815591fe4bc4b074b4bda4c71ee77adbb36da8a56d3b7c57fe0847145e55f'),
            (9, 0xb6f58, 0xb6f68, '92b1c278730954dd1d340446423dc68420395930af686efec04098f2bea10e6e'),
            (1, 0x30c8, 0x30dc, 'd51a530b0d1792c3036287c580b7a3988f31d19702154715d1c28dffc2087696'),
            (1, 0xa10, 0xa64, '91fce6456a4bfd66471b48b43e6d604aae4643b3d603239d8936a56dee9339b6'),
            (9, 0x86528, 0x86548, 'e5b5fbce537cb070a6323d8ce3d3317f85a0bd94b209524022407d4a7677f511'),
            (9, 0xb6c80, 0xb6e70, 'e5d9816608c71b58f83f5486f94b397e67f0881ff11f47eed86dcce708423a2d'),
            (9, 0xb6e70, 0xb6f58, 'c9f97b505c484c73c6f190a803f0165192b338041c9ff11ef7ecc5571ce5d99d'),
    ):
        require(hashlib.sha256(parts[segment][start:end]).hexdigest() == digest,
                'mask dispatch, reference release or short chunk branch')


def remote_current(image):
    """Inspect pinned FAT16 files without mounting or executing firmware."""
    def word(offset):
        return struct.unpack_from('<H', image, offset)[0]

    require(len(image) == 316043264 and image[54:62] == b'FAT16   '
            and (word(11), image[13], word(14), image[16], word(17), word(22)) ==
            (4096, 4, 1, 2, 512, 11), 'ADSP volume layout')
    def read_entry(entry, name, cluster, size):
        lfn = image[entry-32:entry]
        label = lfn[1:11]+lfn[14:26]+lfn[28:32]
        require(lfn[0] == 0x41 and lfn[11] == 15 and label.startswith((name+'\0').encode('utf-16le'))
                and bool(image[entry+11] & 16) == (name == 'image')
                and struct.unpack_from('<HI', image, entry+26) == (cluster, size), 'ADSP directory')
        end = cluster+(size+16383)//16384
        start = 0x1b000+(cluster-2)*16384
        require(cluster >= 2 and start+size <= len(image), 'ADSP file range')
        for i in range(cluster, end):
            require(word(4096+2*i) == word(12*4096+2*i) == (i+1 if i+1 < end else 65535),
                    'ADSP cluster chain')
        return image[start:start+size]

    read_entry(0x17020, 'image', 2, 0)
    header = read_entry(0x1d7a0, 'adsp.b00', 3632, 1876)
    platform = read_entry(0x1e5e0, 'adsp_dtb.b01', 6307, 56884)
    # The second DSP also looks up the record and copies from +32 and +56.
    cdsp_header = read_entry(0x1e6a0, 'cdsp.b00', 6313, 564)
    cdsp = read_entry(0x1e7e0, 'cdsp.b05', 6331, 2217220)
    require(struct.unpack_from('<III', cdsp_header, 52+5*32+8)[::2] == (0xf0000000, len(cdsp))
            and cdsp.startswith(b'DAL_PLATFORM_INFO\0', 0x1eb520)
            and hashlib.sha256(cdsp[0xed444:0xed4bc]).hexdigest() ==
            '39826abe36e1ebc29cf5c94abbaca421637ef73ec395a06fbd8cd4615083d97c',
            'CDSP platform reader')
    del cdsp
    require(hashlib.sha256(header).hexdigest() == 'ad68869d134c39e25ee0293ea15ad3c9b7ce05523fce23741c1dce595f28238c',
            'ADSP program headers')
    # The two memory-only segments have no FAT entry. Hash in program header order.
    digest = hashlib.sha256()
    entry = 0x1d7a0
    retained = {}
    for index in range(57):
        size = struct.unpack_from('<I', header, 52+index*32+16)[0]
        if not size:
            require(index in (24, 55), 'ADSP empty segment')
            continue
        cluster = {0: 3632, 17: 3989, 18: 4177}.get(index, word(entry+26))
        part = read_entry(entry, f'adsp.b{index:02d}', cluster, size)
        if index == 7:
            record, _, count = root_directory_record(retained[2])
            check_root_mappings(header, retained[2], record, count)
            root_clear_target(header, retained[2], part)
        digest.update(part)
        check_gauge_literals(part)
        check_gauge_extenders(index, part)
        check_startup_extenders(index, part)
        check_feedback_references(index, part)
        check_feedback_offsets(struct.unpack_from('<I', header, 52+index*32+8)[0], part)
        check_usb_references(index, part)
        check_teardown_slots(index, part)
        if index == 20:
            require(struct.unpack_from('<I', header, 52+20*32+8)[0] == 0x603ff000
                    and part.startswith(b'sw_8550b.c:Info: update_fcc_scaling: override step size', 0x60e68),
                    'review device 7 FCC scaling label')
        if index in (1, 2, 3, 4, 5, 6, 8, 9, 10, 14, 15, 17, 18):
            retained[index] = part
        entry += 64
    require(entry == 0x1e560 and digest.hexdigest() ==
            '394cb146aa7daa5a1bab6f6263b60d627034a937545a61ab4b06a5df8d0d3b75', 'ADSP file segments')
    segment, tables = retained[17], retained[18]
    require(struct.unpack_from('<6I', segment, 0x25baa0) ==
            tuple(0x60000000+x for x in (0x1c8c, 0x726c, 0x1c9c, 0x7278, 0x1cc8, 0x1cac)),
            'method 295 client dispatch')
    require(all(struct.pack('<I', 0x60302938) not in part for part in (segment, tables)),
            'review FCC copy address literals')
    # Neither the TLS key nor the startup flag has a file-backed initial value.
    check_startup_segment(header)
    require(struct.unpack_from('<I', header, 52+18*32)[0] == 1 and
            struct.unpack_from('<II', header, 52+18*32+24) == (0x8000006, 0x1000),
            'ADSP writable load segment')
    check_startup_ranges(retained[10])
    require(struct.unpack_from('<II', retained[9], 0x22c7f0) == (200, 0xf0181a1c),
            'review method 200 process initializer')
    require(struct.unpack_from('<I', retained[10], 0x23238)[0] == 0xffffffff,
            'review cache adjacent to exhaustion hook')
    # Four modes land in b3. Verify file-backed instructions, not just a VA.
    require(struct.unpack_from('<4I', header, 52+3*32+8) ==
            (0xfe523000, 0x9e323000, 0x158a8, 0x16000), 'resume b3 mapping')
    # b3+131dc starts at field +8. The fifth descriptor has no mapped length.
    mappings = struct.iter_unpack('<5I', retained[2][0x1f0d8:0x1f0d8+5*20])
    require(tuple(mappings) == (
        (0x30008, 0x100000, 0xfe010ef0, 1, 0),
        (0x10010, 0x10000, 0xfe1246c8, 0, 0),
        (0x1000c, 0x3000, 0xfe1246cc, 0, 0),
        (0x30028, 0x10000, 0xfe007088, 0, 0),
        (0x1005c, 0, 0xfe12957c, 0, 0)), 'interrupt base mapping descriptors')
    require(struct.unpack_from('<4I', tables, 0x9308) ==
            (0x60190338, 0x6019033c, 0x60190340, 0x60190344)
            and struct.unpack_from('<4I', tables, 0x9318) ==
            (0x60008134, 0x60190574, 0x6000846c, 0x60190578),
            'static and allocated synchronization tables')
    require(struct.unpack_from('<6I', retained[2], 0x1e168) ==
            (0xfe527e00, 0xfe1029c0, 0xfe102720, 0xfe5252d0, 0xfe5280dc, 0xfe5234f4),
            'review resume selector targets')
    # These single-packet forward calls save all 256 entries. A snapshot
    # does not prove a read following the separate restore of slot 255.
    for target, sites in ((0x1a48, (0x1770, 0x17c8)), (0x26d0, (0x211c, 0x22d0, 0x23cc, 0x24ec))):
        for pc in sites:
            require(struct.unpack_from('<I', retained[1], pc)[0] == 0x5a00c000 | ((target-pc) >> 1),
                    'review TLB snapshot caller')
    require(struct.unpack_from('<I', retained[10], 0x2323c)[0] == 0xf0181688
            and retained[9].startswith(b'QDI handle table exhausted -- all %d handles in use\n\0',
                                       0x22c2d8), 'review default QDI exhaustion hook')
    # Also inventory Hexagon immext upper bits, including packet parse variants.
    # Register-relative and multi-instruction address construction remain open.
    for address in (0xf0180274, 0xf01802f4):
        high = (address >> 20) << 16 | ((address >> 6) & 0x3fff)
        for bits in range(4):
            prefix = struct.pack('<I', high | bits << 14)
            require(all(prefix not in part for part in retained.values()),
                    'review QDI clear and rebuild extended addresses')
    require(retained[9].startswith(b'PROCESS_KILL: asid %d client handle 0x%x exitcode 0x%x ', 0x22b446)
            and retained[9].startswith(b'PROCESS_EXIT: client handle 0x%x exitcode 0x%x ', 0x22b47f),
            'review process method argument identity')
    # Literal addresses only. A computed warm entry remains possible.
    require(all(struct.pack('<I', address) not in part for part in retained.values()
                for address in (0xf0180274, 0xf01802f4)), 'review QDI restart entry references')
    # Count little-endian literals in the retained segments only. Computed
    # destinations and relocation offsets are outside this inventory.
    for address, expected in ((0xf03d61c8, {}), (0xf01035f8, {10: 1}), (0xf03d8f60, {8: 1})):
        needle = struct.pack('<I', address)
        require({i: part.count(needle) for i, part in retained.items() if needle in part} == expected,
                'review process directory aliases')
    require(struct.unpack_from('<4I', retained[9], 0x22b4c0) ==
            (39, 0xf0132544, 40, 0xf0132544), 'review exit notification method routes')
    rings = diagnostic_rings(retained[8])
    require(all(start >= 0xf03b3000 + len(retained[10]) and start + size <= 0xf04b45c0
                for start, size in rings), 'review ring placement relative to process directory')
    for index, mapping in ((1, (0xfe100000, 0x9df00000, 0x5228, 0x6000)),
                           (2, (0xfe106000, 0x9df06000, 0x201cc, 0x41d000))):
        require(struct.unpack_from('<4I', header, 52+index*32+8) == mapping,
                'review selector or resume flag ELF mapping')
    # Follow the initial directory in b2, not the runtime pointer at +0x1e660.
    groups, = struct.unpack_from('<I', retained[2], 0x1e638)
    require(groups == 0xfe1261b8, 'GLINK initial group root')
    table, = struct.unpack_from('<I', retained[2], groups - 0xfe106000)
    require(table == 0xfe124700 and
            tuple(struct.unpack_from('<I', retained[2], table - 0xfe106000 + key*4)[0]
                  for key in (170, 183, 184, 185, 190)) ==
            (0xfe37bd40, 0x80000, 0, 0x100000, 0xfe47bd40), 'GLINK copy defaults')
    require(tuple(struct.unpack_from('<I', retained[2], table-0xfe106000+key*4)[0]
                  for key in (158, 164, 169, 177, 179, 180)) ==
            (0, 0xfe17bd40, 0, 0x40000, 0x200000, 0x200000)
            and struct.unpack_from('<I', retained[2], 0x1f02c)[0] == 0xffffffff,
            'selector 6 initial configuration')
    # The packet at b1+4104 stores query 119's previous result.
    require(struct.unpack_from('<I', retained[2], 0x201b8)[0] == 0xfe124700
            and struct.unpack_from('<I', retained[2], 0x1e700+119*4)[0] == 8,
            'review initial last process slot')
    # b10 at f03b3000, b8 at f0101000. Follow group zero in the
    # initial image only. A runtime relocation requires another observation.
    require(struct.unpack_from('<I', retained[10], 0x231c8)[0] == 0xf01035f8
            and struct.unpack_from('<I', retained[8], 0x25f8)[0] == 0xf0101000
            and struct.unpack_from('<I', retained[8], 40*4)[0] == 8,
            'review initial method registration configuration')
    require(struct.unpack_from('<II', retained[9], 0x22c338) == (3, 0xf0181270),
            'review local method 3 registration')
    process = charger_process(retained[8], retained[10])
    check_config_aliases(retained[8], retained[10])
    check_type26(retained[10][0x26510:0x26768])
    require(retained[9].startswith(b'Waiting for profiling ISR (Pend: %d) (En: %d) (VID: %d)\0'
                                  b'Profile ISR complete\0', 0x24cf0f)
            and retained[9].startswith(b'SystemTimer\0WakeUpTimer\0', 0x21af40),
            'profiling IRQ or SMB timer labels')
    require(struct.unpack_from('<I', retained[18], 1613714216-0x602ee000)[0] == 0x6028404e
            and retained[17].startswith(b'/sw/core/pmic/battman/platform_cfg\0', 0x28404e),
            'FCC platform path table')
    # Trap 30 slots for commit, remove and query, in that order.
    require(all(struct.unpack_from('<I', retained[2], base+30*4)[0] == 0xfe537595
                for base in (0x1fa20, 0x1fc20, 0x1fe20))
            and struct.unpack_from('<3I', retained[1], 0x51bc) ==
            (0xfe5375e4, 0xfe53765c, 0xfe537684), 'mapping trap dispatch')
    # Trap 31 operation 0, timer notification type 1 and the SPMI DAL name.
    require(struct.unpack_from('<I', retained[1], 0x5060)[0] == 0xfe532028
            and struct.unpack_from('<I', retained[9], 0x25b6dc)[0] == 0xf011635c
            and struct.unpack_from('<I', retained[18], 1613713812-0x602ee000)[0] == 0x6025653b
            and retained[9].startswith(b'timer_irq_%d\0ISR registration failed!\0', 0x25b73c)
            and retained[17].startswith(b'DALDEVICEID_SPMI_DEVICE\0', 0x25653b),
            'endpoint, expiry and bus dispatch')
    check_timer_dispatch(retained[9], retained[2], retained[1])
    require(process['entry'] == struct.unpack_from('<I', header, 52+17*32+8)[0],
            'charger entry does not match b17')
    require(struct.unpack_from('<II', retained[9], 0x22c330) == (2, 0xf0181270)
            and struct.unpack_from('<II', retained[9], 0x22b4b0) == (46, 0xf017b6e0),
            'QDI named open and allocator request registrations')
    require(struct.unpack_from('<II', retained[1], 0x4e0c + 3*4) ==
            (0xfe523000 + 0x69ac, 0xfe523000 + 0x69e0), 'trap 28 operation 4/5 handlers')
    # Only full little-endian literals. Extender pairs and runtime aliases are separate.
    for address in (0x60324688, 0x60324698):
        require(all(struct.pack('<I', address) not in part for part in retained.values()),
                'review SPMI lock or startup flag literal')
    check_remote_dispatch(segment)
    require(tuple(tables[0x73ec+24*i:0x73f7+24*i] for i in range(5)) == (
                bytes((32, 41, 50, 47, 74, 71, 68, 60, 46, 76, 89)),
                bytes((38, 31)) + bytes(9),
                bytes((32, 41, 50, 71, 68, 60, 46, 76, 89, 0, 0)),
                bytes((32, 41, 50, 71, 89)) + bytes(6),
                bytes((32, 41, 50, 71, 68, 60, 46, 76, 89, 0, 0))),
            'PMIC models preceding row 5')
    require(struct.unpack_from('<3I', tables, 0x7458) == (5, 0x600e52b0, 0x600e5600)
            and tables[0x7464:0x746f] == bytes((32, 41, 50, 71, 68, 60, 46, 76, 89, 0, 0))
            and struct.unpack_from('<2I', segment, 0x25afd8+8) == (0x60020944, 0x600209f0)
            and struct.unpack_from('<2I', segment, 0x25afd8+36) == (0x60020ac0, 0x60020bac),
            'PMIC peripheral row 5 and local SPMI read/write methods')
    require(all(struct.unpack_from('<I32xI32xI', tables, 0x7938+148*i) ==
                (0x600e2300, 0x600e2a90, 0x600e3270)
                for i in range(5)), 'PMIC slots 0, 36 and 72')
    require([struct.unpack_from('<I', tables, 0x7698+112*i+80)[0] for i in range(6)] ==
            [0, 0, 0, 0x600e1250, 0x600e1ae0, 0x600e1c60], 'TCPCI OCP method slots')
    require(struct.unpack_from('<5I', tables, 0x582c) == (1, 0x700, 0, 0x2500, 4)
            and struct.unpack_from('<I', tables, 0x7658)[0] == 0x600dd9e0
            and struct.unpack_from('<I', tables, 0x7668)[0] == 0x600dd9e0,
            'mode 1 cleanup descriptor and both method slots')
    require(hashlib.sha256(tables).hexdigest() == 'ab87923dde73a4dd4be5d4149d297098f4894f3067afd8b73b48ecd300fb3f37',
            'ADSP header and tables')
    for index, base, part in [(1, 0xfe100000, retained[1]), (2, 0xfe106000, retained[2]),
                              (3, 0xfe523000, retained[3]),
                              (4, 0xfe000000, retained[4]), (5, 0xfe007000, retained[5]),
                              (6, 0xe0f4d000, retained[6]), (8, 0xf0101000, retained[8]),
                              (9, 0xf0104000, retained[9]), (10, 0xf03b3000, retained[10]),
                              (14, 0xf0002000, retained[14]), (15, 0xf003c888, retained[15]),
                              (17, 0x60000000, segment), (18, 0x602ee000, tables)]:
        require(struct.unpack_from('<I4xI4xI', header, 52+index*32) == (1, base, len(part)),
                'ADSP load segment')
    # PMIC peripheral 7 is a charger initializer for each eligible scan index.
    require(struct.unpack_from('<3I', tables, 0x7488) == (7, 0x600ee140, 0x600ee6b0)
            and tables[0x7494:0x749f] == bytes((32, 41, 50, 71, 68, 60, 46, 76, 89, 0, 0))
            and tuple(struct.unpack_from('<I', tables, off+52)[0]
                      for off in (0x7e90, 0x7ef8, 0x7f60, 0x7fc8, 0x8030)) ==
            (0x600eb090,)*2 + (0x600ec240,)*3, 'charger initializer and enable getters')
    routes = {32: 0xee3d0, 41: 0xee310, 46: 0xee5a0, 50: 0xee41c,
              71: 0xee468, 76: 0xee4b4, 89: 0xee548}
    require(struct.unpack_from('<58I', segment, 0x294ea4) ==
            tuple(0x60000000 + routes.get(model, 0xee5c8) for model in range(32, 90)),
            'charger model dispatch')
    # Aligned immediate candidates with end-of-packet bits set.
    hits = {0x7808c840: [], 0x7813c8c0: []}
    for index, (op,) in enumerate(struct.iter_unpack('<I', memoryview(segment)[:len(segment) & ~3])):
        if op & 0xffffffe0 in hits:
            hits[op & 0xffffffe0].append(index*4)
    require(hits[0x7808c840] == [0xea1c8, 0xeb0f0, 0x1f61dc]
            and hits[0x7813c8c0] == [0x44260, 0x5d200, 0xebc38, 0xec2a0, 0x19c75c,
                                      0x19dbec, 0x1f78c4, 0x1f7934],
            'charger register immediate candidates')
    # Property 34 selects charger row 7. These are candidate method tables.
    require(tuple(struct.unpack_from('<I', tables, offset+4)[0]
                  for offset in (0x7e90, 0x7ef8, 0x7f60, 0x7fc8, 0x8030)) ==
            (0x600ea170,)*2 + (0x600ebbe0,)*3
            and all(segment.startswith(bytes.fromhex('b575030682c08291'), pc)
                    for pc in (0xcac44, 0xcac60, 0xcac80))
            and all(segment.startswith(bytes.fromhex('b575030604c282d8'), pc)
                    for pc in (0xee220, 0xee6c0)), 'ADSP charger row and method binding')
    # b17 trap 39 has two static continuations. Execution is unobserved.
    require(struct.unpack_from('<6I', segment, 0x102a8) ==
            (0x5400c41c, 0x529fc000, 0xa09dc000, 0x5400c41c, 0x901ec01e, 0x529fc000),
            'bootstrap trap continuations')
    # Aligned word-relative references to row 5, its teardown slot or target.
    for base, data in ((0x60000000, segment), (0x602ee000, tables)):
        for index, (delta,) in enumerate(struct.iter_unpack('<i', memoryview(data)[:len(data) & ~3])):
            if base + index*4 + delta in (0x602f5458, 0x602f5460, 0x600e5600):
                raise ValueError('review relative ADSP teardown reference')
    # Server registration and the operation-133 proxy live outside b17.
    server = retained[9]
    # Method 257 closes the list, 258 inserts a record, 259 removes a matching range.
    require(struct.unpack_from('<3I', server, 0x299bfc+4) ==
            (0xf02df350, 0xf02df370, 0xf02df3dc)
            and struct.unpack_from('<I', retained[14], 0x1b82c)[0] == 0xf02df240,
            'GLINK client dispatch or teardown entry')
    require(struct.unpack_from('<4I', server, 0x22c0a8) ==
            (0xf012a748, 0xf0123864, 0xf0182050, 0xf01820ac), 'group allocator and release pairs')
    require(server.startswith(b'/dev/glink\0', 0x232931)
            and struct.unpack_from('<4I', server, 0x2328c0) ==
            (0xf0197154, 0xf0197428, 0xf0197434, 0xf01974c8), 'GLINK server operations')
    require(segment.startswith(b'PmicTccPlatform_Schg_PDPhy_R1_HW_SetVconn\0', 0x2abaa3),
            'VCONN recovery target')
    require(struct.unpack_from('<I', server, 0x2337cc + 11 * 4)[0] == 0xf01059c8,
            'GLINK command 11 dispatch')
    require(segment.startswith(b'/os/thread\0', 0x2577c4)
            and server.startswith(b'/os/thread\0', 0x22ae8a)
            and struct.unpack_from('<I8xI', retained[10], 0x23200) == (0xf017a198, 0xf01316fc)
            and struct.unpack_from('<3I', server, 0x22aa98) ==
            (0xf0131778, 0xf0131784, 0xf0131794), 'thread service dispatch')
    require(segment.startswith(b'PMIC_LOGS_ADSP_APPS\0', 0x285529)
            and segment.startswith(b'PMIC_RTR_ADSP_APPS\0', 0x285729)
            and segment.startswith(b'apss\0SMEM\0', 0x28553d), 'PMIC receive endpoints')
    require(struct.unpack_from('<I', tables, 0x7430)[0] == 0x60101820
            and [struct.unpack_from('<I', tables, base + 28)[0]
                 for base in (0x89c8, 0x8a34, 0x8aa0)] == [0, 0, 0x600ffd90],
            'PMIC VOOC teardown or reply slot changed')
    require(retained[6][0x65d0:0x65e8] == tables[0x7428:0x7440]
            and [struct.unpack_from('<I', retained[6], pos)[0] for pos in (0x7b8c, 0x7bf8, 0x7c64)]
            == [0, 0, 0x600ffd90], 'second VOOC registration and reply slots')
    require(struct.unpack_from('<I', server, 0x22c0b8 + 4*(80-3))[0] == 0xf011209c and
            struct.unpack_from('<5i', retained[14], 0x19b60) == (0, -1, 0, -1, -1),
            'QDI initial handle bounds or method 80 route')
    require(struct.unpack_from('<I', tables, 0x8aa0+92)[0] == 0x60100b90
            and struct.unpack_from('<I', retained[6], 0x7c48+92)[0] == 0x60100b90,
            'VOOC register dump slot')
    # Battery compensation dispatch by PMIC model. Model 50 lacks slot +88.
    require([struct.unpack_from('<II', tables, base + 84)
             for base in (0x8718, 0x878c, 0x8800)] ==
            [(0x600fb130, 0), (0x600fbc20, 0x600fbd10), (0x600fbc20, 0x600fbd10)],
            'QBG compensation methods')
    require(struct.unpack_from('<I', segment, 0x2bf244)[0] == 0x60003080
            and struct.unpack_from('<III', segment, 0x2824ec) ==
            (0x21520061, 4, 0x60427bc4), 'TCPCI fill slot and creation record descriptor')
    require(segment.startswith(b'/dev/diag\0', 0x2bb346), 'TCPCI diagnostic record destination')
    require(server.startswith(b'/dev/diag\0', 0x2558b0)
            and struct.unpack_from('<I', server, 0x254f94 + (265-257)*4)[0] == 0xf01f0a8c,
            'diagnostic server operation 265')
    # The timers service also uses number 276. Match the concrete
    # diagnostic open and method table before following the allocation.
    require(segment.startswith(b'/dev/diag\0', 0x2bb346)
            and segment.startswith(b'/dev/timers\0', 0x25bb36)
            and struct.unpack_from('<I', server, 0x254f94 + (276-257)*4)[0] == 0xf01f0a98,
            'diagnostic service route 276')
    require(struct.unpack_from('<i', tables, 0x9328)[0] == -1,
            'initial diagnostic handle')
    # Both transport tables have the state-4 callback at +24. Events 1, 3
    # and 8 select distinct client-side ownership transitions.
    require(all(struct.unpack_from('<I', retained[10], base + 24)[0] == 0xf0193d74
                for base in (0x44884, 0x448c8)), 'GLINK close callback slots')
    require(struct.unpack_from('<9I', segment, 0x2b80fc) ==
            (0x60187688, 0x601877b0, 0x601877e4, 0x60187890, 0x601878a8,
             0x601878b0, 0x601878d0, 0x60187760, 0x601877cc), 'GLINK client events')
    # QDI service entry, receive list, close callback and final object cleanup.
    for start, end, expected in (
            # Transport lock and existing channel search.
            (0x8d634, 0x8d674, '9203081b38bc0227565f8959832a293ec410d5291cc0936a202e5624d5de0dbe'),
            # Ring cursor publication, state mismatch, RX enqueue and event recycling.
            (0x1b7e0, 0x1b800, '1b7077f2a2b0e89d365882f6ac96968af0dfe2d983206fcf08d1cd9ab5910df1'),
            (0x8ff10, 0x8ff1c, '1611543d62751f25eb80c3a4a724859451ca3f1fe3ea17031aea0254da53164e'),
            (0x92908, 0x92990, 'c61e9ebd9d21f308b4d1d356bbdcc16e57a64e0eef8bafcaf529fee8189cc5aa'),
            (0x92a44, 0x92b6c, 'f4b8e309b0846b36df67732a8c6d330095899df519c4caff123c31dc11c677d9'),
            (0x92dbc, 0x92e4c, '90c9b6e148ace7c9cdc8d7b9862e865bbe2faa7fa45763aa317ea4d7fdd56cd9'),
            (0x93080, 0x930e4, 'adbb11016ba25b9052c457fd6b2f1e10f4aec346f9977bd525e72e86ccce7f62'),
            # Diagnostic service dispatch, bit 7 latch and close wait/signal helpers.
            (0xed54c, 0xed580, 'aaac34758e1e64db3b71c2678378c1c0edf3fd99108134597c6856afa09b7b5a'),
            (0xec5b8, 0xec640, '3d1644f674c80d86e4bf6e52e88c60d2eb0f119ac4b6511c564abc653af177f9'),
            (0xeca8c, 0xeca98, '70d28436221658525a9304e269d42e364ed2d01dd333acf4c024b9e97802bb0a'),
            (0xecb28, 0xecb30, '0882b4f7870bd75cf86257b2b66b3706f2055c289e0071f724a7c3884cfbcaf2'),
            (0xddff0, 0xde030, '1ef6eeb703e73dcca86d74503061aacc65ce9053b4dca20b7b361780b973e2c6'),
            (0x2efc8, 0x2efd0, '46c0005b63e6e26b841fa6906e277fd0d954b486dc8b2562e2caba69aae12aae'),
            (0x280f8, 0x2813c, '9fa4acc26b6c41fd7665e95b58619a03f3466adbfc4e75d6610a7cda97aca283'),
            (0xddf30, 0xddf70, '0221678d8b42de617211239664f2abcb0a947dc13ea35fae2936bc5eeadd7039'),
            (0x1c9bc, 0x1c9e8, '2d3684eaab098a6570d29f47ac317b38655d8edd5edd8779c7d867fefac30396'),
            (0x1f19c, 0x1f1bc, '09d22255d98071696296d211e6fd6ed31ebcdd3e2264cd7c945cf65d6b6d32b5'),
            # Peer snapshot, close event owner, wait and notification paths.
            (0x1b690, 0x1b728, '5e1e1382f0158e91db1b11bb34ce1adec3b20496984d2651ba901c9abd3c5997'),
            (0x92f48, 0x92f6c, '1bf120c2c5c39ce37ded860c02aaaf2e1332a2ced180d3bff5bd7cefdc560ded'),
            (0x925e0, 0x92620, '7ad36e51d0fa35605127e9b2874967a494406d9a438dafee571d694c3ccc39dc'),
            (0x45cac, 0x45e10, '94604e40dc9d3ca9cf9ca111afdfe7cec7ea19f1a37e891c6451310306e8ad92'),
            (0x1c268, 0x1c2e0, '923711cd515cc5c258b4f58deedbfd68963bbd2f9fa9bf3e661ce77aa268fbf8'),
            (0x13a94, 0x13b68, 'db4ecb6798153a43a3a202b3e8daaa051d278a13a01ebe6d78b8c8d0c7fa74f3'),
            (0xe1020, 0xe10e0, '53d85495b98b66e5a853226a88b6962bb65d45a8c885833496ec9c4425397226'),
            # Diagnostic dispatch, signal set and clear share the b15 atomic helpers.
            (0xec5b8, 0xec640, '3d1644f674c80d86e4bf6e52e88c60d2eb0f119ac4b6511c564abc653af177f9'),
            (0xecb28, 0xecb30, '0882b4f7870bd75cf86257b2b66b3706f2055c289e0071f724a7c3884cfbcaf2'),
            (0x2efc8, 0x2efd0, '46c0005b63e6e26b841fa6906e277fd0d954b486dc8b2562e2caba69aae12aae'),
            (0x280f8, 0x2813c, '9fa4acc26b6c41fd7665e95b58619a03f3466adbfc4e75d6610a7cda97aca283'),
            # Reset both handles before the close loop. Channel wait uses a different base.
            (0x137c0, 0x13800, 'be2ad915621b51f4dca176f28cf452aed4c3c9872933de43bc10b6e8095b1328'),
            (0x1120, 0x1160, '08be9b4f43ec36571e723aa289ea295ac78be4f11a202b5f0d9732f86f195dda'),
            (0x1180, 0x1208, '177b50be8194d4d3cb908fe868a9b42f8acdb150e89eaa1b67082280c804b1d9'),
            (0x93ef0, 0x93f10, '86822bde9b179ec99a1047e625d106c1a14929acafe81e52dbbd059f6bcc44d9'),
            # Slot 3 initially points to the object initialized with b9+0xdf5c.
            (0x7c758, 0x7c790, '32feed336255a2d5afd025f17948c4ee429352858a23d50852e4442addfcd6d5'),
            # Channel allocation and method table publication before slot initialization.
            (0xfaac, 0xfafc, '63e8c1d49550cf14f75fbb63d30067d10154125b60eb05c58f5ff01d481d8ef1'),
            (0xf394, 0xf3dc, '1a8274e502846a4adce9f66271a1f2abfff0d0de1a82ec4b50e72e15b4987501'),
            (0x7c488, 0x7c4c4, '996ced4a3b71331b91363354311047e8ca7fb06d4a661dde40520c79bd086c9c'),
            # Method 80 table dispatch and handle publication.
            (0xdf5c, 0xdfac, 'bd6670c7b7f1171302bd8ce2985b76e16b36c7208a099b69b5e09d652cebbc6e'),
            (0xe09c, 0xe0e0, '8f3d69e37111928a8ff24d22b995e1779b13222cc3757dd15ea515b97e6e0564'),
            (0x7e150, 0x7e15c, 'b1b33823bd00bfab253ce5ae68abaf5d9d56aa17ed311051b526604ea70ac27f'),
            (0x89420, 0x894e0, '8daa6ad51c6cdcef960cf6349f5198ce53682b37dc07e3c1f2fb1fed1b992336'),
            # Event cleanup, allocator handoff and QDI handle table users.
            (0x92630, 0x92634, 'e038769b9d1239ee5328a660de1e6654d10dcc3c68eb151ed522a73237271a64'),
            (0x93f10, 0x93fa0, 'a4b1b7cbe50431335ee1b2c273b3618910ea4154344089fd0c57f0d025902b40'),
            (0x19834, 0x19838, '5cc6226776c5988f99ccee68fdc81a5ee15a9b9898a7a3db464042d1481cfb24'),
            (0xdf20, 0xdf30, 'af37ad414eda18b7f53471823eb568f761e625e366d46444bae88578e6f1afde'),
            (0xd77c, 0xd7bc, 'aa31401e4aa7465b6f4fe9dd7de514ed0e56004314d13decf140bd006d2f3ef0'),
            (0xe008, 0xe070, '929c6f6a062fcb43011ccec079e23c7ff1d1d8705be34fa9151bd599b5cd3534'),
            (0xe0e0, 0xe164, '62f5ffc3ffed3b97bcb151f451c575b90596d1716876ac1f3e86912bfb3be551'),
            (0x7a640, 0x7a678, '2c92c31b47155dec939ec9d7b38b1eecf4f9dfd83f980fb1a86fa07a7f0634f1'),
            # Separate channel and service allocations, inline event storage and handle publication.
            (0x901ac, 0x90220, '09bcb0c2191af746cf65a78311a95773b9c497ccec7781a99b6cb80c66ea625d'),
            (0x925b0, 0x925b4, '110bc557c587112698dfa87df8b629cfbc88bf8dc8864372db2ab4a599e2d361'),
            (0x92f00, 0x92f60, '203c41172b23dba8f16e6b0210b74e61e274514a31036c23e08f8a0a67b5e464'),
            (0x1f4a8, 0x1f4b0, '31c51beb7eb821beca6f3fac6ed0f05294a5c67cc9e600ecbb5d08ebf34fa512'),
            (0x45d08, 0x45d78, 'f297ea89b31d9cd52dd314baeccb781d0ad670f50f6ef6f401e0f6f3e0cfc85d'),
            (0x93c8c, 0x93ca0, 'f3b57f9e2f9294e6dea52208f1f2167cf2ffd6e6e0a2bff7bb3d53dade6903a4'),
            (0x90280, 0x902b0, 'a067008cbdfcb097387bf8b5b6a1dd721423d607a197d0039af6d02a81040457'),
            # Channel timed wait and clear paths, diagnostic per-open allocation.
            (0x90174, 0x901ac, '5aca930d5d207d566b309fb174171dd7cb45b20a4e3f7b1872472dad359cbb11'),
            (0x92634, 0x92684, '57b531a7080f58dddfda6180447169ecc405f833411ee9b66ab8fd942b32d3e3'),
            (0x45e28, 0x461d4, '708e607b4aa52a33b2f0fb03df370881ec32ac909d786cd28515d003d9a07601'),
            (0x1c9bc, 0x1c9ec, 'a64c5c5c1ef208b759a017e239a8dd3bf6e281e76e9a1070488a727af4949797'),
            (0xec534, 0xec5b8, 'fbf876b16640944d1b548017b297ddbf3e8ad2c55e3206dab5af251d93c5705e'),
            # ID collision, wrap, channel transfer and QDI return.
            (0x8d674, 0x8d744, '6bac49405535c5cf9618c196b3932e491468f08f7b705ad48ca01ce02cbd24da'),
            (0x8d778, 0x8d81c, '394f3521976c7cd46f530e3e43492a1aaa055164452f0d9cf3341106ecae783f'),
            (0x8d9f4, 0x8d9fc, '87686089fb55927f278fbbe33884b35fffe70afdd731dd6ee92099f18b160e3c'),
            (0x8eaa0, 0x8ec34, '8f22e8a5aa37af801fd411ad1d5566a7aa8bf4e3663dd3e519d2624b9c65859d'),
            (0x2ed10, 0x2ed50, '0b9cb5db8183a22cc4caf5a1b73dfd9728a01a640e39f0e9172a4fdded0fe915'),
            (0x93b44, 0x93b4c, '2c2335449b21f77da83a7ad9ad64117b070097840c99d241a3e038d3b80285c1'),
            # Peer close ACK, RX return and thread service.
            (0x1b738, 0x1b79c, '4fb880de1276d4b125684b79bf7771ac0688e14d1d092bca724c03e4d23038ed'),
            (0x19c8, 0x19e0, 'a08d51491bf0c17812164b25ca8b58b47cdfc19c4b1ba84beb949f970d9fea95'),
            (0x8fa3c, 0x8fa68, 'e5360074b73df91e6c8c7c2721b9b2cd54d5f12cec4e651e1c20505849400c78'),
            (0x96358, 0x96368, 'e74e703f9f842cc362e97f9d5e3ebffe5e2b9b87cf8eb9242788ccc41896f1d8'),
            (0x95cc8, 0x95ce0, '03415b855021889ea478e1bb17da43c39e8db97a04b9f3a6fef20d779148312e'),
            (0x249dc, 0x24a3c, 'a36b01e1b3138031b7c533e799e4e8075311ab06bac6df88bf45c0ac42cb8194'),
            (0x934c8, 0x935a0, '879bd13be7045e86ed62251f697d23e7f461e6091164890b55057c4b6963bf41'),
            (0x20e08, 0x20f94, 'b33d5db3c615dad8499cf6c0f9702ada2cb3b4f19e9d85d69d7bc4b7bfeae7ba'),
            (0x1084, 0x1098, '94b7171814703c15835f0d70f9505a59c65d3bccba47f692cb5c49c96886e970'),
            (0x76180, 0x761b4, '16a106880fac07bbd652c44149bfa31dc12412d17a7031beb446f89f13828c67'),
            (0x2d6fc, 0x2d738, '63dac521b7e47a08a036e8c0d340e0ba70a0a7bfcf7fca0e64f09ee7a1cafd11'),
            (0x2d794, 0x2d7a0, 'f9f318d8cea09a881f0c71ed331a7c97dd5829dd71b76305b80a976dc9424c23'),
            (0x2b210, 0x2b2c0, 'cea3d6319487dc8f1d96ed0c043d98a948a6ada4cf2bf4ab7426933d032abfb8'),
            (0x1f3d4, 0x1f3dc, 'e3174fa12b22cbccf50aac89eb807db06f1ec6a5b8f35cc4b29cbf2ebb366624'),
            # Transport +20 implementations and send path.
            (0x9567c, 0x9568c, '202c6ce24f16415c426ecbd7df112ca96101b1a9460bd668c44758824a80946e'),
            (0x96338, 0x96348, '6d386f7e7c44aa2827ced08166af5b2a90acb5b1b11513070d6eac3aa09d1fb0'),
            (0x947d8, 0x949dc, 'c61bef44fb6e8d040458fd3ba460e62873fffa05f6e8d9182cb9ec591c714373'),
            (0x95cb0, 0x95cbc, '7ae47aad9bd61d7de976222a6341fd2059c9dd17708b4f899070e8e70cb6b78b'),
            (0x21e10, 0x21e18, '417e81db95d187d45a4d53532a8d399837b21a9543066bc105ab36838a60a489'),
            (0x1d1dc, 0x1d27c, 'b8fd7f63a0698eaf320374f4f3cca3a32020b5973bfa04c03ba6cbce0f1cc6de'),
            # Close state and transport dispatch.
            (0x2ed94, 0x2eda4, '9993679fd72822ee3abf8bf31836f1777c1c21bdc372eb14504276f374d8c21a'),
            (0x8e384, 0x8e390, 'e9dbd28a08c5c81e245f48644499b927e9833cfe004463f1e1befde3335e69c7'),
            (0x8e574, 0x8e580, 'a7d9bc5783b9635477cc95755cc1069643d4305e8cbcc4387dc08e3a4999f10d'),
            (0x8f3fc, 0x8f504, 'f23609d6fc1907ab6bfb6c572c6e2e7902f2e194bf7c8f8dd3badbd25a597b69'),
            (0x94070, 0x94090, '6b4cfb0b97a26129e1a8acc25796b43cdffc4c0a6be57a7db949ce1fb44d49d8'),
            # QDI event 8, detached RX list and two transport-private release methods.
            (0x931d8, 0x93228, '8788c86a8cb6cc6bfe75b07782c39d43a80036ecc1c49d0e366d66dbcc6b0982'),
            (0x9337c, 0x93388, '2df5b89aae3993405ad5ee1a47da93c639ba0c63511a610762f93194700ce7c0'),
            (0x8f18c, 0x8f1ac, '6107fe5d5dbf9627def412f6842ce46843c18769b5a8552c0a76ffbbe886fb41'),
            (0x8f2d4, 0x8f314, '500550b6adca71bdba3965ed8f9ed492e7dbfbae088554bc79950bc1f1ae153c'),
            (0x8fd74, 0x8ff10, '6e82749cfd2b7e0c6dd55c31f071e1ab3af5d45a9926111f806bf83451cf4ab1'),
            (0xa40b0, 0xa40e0, 'cf87d6740d9c6ee253e3748471ccea4df2012895a5722739824028630ec5cfb5'),
            (0x95090, 0x95108, '4815e55500324a4841c6996a025bc2b5c4208b12754dc2dbbc9791ad7b656231'),
            (0x9568c, 0x956bc, 'd3daa9d95fc5e4019e2f6d6a67ea6bc3a57737cc5e18ce6696a3ab1dea4b7db0'),
            (0x95d3c, 0x95da4, '355169743282b2dab2d69d063dc99b710b1d918b490e15f3d4a56e10ebdc1c61'),
            (0x963b8, 0x963d4, 'ee18a338f894a83ef143c189dd75dbde9f4997a73850e7aa8b732bc6a47a48db'),
            # Channel teardown, transport envelopes and event 8.
            (0x8e11c, 0x8e14c, '653ad6bcf51d01f913ae2cde3dc097e153c5a6c77772a831c14f42be2287f3e9'),
            (0x8e408, 0x8e438, 'bb481c6320d0f57887266aac1458fbf349cca557991fec0e7d1e6bcb7c52b019'),
            (0x8f510, 0x8f748, '0a56211299c9d18a9f0165fc7ba199987800324ea9a64fd364675a2437bd263f'),
            (0x90144, 0x90174, '824709dbe4d7e634672c8acc271fbf76b0548392638f045db09a0551f0f63214'),
            (0x90224, 0x902f8, '6a8a7b79870b70415b500d7f78a4a6457334e0f57e6c4101936215b9ec8d8944'),
            (0x92b6c, 0x92ba0, 'd3944a11db3ec0ab383998d934eb0ecc5aeb39483b55a3a2b9f416adcd03110c'),
            (0x92e98, 0x92ebc, '761fb14ddd45462dd0e6501f6db4094b2c5eeff55d5a1bab4807d7c87335db4d'),
            (0x92ef0, 0x92f48, 'd053fb267d40092f5d5854fbcba6f9e6e1d3d7bce6290c7041dd9ffeab8a4588'),
            (0x930e4, 0x93154, '53ee0ef71944fe00a3f6d9de78dc6ffef10ee9de64e40029d58a145c0243a55f'),
            (0x931e0, 0x93248, 'f509076034eeddd3d461f31128096a6c6b2463a545867962bbd909210ba9c359'),
            (0x93428, 0x9359c, '010591e6d392e6e9fb232c683dbc62034bfbfba5874f217a1b728681b2cc27ec'),
            (0x92908, 0x92990, 'c61e9ebd9d21f308b4d1d356bbdcc16e57a64e0eef8bafcaf529fee8189cc5aa'),
            (0x92ae0, 0x92b6c, '349e8f9cadb249d336d7206520636907e5767bd53ba061b8ee0eac96e03a77e5'),
            (0x92bfc, 0x92d00, 'ca39bc6640dd9ccd241775ebb12a0e8c27d95a92de1e5b0bcec66495e997240b'),
            (0x93b70, 0x93fb8, 'a878f3870b6df2e8ac944d3363b877a071f5be1af8d2b08c57fe388c81680480'),
            (0x93fb8, 0x94098, '288b47002e0384c18765c34e09d7c2076026fd40d7378754d939d18d41483f43'),
            (0x94220, 0x942b4, 'a218c944e3c6ebf48b2e3d8b84c1ee798ef99985198a95316308e37c9eb4b98b'),
    ):
        require(hashlib.sha256(server[start:end]).hexdigest() == expected, 'GLINK server RX lifecycle')
    require(server.startswith(b'qdi_dal_dispatcher\0', 0x21af15)
            and struct.unpack_from('<III', server, 0x21af34) == (0xf0149654, 0x51ffff, 0)
            and struct.unpack_from('<I', retained[10], 0x227b8)[0] == 1, 'DAL service descriptor')
    for start, end, expected in (
            (0x76170, 0x761ec, 'caf0a07d275bcd549af908081f5fb020dbe7d5d3070f81ecd243fe3b5a613c3d'),
            (0x2d6fc, 0x2d7a0, '73fd3ca8cc5ad7b37f79fd5aa938aa2b4d283db7beb6c9d260ed3581546582a5'),
            (0x2b210, 0x2b2c0, 'cea3d6319487dc8f1d96ed0c043d98a948a6ada4cf2bf4ab7426933d032abfb8'),
            (0x1f3d4, 0x1f3dc, 'e3174fa12b22cbccf50aac89eb807db06f1ec6a5b8f35cc4b29cbf2ebb366624'),
            (0x7c414, 0x7c488, 'cc55a273f0820aacd3115bd702533c23576194f257c9419b88018524ff5b0606'),
            (0x88c50, 0x88c70, '48896dfb8faf4b57359ea52c83d1854eb7ee8aaec632e55a3839175381f45747'),
            (0x7d50c, 0x7d57c, '53cd790343dcc8ab34681c4846b218aed17a9595d2d0d1115689d87e85cc6873'),
            (0x7c9f0, 0x7c9f8, '643acdcd9d761f55040584fdba300f6ecbc2a3bad1846081b50a6cde3127b768'),
            (0x7a644, 0x7a67c, '21cfe59f759c3f0fbe6fdbbfbc293ba17c14872e2bb14307aea73b9ebc85c39b'),
            (0xdf5c, 0xdfac, 'bd6670c7b7f1171302bd8ce2985b76e16b36c7208a099b69b5e09d652cebbc6e'),
            (0xe0e0, 0xe110, 'c7363c04b027ea9ea51ed22d686dd23f2363fc386c4d6e7e0309f60d42e71313'),
            (0xef70, 0xefd8, '329dcaf58dcb5f451ece36b4f28074d440737ae2c874d7a1025bdff89ebf2328'),
            (0x452c8, 0x45350, '07ef2690df1c22fd4d4e6fb251cd94eca089f79324572b586ee07e199e498a58'),
            (0x45588, 0x45860, '3c7ae007c40b3139ef4e3aca31473dbbece4a0ee10b601bb51a96907b76062e6'),
            (0x45a44, 0x45b30, '4c8b4eaf5e54acdff6a256a3f5c74cb130bda19ea0b0362e14a113a79f836e50'),
            (0x45c80, 0x45c90, '2da095e1a85758db837e65b7a5f5c4af329e762ffeadeb5396ccc7348ae2cfb0'),
    ):
        require(hashlib.sha256(server[start:end]).hexdigest() == expected, 'DAL server lifecycle')
    # /os/thread open object and the low-byte dispatch table (257..271).
    require(segment.startswith(b'/os/thread\0', 0x2577c4)
            and server.startswith(b'/os/thread\0', 0x22ae8a)
            and struct.unpack_from('<I', retained[10], 0x23200)[0] == 0xf017a198
            and struct.unpack_from('<I', retained[10], 0x2320c)[0] == 0xf01316fc
            and struct.unpack_from('<I', server, 0x22aa98 + 4*(259-257))[0] == 0xf0131794,
            'GLINK worker thread service')
    # Method 81 is indexed relative to 3. The b15 slot-3 replacement
    # forwards to this table only on the b9 delegation path.
    require(struct.unpack_from('<I', server, 0x22c0b8 + 4*(81-3))[0] == 0xf01120e0,
            'QDI method 81 target')
    # b9's default QDI handler jumps across segments to b15 +0x5f28.
    # The PC-relative table starts at 0xf001bb60. Its initial limit is -1.
    require(struct.unpack_from('<i', retained[14], 0x19b70)[0] == -1, 'QDI dispatch limit')
    for start, end, expected in (
            # Trap 43 retry and QDI register arguments.
            (0x54a0, 0x54d4, '8b656fc754ee077b316ddc0e5dcdbc59ff6e6055961c35a658b15296b3affdc1'),
            (0x5a18, 0x5a24, '80e4a430574a0801f32ce17794f57125fbabeb80118624425e4feee7444f9aab'),
            # GLINK wait, atomic OR/clear, diagnostic register save and restore.
            (0x5538, 0x556c, '91058f2be8c5f72c6e04de5cd3d047e83b4343c30dc7c5abcb9500395d5e2cd3'),
            (0x53d4, 0x54a0, 'b3dbe5dfccb85dbf454833cf21568044ed150c4badcd92343c6d462d3921da0a'),
            (0x634c, 0x63b0, '39d09fe81533088d2feaeff76224a5654bbf4f802105935493be5b47f0cf5c85'),
            (0x2395c, 0x23994, 'c8d2664627e4d177742316648fc6c1e1593552e7d4e62fecb872e0fe6e67781f'),
            (0x50bc, 0x50c8, 'a8e145543b63d905bb7b984fb4567d9dab1295ae706419c719de7736d9ae2658'),
            (0x5d0c, 0x5e60, '5df92ce13ce98dc8b3b651d1ccdcfa7fc1483c181eef7d09631e1f4f677aef9c'),
            (0x14534, 0x14568, '7ebea71906d87e30584bc745d880aed832fea7b797e6467a4774d3fafd3c8a00'),
            (0x5a24, 0x5aa0, 'ab9a6ce406e517896388125ba8c8b1c65c6a1ab656e25975478cc8543acfb2cb'),
            (0x5e98, 0x5f68, 'dc91c509a3966e91b40424a212ca7e8af8ca5cd7cbed9c21b1a472339e0ed82d'),
            (0x7778, 0x7804, '118cae33702b79270fe124614f72a5b1f10f9eebd113127c4bdefce7263a2aaa'),
            (0x18730, 0x189c4, '7bea14f14a47f82b6028772fea546e25c09afff27bed01ac1cf9cf598865c1c1'),
    ):
        require(hashlib.sha256(retained[15][start:end]).hexdigest() == expected, 'QDI close and last ref')
    require(struct.unpack_from('<I', tables, 0x7328+3*4)[0] == 0x602840b3 and
            segment.startswith(b'/sw/core/pmic/battman/usbpd_cfg\0', 0x2840b3) and
            segment.startswith(b'%s/lpm_cfg\0port-idx\0en-pd\0en-pan\0en-dp\0', 0x284b35),
            'LPM configuration path')
    require(struct.unpack_from('<I', retained[15], 0x14504+2*4)[0] == 0xf0042490,
            'trap 2 candidate dispatcher')
    # Candidate EVB, vector jump, SSR selector, context save and trap 39 paths.
    for index, start, end, digest_hex in (
            (9, 0x7876c, 0x78840, '4e349311ba0a6952ff2d5c7414342d1e19f398814749a46ff33deaf049bf5844'),
            (4, 0x26cc, 0x26e4, '2a36f1ce2e50980cd6c80ace6fc6b4447c51ee762ea95191bc24e0e0421c46ea'),
            (1, 0x2e40, 0x2e64, 'ede234978899b38e01f2cc3389b0f4f8b2d9ffba4823d540e1c6645d117eee06'),
            (3, 0x1a8c, 0x1b80, '80177bf928c4c11a5671b3404810cd8494af602ec30e7613b9a9ab5c62cd8600'),
            (9, 0x78880, 0x7890c, '54c7d3a09a2bfb6e6cf17d9f9dab0a6bec629ecb351388394f009aaedbefdd5f'),
            # Process launch, method 83 forwarding, biased table reads and paired fault routing.
            (9, 0x7824c, 0x782a8, 'bab5344744c98727efddb013e2ad08aedc64e914585a98e29f55042d1200a393'),
            (9, 0x78304, 0x78340, 'a5e4da42017570f3f3fb798b1071504b796ea649f7de1f15aa6941b971698cd6'),
            (9, 0x1f3d4, 0x1f3dc, 'e3174fa12b22cbccf50aac89eb807db06f1ec6a5b8f35cc4b29cbf2ebb366624'),
            (9, 0xd350, 0xd38c, '398bdb586f03adcf233062572f6f2e36a32857fb76526d67e60438cece3017c2'),
            (15, 0x5858, 0x591c, '6c859844df9b378f9fb131a04906c1d4f0d9dd5321aa1d9b039355486231bac8'),
            (15, 0x521c, 0x52a0, '08c064040d91190138ccaf68ed6d231f6dada44f357e5877c3ad9e8a986fbba2'),
            (15, 0x604c, 0x61c0, 'e338b98a92a47734d59bd112003594854a571c1e029811bfd133d02256e46d87'),
            (9, 0x7e6f8, 0x7e738, '536902e5d73075b35bae4952da80a5e12b7bca88d3339f96561a9b1bf112a494'),
            (3, 0x105c, 0x117c, '1bcdf9a0deed2fd108444f8527e2dde8291155edc172f4ec4118abba7ba8882a'),
            (3, 0x117c, 0x1218, '4ed615b34f571b146fa75da54fa54adb3337b100c7f326a53ac9e719292f32ba'),
            (3, 0x1218, 0x1288, 'fad10a53c7f316c3e163c7de6a3516dcc14262a659abaff782b4a584be0340c6'),
            (4, 0x2ae0, 0x2b6c, '65a4310e298deaf6022e58d94420f9f210bacec30cf23b52f5c684b9cc82e811'),
            (4, 0x2c40, 0x2cb4, '6d83a893a9922890fefed766d47cfe1151fa60326d30e15bc1f0d9b69c80ba48'),
            # Trace mask, optional ring store, saved continuations and config caches.
            (4, 0x1168, 0x11c8, 'a5ac27705d1144ec76c6fab1130c14361ff8a7243567d7ef9d1bd88fe75f37af'),
            (4, 0x175c, 0x1768, '3e3567bb0b677cf5f46919d1e2ad3153ee71c05d129345e6f07f71df0df1eb8c'),
            (4, 0x1894, 0x18a0, '45652f40ec84658eeb2d86c3136229466b93f764545835a314100164277579de'),
            (4, 0x3c28, 0x3c30, '60d2445c953e7d2d1ec70f83312f4e541f028371a4f364064aa08fccfb57c792'),
            (4, 0x3f18, 0x3f20, 'af0c38afb5115f56b0a62d3096f6cb081e0c1c15787a26c8fad0f044392339f6'),
            (3, 0x8350, 0x8360, '7e05abeca5c3713c67ee756151c1bafea5a80be4e662febe406c1e370cf1fb44'),
            (3, 0x9f08, 0x9f80, 'f94da2cddf51d35b2aa4ff1b1df54e3f541a5ca050cf4ce9e7a1b852f2888857'),
            (4, 0x1358, 0x1390, '2413f4d501ff680652cf16f646e0e73eef3386ac6db053c645c6adda2939a26c'),
            (4, 0x16f4, 0x1784, '9a0972529f1aa304e92aa1cc258a6e459846aff836698db3d06e9648c0dc86d5'),
            (3, 0x3430, 0x3458, 'aea94c3c1bd43a909b3e29f3d4d4e2d87d6d3b7a345b8f9058f5eedea3399bfc'),
            (9, 0x743b8, 0x743f0, '5f64a3b7f4c42175b1a1521ff318f9d006caf75f141994b206c2c3e9ca9ea00b'),
            (9, 0x74410, 0x74470, '45d759255e6837eebfb4b859164d3f64cc0d31a6582026b21388dcdfa1ff3db6'),
            (4, 0x1150, 0x1168, 'ede384ffd4fd3c12a17a666161b80a31062834fa9a11627d5dc983a39daaa5d1'),
            (4, 0x17fc, 0x1824, '4cbcad0dd419a48acc9264e0d0cce512c83267fb0f229baea1306be40fe2b3a9'),
            (4, 0x2f30, 0x2f90, 'bfc3d4aeb87978a79df4a0b805ebb385b6b12677e9b2ad7cdfcbf53abe968a6f'),
            (9, 0x861dc, 0x861ec, 'b980f082ab55b78dee182b8145e8b451530a6b3d838b999ce8260a96cea84f84'),
            (9, 0x74328, 0x74358, 'd65d40532573dfc9154d798aaf2f471472ead7ce433f4fdd923ed873aead0250'),
            (9, 0x7c2ec, 0x7c2f8, 'c743f0ddd31fb4dfbcacea8cc739de732d82ff2b4b40e6a1c7af195065341141'),
            (9, 0x7dff8, 0x7e0ac, '6d2a78d7911aca94209425c6ab5cb5c0fcd108a8b4b7dddb0f76693b43c1e39b'),
            (9, 0x26748, 0x26790, '2494b9cd47f285261247f2a86c215b4dd318cee0c5bb1c965597c6c16bf12191'),
            (9, 0x26340, 0x26380, '232dc2af49bba0664a490eaccbaca76b113a227b307b6a0aac1e944d00f1cbad'),
            (9, 0x7ec10, 0x7ecc4, 'e8fbd9c9c54668d1bee845172378d4707aa1853717059a24ae5fad7eca8dccf8'),
            # Trap 86 range dispatch, array publication and current consumers.
            (1, 0x2c8c, 0x2d04, 'ff4e3c671510ffc691973655babac11bedd02532addf91641fa9929225d7cdde'),
            (3, 0x3f0, 0x4f4, '4674a3fe53830cd936babc4966169cdf486fc706e91f9eac6a02046a1c76b587'),
            (9, 0x873ec, 0x8741c, '4e4c43e5916f0abd80c227064d3cae200a9afe343a4e02ab448fc70cf5b824c8'),
            (9, 0x8aa2c, 0x8aa38, '922276b43c04b691902a426824d5e92c53a5ad4ac373729671786896bb67254d'),
            (9, 0xc0638, 0xc0650, 'c0598ea0c45b869fa4ebd769a658fdf534b180a15d7341cd2af7efdde683ece2'),
            (9, 0xc0738, 0xc075c, '148679a25584760653e8b84e42560a2f3ecfdc2d867e75a5a4a7da1f40131515'),
            (9, 0x127ea0, 0x127f10, '8848472d674e9863fc207b6658a88a07eefc173bd35a89078131e2f2e83b515f'),
            (17, 0x84750, 0x848a4, '9b8225d995a975993b41668ca25fff8183cbeee13b4322b72f0964e6f32080f5'),
            (17, 0x84c30, 0x84d84, '9f1a39fd75d84a4e710d97929bec2d9b744b056c69444686369503f099d51c3c'),
            (17, 0x19dcd8, 0x19dcf8, 'db4de37376a718b17d01f92443f396525314dc31322a787da2d6c9ff9c3769c9'),
            (17, 0xba2d0, 0xba330, 'd426c81352776621ce9f3d689c2d77b9a7ee417aa2ac55d61ebe91353ceb4a6f'),
            (17, 0x8d0e0, 0x8d104, '9ceb714720cebac029711b81299cd7eaa98386f26feb8c65604d9b3fed8e144b'),
            (17, 0x1f2180, 0x1f21e8, 'f210df60b0d8c013deb8323f63dbd2df157d0971f8dbb08657dac2e4dd10ad38'),
            (17, 0x1f9c40, 0x1f9ca8, '1368d4fa6eea160b2e498860ba54d83d01c4780bcd93fd1b3f3e1e10d9b2c48a'),
            (17, 0x1a7894, 0x1a78d0, '342245aac3648c2d8bd1605942008c423637557de0672183ac8c69e542be7c48'),
            # Directory registration, SMB consumers, GLINK rejection, timer and L2 setup.
            (9, 0x372b8, 0x37340, '9db0f86864fc8cd0abe75c9fa7cc66fbb4b5d3db1dedd181ddd48b81f5339ce9'),
            (9, 0x45144, 0x45158, '4f69bcf1e50dac74f110f4eed7ea1a4bff0ed7bc81b13ac3c7409f503f927fb9'),
            (9, 0x45588, 0x45638, 'b0202bb17a9910289695caf0997e7d54f6089ec07cc3ec51d916e37b4790d4c4'),
            (9, 0x45c84, 0x45c94, '5fe36922ff8597598ce8db6330b47b8b08c39fdad6604ddb6209b843acf0714b'),
            (10, 0x1358, 0x137c, 'da85b3b608785a1896b1ceb04b39662601b8e2dc16ace8fe66bd8113da4ffb71'),
            (10, 0x227c0, 0x227e8, 'f82e3e2c3ce0e9e1531bdb0b9d64cb6fa84225c396af85fc081c17600c3ec5e0'),
            (17, 0x216dc, 0x21714, '388cdc183aa55b2fc0793521dbde7fa5a5229725846be1e228362610bf431e0d'),
            (17, 0x1f9df0, 0x1f9ecc, '74ef62b40c6296086d8fc4ea3a778bdd0eb5d3b07a2ca6d019afb79d06e6e219'),
            (17, 0x10468, 0x10480, 'f79379f61488e2d1b4df5895de9fc7c0f4e50c36e5016cd21bfd2ee30090b935'),
            (17, 0x1029c, 0x102c0, '7e62e800d98a0a317add69d5dc6b10b6bf0b9673a0912b68dd3e86a078ee8363'),
            (9, 0xf88, 0x102c, '03877a94afc44cdc78225d51dbcdbdd70ccc82dac579c0878b3328e7ea9254a8'),
            (9, 0x1a55c, 0x1a5ec, 'bfd4104781106fa68979d757bdea06363e8108836fddd27531274cf8b9a971c2'),
            (9, 0x197a4, 0x19834, '3882d120a21018678f29c71966cecb89247fc310496901406305872145b44288'),
            (9, 0x72a80, 0x72b20, '4ffc8cebb9c808d36a024077e02dc6c2c5c8718ecec8d84f74a923f8126dec07'),
            (9, 0x742c8, 0x74348, '8306047cb7d0a9e9c1e5ee9831c4e83e147ad633ecb5c6ef971890dc2240b73a'),
            (9, 0x7d57c, 0x7d618, '88245d96d8ee63be363247be98852d00b7c70000d29d79b3a8811fd5884287eb'),
            (9, 0x22c264, 0x22c280, '13f96160c2c732c8e09f76a0ebbbfa9f42e543c9e55027c48af70ff0eca96670'),
            (9, 0x22c310, 0x22c360, 'f0c63114c38382980e60844811c9adb31dedbf73e68749431e1bcfc59bc74d20'),
            (9, 0x1363cc, 0x1363f0, '6022adf573ea3bc943d518d1de0cb30403bbd9ef495c04720b8bc98d18819e56'),
            (9, 0x147ea4, 0x147ec8, 'c709c71271ee319a78a4f85ed47c3f29ee28acab7d0f00717d8c9aee261d7df6'),
            (9, 0x1dceac, 0x1dced0, '7bad797ba28af1463f58592a2a522c01516d22da631ad31bb9de25dace315552'),
            (9, 0x1e7cf8, 0x1e7d1c, 'e6febeaae46f5d9f3ae856d06b77cdc40891c659b2b557e6a1bac445a34ec0b2'),
            (9, 0x14601c, 0x146028, 'a782fbd0c387d3e3286bb39394334fcf200ff437668fba400f9a25461efc1148'),
            (9, 0xda00, 0xda30, '73c9b29a4c80ad14bfc66fbf70306dbdc0e4dbca5bdeb64f394adc1f0ee43c70'),
            (9, 0xdcb4, 0xdce4, 'a41bbf7c20ca8b6204f55d7139916e8c52e9b2f1fdce0496ef774d2a0fe7e724'),
            (9, 0xdd44, 0xdd7c, '8f1a0b9387fd9e5098b93baa97a4e23437b6eda16db8f27c73f8fb275d1eaf85'),
            (9, 0xdef0, 0xdf20, 'a1ba74038c5bc9e1bd710105eb1ed77523e23133969086ab25d3c14e3a69aae7'),
            (17, 0x21ce0, 0x21e14, '8dc97c577fad6d35a1b7aab06601d729251ba3411e7ad9c4a87d7536170d9c82'),
            (9, 0x2dfe0, 0x2e050, '5a1350b3ca1fbf48ce32a8fd2013b01a07e1092ba12a585aa2f05beaee496852'),
            (9, 0x146300, 0x1463c4, '55477b901b069585272683d1bda82a97ccdd398f8d1624801a7237c975867c34'),
            (3, 0x1e28, 0x1e90, '688f2380ca26cb4d05c7fb93ff195aa0bd83d2ca536e66fb9b3f1dcd04df205f'),
            (9, 0x7e710, 0x7e738, 'e84b9d9cab7e09edfa6d49d17465eef28e67451c153409c7e1b3729c0bc12a2c'),
            (9, 0x146934, 0x1469f0, 'ada900d91434888a7533ffa9c07290bc59644465515d820cd65fcff7c4379d83'),
            (9, 0x144b44, 0x144c00, '4e7ff432104c77cfe0c015e674be01f35e5d51be507ece1a67528e30be094e5f'),
            (9, 0x136934, 0x13696c, '68e626aaba2a8cd01fe348df135f0f1636b96ee4f26b8b2e06f0ccd79bc83800'),
            (9, 0x1403dc, 0x14040c, '6dcc7dceff92f54eaca75f03b7616a9ee0c97915fe7c71e692681c2f1f3fc6a1'),
            (17, 0x1fce70, 0x1fceb4, '5937dac2e5e6cfc46d7a231542be9fc1d839e075a22c96a2c274464c30109540'),
            (17, 0x1fd640, 0x1fd6bc, '02fc9b18fe458d515e47b446381fc0779e450c5409875618fcb0b9fc78f91658'),
            (9, 0x147bc8, 0x147c84, 'ab4f1429f5bb5e3ac625ecd68057d24bc607600fbe0ed7b5f0cae70510a14d05'),
            (9, 0x150454, 0x150484, 'e27efea4006c430057d5a0dabc8df1e881837d7552b76ea9a95b9fd54cec5e98'),
            (9, 0x7e258, 0x7e30c, 'da8a7ee3c3bc5c8c033c0fab816f68409fc171df02037d846c55a294de4845b2'),
            (9, 0x1472a0, 0x1472e4, '17ba3f7cb527af2b431caf59842cce10066d9425484d097e551b1649ae0a502c'),
            (17, 0x1fb634, 0x1fb648, '27c4bf09d3450630d7c7802bc210c4d7ed9667bd44b53cbdf53bffa0bef42d0f'),
            (17, 0x1fb764, 0x1fb798, 'b0439c12e07229a7c76038bd1b97cf8b4742f8e4854a6ededc7391cf930e80ed'),
            (17, 0x1fbca4, 0x1fbcc0, 'c7c2fbd0d749f2a15fb4861a6202120a96310b7684cbf1d123ae9de1e8b3e0fd'),
            (17, 0x1ebe30, 0x1ebef0, '654c03c93fe57961e0e2d6941870e2a9cfcf2d9a35ba0fa32b82cfcfe02b39d1'),
            (9, 0x1505d4, 0x150614, 'e87be5eee0597096d81917778b72fdd9df03f6c2a8f8d7b65efd021ed48357a7'),
            # Endpoint reuse, timer signal, mapping rollback and SPMI dispatch.
            (3, 0xd8b0, 0xdc20, 'c998dffe8c898198322c816d25f3e428074c8494da54231bf543b702914635fe'),
            (9, 0x13b98, 0x13cac, '1ddf12b1cf55c289d05de787ca115492dc1b6c7725d13d493521d36f93616964'),
            (9, 0x10830, 0x10880, '5b26c376cf2c7a1e1143e374d5046ec5ccfda8c40e4051db7c634c710429483d'),
            (9, 0x108a0, 0x108b0, '98f191c45230f7aaa01942a4a58458e13734d8ae1c755c0d1ade96f8217fdd31'),
            (9, 0x12f50, 0x12fa4, '469d7389dcc456f458b3094c8df35983859399600475b9b255f1cee5ea31fc3e'),
            (3, 0xedb4, 0xee48, 'c5734d5990d6043e957d8e6310739485362fae1b71c7367af8392aea5653ebaa'),
            (9, 0x181dc, 0x181f0, '79e5585d123a8ea931cd36343f031b06dd75a95c8824616c921722120aa71a9d'),
            (9, 0x6d44, 0x6d54, '2b7d09bf99a6fb559215b5332c543574bccfd7f394a4dcad73276ee2c4744447'),
            (9, 0x14f80, 0x14f90, '3a8b2457cb5d66b5df34271d6340f19f35669b829084ab0fede6400b1035bfbe'),
            (9, 0x1018b8, 0x101918, '72d19237dcaff25e92f5d5a654d31d44c74dbcdf6e4ba0621731490624af577c'),
            (9, 0x1005dc, 0x1007d8, '3a8769954c215d03267b99dfd5d905497e23ce7f3a4cb2cbb5c79b752dbb3800'),
            (9, 0x1003d8, 0x1005a4, 'cb0ce29202648d8cb89dce5ffb21c25bc55b99a494391ddcda86ed2de4860135'),
            (9, 0xffce0, 0xffd68, '93413212c4000ea9fedb86bbb5cf832d18a95f2f9d136c1c9f7460399a459d61'),
            (4, 0x58c8, 0x5968, '06741823f9544397ea84e88db52be30e8fd0f42a0286b3fa8728f92ad8947442'),
            (17, 0x25f44, 0x25fec, 'bb8e00b422cba74faedacac29335da8ac60517d095da507cf4825374d0c81126'),
            (3, 0xd960, 0xdbb0, 'db964b997b3c790686df5aeba9b8555a8dfb8b08f1a0eb35f7fffb0319a5851a'),
            (3, 0xdc68, 0xdd68, '5a46f5f8eaa0db048449a56f06a3166a3d8f7a69bf2aa6c6a237f8855b1bedc5'),
            (3, 0xecc4, 0xedd0, 'e7d4f664b32c3ee5f7ddba01aa59efacc866b2ba199b68a0d141f174e8d1f31c'),
            # Charger debug request, aggregate producer and transmit length.
            (17, 0xbb100, 0xbb390, '06e1687a15ea4b77b53d3a3686d73df21492601d6e00afc0f6d5d73b861c8993'),
            (17, 0x19db90, 0x19dd1c, '120f9f379225270cfa678a484f52080219f32b1d66632a24b320194ec8b78974'),
            (17, 0xbdb20, 0xbdc20, '64060f7c5ecf82481d21ef13d373ce5017f9ea313fdd0d7b996b23f52fb0a788'),
            (9, 0x6a80, 0x6aac, 'f2e5d4a5ff7b14c791d86f7c374860eb4f729731ab14d55990d0efa9862b1d34'),
            (9, 0x6b30, 0x6b60, '6b6ead12d5e98837241cb4755f7526747cc6963ab98b3d74a11e520bdd8d029f'),
            (9, 0x13a40, 0x13a94, 'e9a9272a062c843bbfa941f2801dafe6e9101cefcfe09a828d770382d672f85b'),
            (9, 0x125f0, 0x1263c, '9518904eaab5289d19c58eb9b8676eb7d71d72b0525597b393e031f419942121'),
            # Space requests, retry ordering and the six FCC parse failure exits.
            (9, 0x33f5c, 0x34004, '08ad820ec7175d94f8be81e92f67f36032d50b158a9878c0de219b9d69127340'),
            (9, 0x16b8, 0x16c4, 'fa239a3f64176cdefd7b1af9e2bdaa8f095316f88744cb9abb9e67e6c5772f43'),
            (9, 0x1ab0, 0x1b54, 'd02d9687dff45b9991907cb55ecf974b089560176a84d7e885f5e22fd0a5eb77'),
            (9, 0x137ac, 0x137c0, '9cdfd6e647a58da82c4b648cff96e3f1be77a7ecbf68aa5269040971e90c5b3c'),
            (9, 0x1c974, 0x1c9bc, 'b27f970df4bb3661ce93f4be529ab9261b1ce647f0b876504296c9368cbb2c66'),
            (9, 0x1c58, 0x1c90, 'd051501a8a80e46a3e0510f7ac5007adadaabdacb62a51a7596019d63ce03b4b'),
            (9, 0x8e558, 0x8e570, '858b002abe81ef4d1454c94e2e9c0beddc1bcbaf690cc18eb87867a42f5153d0'),
            (9, 0x1f190, 0x1f19c, 'd6379e5084acf04b384b176e686bf848b7bb36951daf215c976bc98c33a1fe78'),
            (9, 0x1f248, 0x1f278, 'de5c936a287a1a0e1559b214d33ae23f1f81fbbe6341879d59672b02906d856e'),
            (9, 0x1650, 0x1664, 'd1be7ee4c4b5e093195d55b22a024be3781563721d4029c5804117d100dc6a7f'),
            (9, 0x1d230, 0x1d278, '7afd9a8202d00c3b71a51c3a1036aea8e0ab099ab77912f56426befbbfc21b97'),
            (17, 0xb3188, 0xb31a0, 'b69e48f681525940686d8c44d3845ff5b236b5bba2dfc6740c88d0cceef434df'),
            (17, 0xb346c, 0xb3484, 'bdf2534800b49e23e1a2076553f1e9de135e95f9ea4e36d5d656a3ac319f807b'),
            (17, 0xb36d0, 0xb36e8, '60d3315716a0f474278ac202473c2744f415fbda1a5e2834849fe3fcb426343a'),
            (17, 0xb393c, 0xb3954, '3b049502fb1f7a7d37c66f6d0a0486f048ddbc31888ad2d0e4fdaef08666acd3'),
            (17, 0xb3bc4, 0xb3bdc, '60a6168d9270e857c9ebf4126d83efdab68a459e4741c568ca95c76208df7430'),
            (17, 0xb3008, 0xb3014, 'cacc7ab05562e25fe04a23d031895820237a220589b938d13b7836ce98ade84b'),
            (17, 0xb330c, 0xb3318, 'c4eb39e62086276f6cc42f91cdc4a7fbf803143862809a001e96da215f3a825f'),
            (17, 0xb3570, 0xb357c, 'da9a25d6cfd683fa1c5c98f3444dd12c97ab59768849cbf0f54d0323ce0c537a'),
            (17, 0xb38dc, 0xb38e8, '4112d8e0ae6cfb0e012614cda07e98df14ac014a930362ae43fe616c8745d1bb'),
            (17, 0xb3a64, 0xb3a70, 'c81251204150df2d3a27a16b9a326258c373783cb54b9e3836836028a43a2f3e'),
            (17, 0xb3d9c, 0xb3da8, '0cb47b1b07f24f3d51e0b9c80288b9385a4e2ba36ecf45827cf1921b8a654b27'),
            (17, 0xb3dc0, 0xb3dc8, '67b4f71e306914551362bdd16212731c7037ad8cc3adff8ac66b049676737bd4'),
            # FCC aggregate exits, device readiness, wait masks and indexed interrupt stores.
            (17, 0xb277c, 0xb2844, '704e540deedc7d0309cf7648c416bfdd76a9d7d34dc733a9e465e8416d4ff676'),
            (17, 0x2b16c, 0x2b280, '6264c70e9ce9265b736316ce708429dae93b3f4dec5a507252229bfc65f9eaed'),
            (17, 0x2b3d8, 0x2b3e0, '67b4f71e306914551362bdd16212731c7037ad8cc3adff8ac66b049676737bd4'),
            (17, 0x83798, 0x837e4, '02942f701ec9fe67169265f0e9ebea5991130209ac0c540c303cb10442e2f924'),
            (17, 0x1f0980, 0x1f0988, '9cb315f57932b243e24fe24c8ef2ed58eb08e153c776b65897e91434684882e2'),
            (17, 0x1f0b3c, 0x1f0b68, '8e7d621f47f767961f17828ef8ff0a4b790ff4be3dc15f4434a2fafa44fee909'),
            (17, 0x34e8, 0x35e0, 'f0ade50c88b89897847e1b7d6b8473ff26058ffd767e23c150ae7f725037cfc1'),
            (17, 0x364c, 0x36a0, '41f1464ad2bb932fd49cf6c343a19b135297e94be32ed07723ddc8ec5e24aa91'),
            (9, 0xb35c, 0xb364, '87c9d7eea7af24db145c4d0399cd1c3460232b36bd706057deb04134fb456d80'),
            (9, 0x20550, 0x2058c, '2173d941e35c4ed2dcb11ba0fd1bdc613a72f500f9e75b4f8c77fef320341dc1'),
            (9, 0x1372c, 0x1374c, 'e81260ca2a34a7a661d778c66e0b4f1564093dd49594eaf55e12aa4da61e446b'),
            (9, 0x1b7d4, 0x1b7ec, 'ade302bed9ddb7708376d8e6be0e95f29393f569479e1a6014f394ecdcf8e73e'),
            (4, 0x4250, 0x42a4, '2a322f1fe65c6ebf5f959d4f7b81541d4d18223b61667a652485bf8b124a655c'),
            (4, 0x2b6c, 0x2b80, '714e2dc7c76d959072f60de5415e1b4ac00c38be4e2a8c3f408a77501379b607'),
            # RX registration, callback publication, reentry and readiness error exits.
            (9, 0x96134, 0x96140, '880ab499436b5bf5aec7e87111b04ae4b3f46f22ee247e0e06a009acccb15f4b'),
            (9, 0x96438, 0x96460, '2eb53a9e35985f69a5b3609189b8a598434972898a86468e6ae39e91b0302fad'),
            (9, 0x964a8, 0x964d8, '836a70140ac66138cc910ec39722e2aa39147ee602fb5c8628db71d79d945e1f'),
            (9, 0x92694, 0x92730, 'e56d16628de8eddf06aa9e714fb0d9f4b96df426ac0f0cab490975f70d7e35ab'),
            (9, 0x11e8ec, 0x11e9e0, '149c70c0da409a14aa88f8bc8d1048c6ac27e8fea8f6fa297050cb6cd58af6ed'),
            (9, 0x11ee44, 0x11efa4, '71e2fe5ffad8bd170f32a14048a25639e196c5747077d3610372452a22f5d029'),
            (9, 0x11f418, 0x11f45c, '6371646d7de0c854e59c150279e58c2aa76d5d328249449a4bc4a63d56205dc5'),
            (17, 0x84a64, 0x84c28, 'eae4288b3748e5a636931b9d9e0943ccfe84f9e0e0629fe226f484bb461e33aa'),
            (17, 0x845dc, 0x84620, 'ee9d189effca7e6700b2abcba5bbf4ae36a81a89aaf6d473ba1026b638a22f80'),
            (17, 0x1f5d20, 0x1f60c8, 'd93fc9af795393959a3be29c51544979ed379064b471af211f97395c38caad2c'),
            (17, 0x102f0, 0x1031c, '7301cab363911da5b95cff08d56804e18b39f96eee4e19bc22636951b7ee660a'),
            (17, 0x10394, 0x103c8, '29e383b5fb35b66dbd9edad129bed454f3da3583dfc54ae99a664388d7b49583'),
            (3, 0x2c44, 0x2c78, '6bbc0f8f0f8fa90dae793330977444ba674dd0c65eebd96ada6dbadcdf706e67'),
            (4, 0x4210, 0x4250, '1107d5ff4707a4557ac39d206a162f4deab5ab510175548ec5a2bece75c5019f'),
            (3, 0x1a70, 0x1a80, '26a91a3985c22e8eb63288ebcec5f645dfbbb7561258aaf6efd70e85bdd2cbcf'),
            (3, 0x13160, 0x13290, 'e5ad03664c0e946fdaf0c4bec7fcfe661b4ed0fbb73fc16afd4a072bac25e480'),
            (9, 0x96594, 0x965d4, '478417ea3ea05a1dac4d518357b04a051e95fd743056d964469d0da19a10c16c'),
            # Callback range removal, trap 39, recycled contexts and TEST_COMMON.
            (9, 0x11e9e0, 0x11eab0, '11d6c8fa73f331e67d70563e3eaa98d14bd1fe21f49d37ce69eeb20a6efc7b4e'),
            (9, 0x11efa4, 0x11f0bc, 'cfe23d4373faaf66fbb62026377c619477d12ab7e630463b93564a3569233339'),
            (9, 0x11fa94, 0x11fb54, '870e8bd677283d0c69139df6cd6e90fa83259f5e7dcdf2768759ca9083e3210e'),
            (9, 0x1db400, 0x1db420, '481d9a219e4b198e6e415d7c5f63a5f110256df4d0d19a30005a8a2a6692bb90'),
            (9, 0x1db580, 0x1db5a0, '8df4a9fbab60f82954621912436de46a91c54d8681fab60f7740e135a88cb5fa'),
            (15, 0x11260, 0x1126c, 'dcd37c4ac9c6aea4da9a4a981fce1918d46601a3b5a228d5aa5ea201e6309cc0'),
            (15, 0x4778, 0x47c0, '758c47b2f8c83ae32aa792def0dce1d739bdc572addd2c09048a4fe38c069447'),
            (3, 0x2c10, 0x2c78, 'a222e9a37aa3229286cf98ad3803c5ba0d886d941e5309a1cf9aa86caa8b2b17'),
            (3, 0x71c8, 0x71f8, 'f2cf03e1036953696836d605e5e715d76aef044851d08495eb52cabd00182444'),
            (3, 0x945c, 0x9484, 'b6ff35751ad5f69db3e882d3b7ad9cb62c51de9dcce82f25720cfc42387ae246'),
            (4, 0x193c, 0x19ac, '0d15d53ac007d72cc71341ff7f2073a17873d877ec5ea18f13419147cd445413'),
            (17, 0x2b4b61, 0x2b4b6d, 'c2fd6d494efc2155e204104993b84d3909c04417fc87a90fa1c2f8b782ab75ec'),
            # GLINK client records, pair-register RMW and TEST_COMMON dispatch.
            (9, 0x1db240, 0x1db280, 'af9bc46a5894fc9bbc413a70249819c959de50ea776e2bf8b425aca6e00938be'),
            (9, 0x1db304, 0x1db400, 'd1ba5dc5d1f906effe8470145368f5a7da1af000b797a152eb63582759d577a2'),
            (9, 0x1db420, 0x1db430, 'ffb9f0d90df1f29fcebf1c92f507fbb541efaaaa7dd2d801bc9833be2c880fc2'),
            (9, 0x1db530, 0x1db580, 'e41bdb99ba4cf079905970b6bfbb7a7933e0b550f6c9987c3b61faa175598f79'),
            (9, 0x1db5a0, 0x1db5ac, '190b73c79e99b3941a3e8f3737b2bfcb483763c3ac2a042716bd1da459266690'),
            (9, 0x11f840, 0x11f858, '905319409dd4328bcb7bd7cfa85b0e70777dd35f44c52bbe46b4c4279505c3cc'),
            (17, 0x1f3e54, 0x1f3e78, '9e86d12a32e049a50fafbfc4a020d906b76ddb9cb64b53d6b3cee8eb1a84bb12'),
            (17, 0x1f45d0, 0x1f45e8, '351e22cb216a2952d70b5458cd121fe407abf224284e53354c5b7bcd6fdd7206'),
            (17, 0x1f479c, 0x1f47b4, '819bc6a0410278cd9d46af7d3b87e304ffb03b81dadf450d04f1e19237844e10'),
            (17, 0x1f53ac, 0x1f53c4, '70c5d799ab894ce96db6cad7bf5391ae5045e11df13fe7b2f28322b995cab674'),
            (17, 0x22874, 0x22938, '831d8e98b08db49b9c30aa907e5e83fef58fdf31b371d047041fee3d4c3184ca'),
            (17, 0x22b3c, 0x22c3c, '60017302d405d0397f0b80947a2ef59fa0d77cbfa1d5b939bf152a174330c573'),
            (17, 0x22cc0, 0x22d0c, 'f80ec2938b1ee6e660dfd775ac56f9e6652ea25870ebf1a79bea192cdab8b305'),
            # Captured GLINK arguments, block read paths and named object lookup.
            (15, 0x7e34, 0x7ef8, '65175a89cc71ad1e9be2aa7bf49298d1ac3234b9ce37fb90f7b6bf6d6c905753'),
            (15, 0x71ec, 0x7268, '414a3c8d2ebcef3d43f3f08cef3918829c94ce7af379d3a21005011adac19c2c'),
            (9, 0xd7d0, 0xd810, '5aa4de7a30aee5ee7d0be66467f9672f8e0b63875da933979f38abb13bcd0e81'),
            (17, 0x835a0, 0x83624, '89041c75d4f26d487156dc4868d8d4f2deea42073408d4fb484dd377e554f7ac'),
            (17, 0x1ecc80, 0x1ecd90, 'cdd9456d08c1fd59d03790aa26768d72123bec264d14f2fd966050acebb4e2f4'),
            (17, 0x1f77b0, 0x1f7838, '17c7738b4e4c8f344af4d1f338f13540d06a05cf78d5a420b49fe86752d2ffcf'),
            (17, 0xb9a98, 0xb9c40, 'a720057bd3e7febf5b21c5cda99cb63cb1a181bcedc52001ce281aa16312049c'),
            (17, 0xb9d04, 0xb9d44, '73859addff3a3b905051f02a670d2bdf908fba43469abcbd2abef4010ff580a3'),
            (17, 0xb9e9c, 0xb9f2c, '2c8a6b8da0f27f7c6423e6c64a81e364cc5f6bab8ddf78df62bf49d31f22f85b'),
            (17, 0x22620, 0x22780, '306e87cd359962a27f2a0f2490c143f81b23719e6cd51e03d6573ef90c1dcf3f'),
            (17, 0x22974, 0x22a54, 'dee256f56d79b2d131331331d818e8a324e6f96960b300d0dfedbf4ae3e7695a'),
            (17, 0x22d9c, 0x22df4, 'd1be0a622de69b3ba9a9723ce50f5224d25bb97b390daf545b7d685560716a03'),
            (17, 0x190290, 0x19034c, '6082b9c144130eaec575e9a3cbce4bef50e4c76db5032964107f77230654ddf7'),
            (17, 0x190534, 0x190578, '0ada6b863f5cc08358f5da3f3a2f9415a36ae9ed143764d274e8c2adabfa825a'),
            (17, 0x8134, 0x8140, '735f199eaec4b3eaa377ab36e22c6cde4a8267f7832cc386a20a46eb059f456c'),
            (17, 0x846c, 0x8478, '0d69d223f0ffde19021a0a66ae888da6bbb1ee71d9d35ecdb448d1d72080a97a'),
            (4, 0x5b28, 0x5b68, '22d1326b13d8c9f38bfebc1d4a5cd6e5488ce1f860d0ee612cfd8e20d2fb23a2'),
            # Trap 28 operation 5, physical mapping reads and named-object aliases.
            (3, 0x6540, 0x6584, '056c13e192c547af0fb82195cd80d51f58a8d8bf4b3b93e5cc628932287c5bf2'),
            (3, 0x67a0, 0x67c4, 'f441b713fba1c70f9577649b98492a247c7d06a0311b991a64b1e55f29521551'),
            (3, 0x69e0, 0x69fc, '91b2de006a4f82f98c517e835f2aa2fb31b01f96de6392fdd05c02177bcd8e35'),
            (17, 0x197b80, 0x197c64, 'a2e2a6c4118887d89fecc5923b5449d55fbd42b9a60fa845bbede20fdd52ac68'),
            (17, 0x197e2c, 0x197e58, '6a74ca451beb856a5a2dc9ee4be9d0c389f6da3effab3b1c2515eae174ab64a5'),
            (17, 0x19944c, 0x1994a4, 'b26202d696375273ed658a5b0c8c8c591ddd4b2b32d7b1c0acd5fb7e70a6fad0'),
            (17, 0xb9ee4, 0xb9f34, 'a69138a2075f9187374ead82fd6ec02a0a34aa2d096de517ae8cfb6f5cb56db4'),
            (3, 0x30d0, 0x318c, '2da71035ded131b6235b33ed51574d91538589f56eb00b9ecaaf440fbe7129f6'),
            (3, 0x3240, 0x326c, 'c7fef519573b32d762f189bc9eef9fe0ecfd4721bc8ce8b56a550edea256b856'),
            (3, 0x12fe0, 0x130c0, '6080dbd31501c87f3b2c45424be2d7eed28c25d0c648c7587cfa05cea147fb9c'),
            (3, 0x14854, 0x148ac, '54db1929f16c0e58459fb88c0d9adb4e813ddb8b23b85ced61da5d501e67edb5'),
            (3, 0xa3a4, 0xa5a0, '248d23eccdabd8de59179944a3514877a595692c2dc38a6a6cd6f9771d268fec'),
            (3, 0x10800, 0x108c0, 'fe6aac4d7961a02aaa0e3ae3402aac19a0275c73d7d01a9d32afa366d71419a3'),
            (4, 0x160c, 0x1618, 'c84643f917109bb6b6bc7df1c040c72aa3552793561293824560103499ba721f'),
            (4, 0x6bc4, 0x6c80, 'b4277f0a9775b3ad55a75f05b6481d603d3eeeb6c351afde6225a21c542bb9bd'),
            (1, 0x51bc, 0x51d4, '8add26378fb7eaaeaf45e1e88b1b2d06378486ceb1cb822530bc8c5a1be33973'),
            (17, 0x197c64, 0x197e2c, '0a0a53c4cb382b50dcdd1e35d7ac50fbc82a5c0427b0ab471102b029fbad497b'),
            (3, 0x38b4, 0x38d8, 'b0e837e153fa49185662c5b01e76da7c5a80f82157a99a970929f475b4c8e165'),
            (3, 0x5ed0, 0x5efc, '13122e425211ed8b7acc23c8800f5886eaa4156f5d46bad88ac96ca0c83087a1'),
            (3, 0x98d0, 0x99b8, '4c9b454347ff4fc57c0846fa8ce9aec4c436d59f4d8c358e854c5b74eb9dc81a'),
            (3, 0x9bc4, 0x9ccc, '1e2d600510440b0d86fa5ae54bef19e454c2978cf1b9acff1f3613e9efe8ff06'),
            (3, 0xba00, 0xba60, '23eb277f585244ca39b68c90fbe2e509661eb77505025342c71826b054e1dfe1'),
            (4, 0x260c, 0x2628, '0f118556546a3d85302a5ea73dabe3574890a93096209ddee0d5463241bd1455'),
            (17, 0x23608, 0x23620, '8e5aa34b607d0b931d2c4da3b6a5ee558029e8f2bf2f127dc8732f9c2d941f69'),
            (17, 0x197b30, 0x197b7c, '5fabd8736770e48926fc871b16c91a35599588bcdcff53af1cf493e21bae015e'),
            # TLB free list, priority changes and diagnostic method 276.
            (3, 0x9550, 0x95a8, 'e8410d454903407e98d23cb222eda40f6ef0410bbfa262ad46682670bc9a2632'),
            (3, 0xce98, 0xcfc8, '4b56a5d19bb2bb45e18b72c60e7dfd272738156cada44ff981ece344923828c8'),
            (3, 0x3170, 0x3300, '40aec23cde8dc10130a901604873a9f3c5ba19a14be76bf0afd7ddd4c5741ff0'),
            (4, 0x31d8, 0x31e4, '2d33ec9e7e602019497533a11ce402fffa3730b0d5f7829b1d4c9a2fa14b85d9'),
            (3, 0x9a90, 0x9bc4, '076cc1df7d30545f6f9671413de6494774b15a99fa7fe5a74cc4be48198e72c3'),
            (3, 0x1a4c, 0x1a70, 'df24ae2a7d04008783a8a706ff266287d3f10ed7df9c7f4e14db382d54453e6c'),
            (4, 0x55c0, 0x56ec, 'a18df25fc751e9ddbeda0883ac9c9932627e809aab3248559a35c454943ed4fa'),
            (9, 0xeca98, 0xecaac, '28b8e648512768b087f98bf9d43090816bcf7853de73e9d4e0b85c156fb0bbdf'),
            (9, 0xecc9c, 0xeced0, 'a3e34b0945f320a1b3102ec1bae903e4883c1203e218980f985e596889e41171'),
            (9, 0xed61c, 0xed630, '9cef1107a5efe6ae992472e271b33fa72a7f61c338181d7df8f0ad1aa5d9d151'),
            (17, 0x25070, 0x25098, 'b616c4edc32c954348e0a1f8bb75abffb3707e6d07415d4bae810e9bc3d15276'),
            # TLB slot release, queue selection and method 276 handoff.
            (3, 0x9e40, 0x9ef0, '930b41f41a2ab95f92971f68ab9f44359f4d90be1b35cbc431feece6fb95aede'),
            (9, 0x284e0, 0x28528, '3177589150b976841da18ff1c86df548a4ebe0cf89d932e002eb6192e1bf71d9'),
            (17, 0x19567c, 0x1956ac, '461f2f4e35295735eb908baf94b97359225123ce10ec0146c9d74da047fd3097'),
            # Context selection, conditional delivery, TLB lookup and thread entry dispatch.
            (4, 0x17b0, 0x180c, '3d92f35b8242fd9451e43fa7ec4c79eaa5700f0e4a2177f195db1a559f02e123'),
            (4, 0x1834, 0x1884, '39675f7ddde2cb51005520dfd08d574105e8978b1572efc25c53d64d91cd14df'),
            (3, 0x4838, 0x4868, '39daa14ec159a303b560272eceb69014ab9de3593d126e885144396e531c16f0'),
            (1, 0x2eec, 0x2f18, '4f0fb70bf76fc817958f4f8ac28ee081941a456f9282d92f088bf20d4ae459fa'),
            (9, 0x2edb0, 0x2ede4, 'bde5ca8d01d127c939a91fdf74a9b18817b7c3fa4e8ad5b7e021c215bf904928'),
            (9, 0x88ea4, 0x88ebc, 'd33621d61ccbf3c199d315dab60b619d726bc655d892651bd9efdfcf07debabe'),
            # Continuation save/restore, release gate, TLB query and alternate TEST_COMMON targets.
            (4, 0x1884, 0x189c, '3bf312e6e0e4284c93689fa717e50ddadcaa7d5ddbdf70ab9434ce9db1e4722b'),
            (3, 0x5a20, 0x5a68, '3dc7801d3f3f97673f44776bcc4eaf74ae1f2d79e498ee521436306fd0aed190'),
            (3, 0x1650, 0x166c, '69e7ff38998160f6ceff9983da9e2112740e67a6d803a40712501341c49fa90e'),
            (3, 0x9cfc, 0x9d14, 'c926c5eb7e98c4761b86b0fef7972373df9a5c8c8d9af9bf1780a2f007dccbfa'),
            (17, 0x197d88, 0x197dec, 'a9a792dbf2c20cf000697258bdb06b520c095c84b5702a1ee1f2e8d7a782af20'),
            (17, 0x23838, 0x238bc, 'ec231051fa8feb743d791e5d4f3b2b5057e4f6012e297ea8980d78fa107383c0'),
            (17, 0x24908, 0x24960, 'b37e02dc4fc4f3aaabc5f7cf3922abf86ec801523c848d4b8d8af18212c9c5e6'),
            # GLINK revoke waits, request worker, named objects and thread flags.
            (9, 0x8853c, 0x88590, 'e6599fc9ab679322a59a47e99d27c34bc6b33ae757cf6f72a9f2b74d0ad1e6f1'),
            (9, 0x8ab6c, 0x8ab7c, '2b93a37a252c4acb60488f1b180a9cb7b298b8f838f891b8308c5723e3cd0b89'),
            (9, 0x8aa58, 0x8aa70, '254c76a5503f4e8278503204f9b844b0e650cd338339e40cf9186205e1e2af4e'),
            (9, 0x2e52c, 0x2e544, '2ce9c58f044afab0a226aebb198db16d5498fc8f93622def3317bf9dc8ded347'),
            (9, 0x891f4, 0x89264, 'b9b576fe7939c8a4e856c2ff17fa3e7b69b73dffdf38c88df76df4328ed0e68f'),
            (17, 0xb8c40, 0xb8d68, 'fd4558186dbbc68cadf595de07dfd0cd715a558d70fb2b68942696744f5b49af'),
            (17, 0xbabc4, 0xbabe8, '33e6171f231d6f38f7cf206f464331666ddab85b7d4d9cf51b5fabf0b627a83a'),
            (17, 0xba920, 0xbaa20, '27da961e1301578a53e212faeda5922cce958e903c094863cd4f9eca2ada8482'),
            (17, 0x22df4, 0x22e78, '582dbc39a6b49c5d23fac5af78d65ae34e3fb4a72c2a6605bff107cfa05459ba'),
            (17, 0x23640, 0x236e8, '69c6b8934bc2d19d7e7a1f957d0f41a7b5cb88f1104d13d4a646993db119f01d'),
            (17, 0x247b0, 0x24850, 'd9f2191afe3ff6b2770a95c5195adaab23e4ef580648af7cfa110b18d99bc5e3'),
            (3, 0x3dac, 0x3f1c, 'd25ca346cce049966ea0aa4d8bb23c8d2d3f9a65e7efc7fd21b0e2b317df0a8d'),
            (3, 0x6584, 0x65d8, '1b33cb58ba4f4b688e7b20a9f50d55f8759ba04f8d6018ca59c7de0d90f37350'),
            (3, 0x12fc4, 0x12fe0, 'd83748bbc2538429f1511cfbe79b0501691215309763b7c61b5d9162e2298f64'),
            (3, 0x132e0, 0x13314, 'f20a16643d7d1685a654027d0e3d77393eef87959a1b644428ed573318accff1'),
            (3, 0x13790, 0x137a4, '295b795cd2d4bd380897cbb9d51fa07d9de6c4964a1bc06bf4ab2add7ac0656d'),
            (3, 0x14964, 0x1496c, 'd53b0dca79e226033dbf60a45e680f1419524caf1b727c58c2eee407da573a69'),
            # Last channel put, outer RX loop, pair links and third-entry no-op.
            (9, 0x964d8, 0x96514, '3d8997ff31d73c742fb142ae9bebac2d20825fd2d4cacf8224a697df1571156b'),
            (9, 0x8e11c, 0x8e14c, '653ad6bcf51d01f913ae2cde3dc097e153c5a6c77772a831c14f42be2287f3e9'),
            (9, 0x204d0, 0x2052c, '5e9e2db48d3fa8b2930e611245bae1435fda736e772ee1e18e252ff19c4bc149'),
            (9, 0x2067c, 0x206a0, 'bd283661c3f197dd9257bf444ee57b7dd8211fc324a4ed4d7733d06c2cf4720c'),
            (17, 0x1f2fb0, 0x1f314c, 'a8378c22787c0f32130f4418d37b58bc3d561dc4fbb46527a68470b6f80b1343'),
            (17, 0x1f5c50, 0x1f5d14, '982c5aad27d5cfae6c40d2157593857952163e73aeb5d5003ef64b98b34b0c3e'),
            (17, 0x1f4d30, 0x1f4d50, 'e29f48f80c47d608c622a7d155357b5ba3bb6962dd59fd829a697ae18bb0d20b'),
            (17, 0x1f09b0, 0x1f09b8, '15f9fbea740b6c9695483a34491a4aec8a5da36290f1c43d3f548601aaa6292b'),
            (17, 0x1f0a98, 0x1f0aa8, '0a9c986a812636e9f0643de8623e35c04b70ad663737e19403a6f482bf123f6a'),
            (17, 0x1f0500, 0x1f05d4, '243f4fa4ea032f4ad25c7a57e32943cf900dc6f6d0de89a77f2ee653c1d81c06'),
            (17, 0x1fa9a0, 0x1faa08, 'b7629ff52a48e6433308cdb7ea8e2526b04161a1e4ebfdf27268c10f1a8f0aab'),
            (17, 0x1f9ff0, 0x1fa054, '5ddf4ef27bc9e5abe28e488c71f0ea0a7583e4b79136c5050cc0a824453676bc'),
            (17, 0x2b278, 0x2b2c0, 'a440ccf474322cd963ae139562187150012a67526571d3c9a5fc6ba73271f80e'),
            (17, 0x2ff0, 0x2ffc, 'a8e145543b63d905bb7b984fb4567d9dab1295ae706419c719de7736d9ae2658'),
            (17, 0x5cc0, 0x5d00, 'afd5ebad1ae90a768adbf865d2a9a9b05b0a8c3f2bcc6a2f18207fe0cac2c000'),
            (3, 0x9484, 0x95a8, 'ce7e4dafbee0f5ae03b5ac5053ae9b11873336e957a76547afa28ea4f2658ec7'),
            (4, 0x20, 0x54, '07c2824a68daaedf8e858e4232a6113ef9a8fc683f2f8a2137c1905462c621b9'),
            # Normal TX worker, shared read cursor, blocked sender and wake callback.
            (9, 0x8e390, 0x8e408, 'e256f50a1c671ada913d38d11f1f90362930d6c3217597eebffe2bc11cf22eb2'),
            (9, 0x92790, 0x92888, 'bd8c472523cf83c18be4fa031aaa82a78db6367cfd4e504097e8e246a7a5c4bd'),
            (9, 0x20374, 0x204e0, '73aafc859d12b209efe71b896b92c9a65b7e15a6389b8f60a88a814e92f70c3d'),
            (9, 0x205dc, 0x20668, 'a0385497927fd434fad379a5557c5870117d617ac6432d47cbc1f8e8b07259f0'),
            (9, 0x1b064, 0x1b0d4, '41f4d43590dda3400b3b17ea42fe518c81471f9b542fdbc0ae42a1a7cb6d3113'),
            (9, 0x1728, 0x177c, '30f33d20a32290bfd33410c5492ade61c295cc3d9de0c5e38f1adc2b74bcab6f'),
            (9, 0x1b7ec, 0x1b84c, 'a0571ebb4243931b933b6ce9189b82e0dd0678b433f1d9f25bf55f82e84a4466'),
            (9, 0x2eda4, 0x2edb0, 'afc6f5e4ee05a86ccf42491e89ab7bd7e1f057d961cd113aff602b6916860cf9'),
            (9, 0x1f13c, 0x1f150, 'e6f5174cd48a2c3d54c895742041bbef4514c497ccaff40e7b0cff488dda5c7a'),
            (17, 0xaaf10, 0xaaf80, 'b7281249970fde131940744335afec3b042d42fae4a39b561d847e174fd166c6'),
            (17, 0xab0d8, 0xab0ec, '9a9c6728544fda5341aefcd8c923078c393936d0a402e71e1cd3e06c48de35ae'),
            (17, 0x1f9e4, 0x1fa04, '1dbaf1734267e6a70b0d23b87cc429f22608470bb82653670a92d9ea06092e37'),
            (17, 0x187e4c, 0x187e70, 'fbbd39a3dfdee3077057324ab297663c42d43d64deef54e4bde7864681437b7e'),
            (17, 0x187fd4, 0x187fe4, '7d066e1aeac42059df7969c53a0ab6c5cd58b0d9634092053e47af6a7dae3db6'),
            (17, 0x20bafc, 0x20bb10, '387fb74dc0cec069bd78d6a85b8deecdec6c9fd792debd5ad2d00c3d30774a3e'),
            (9, 0x96180, 0x961a0, 'e454bc3e3739a56fc4f1e7a74b3fc3d7875878fb96a4375c3549d499fdb00bf0'),
            (9, 0x961f0, 0x96230, 'a291061ed29b1beec42e5ff41cf7a802897d63d697def9d5ab8ddd64b1f82c56'),
            (9, 0x96314, 0x96324, 'eb036d964794d11e1993dc380af1708be96ee5677952feb8d2bd72d41ab897a1'),
            (9, 0x96418, 0x96458, '015ab04ec93bf577c91a81c64ae2d047a82ad4f4d8e074915e6370e97abffb03'),
            (9, 0x8ddf0, 0x8de20, '7d7946166dbc772b2ea1fd6d4ff36ea056dfa8218d478b938a50e591f294e8ae'),
            (9, 0x8fb10, 0x8fb50, '4f8379f18fc8c17296e712554c6a70e0654aee40322aea5dc0a5405ecfee4f85'),
            (9, 0x95e8c, 0x95eb4, 'fc8a548947c4227f96d79cc46812cec2351d227543ae40a0042d183190069ad3'),
            (9, 0x137b8, 0x137c0, '927903cc650d8f5725812221d1e9e605a8fafebe32d3e5ff31e6b8730f421ad5'),
            (9, 0x2f974, 0x2f9e0, 'b3a00672f7848f2fc77ebafa7e46343d4be0bed88f1ae7da014b6fedb48bf609'),
            (9, 0x1b868, 0x1b8fc, '222369f941a01a517a470b6c10ab3291c58917c805847f0e6785e275429b3f63'),
            (9, 0x96540, 0x96590, '0657ff7bd0bbb14ee0e4d9b8ec1956831e9e880fc1d698250689b06332b494ab'),
            (17, 0xe9eac, 0xe9ee0, '5024d7ff9ca6e80744fe84437218a71311a274600b9847091a1f828404d66c51'),
            (17, 0xc97b8, 0xc9810, '7b7bcd60d292c3820f2bdc66fd80bd4327a0b55c37294659824d4a6704266fec'),
            (9, 0x8e330, 0x8e344, 'cdff74716086b1b72e7b3db0cab6e2b1472c15ca7d27385bec0aabf4c9dcebc3'),
            (9, 0x963a4, 0x963b4, 'caafb6f3e2643478f67ddfffbb35df7e303ffa1de32ce4c325469093a2cccef8'),
            (9, 0x964f8, 0x96504, '8f25a511ebe10e225942f9c2d2a92e585e938efbe842adefd2d3a1f0f04379d4'),
            (9, 0x1efb8, 0x1f140, 'eb520a9fe7ddcc904b95b006444c1c35fcc3c035bedc584e70a130a0a6e67b22'),
            (9, 0x171c, 0x1728, '285c9c74cbeda3b11d01a403d3b76f9d22697f67d3dc2f2c89dcb34497a7a3c6'),
            (9, 0x1b194, 0x1b1dc, '5a61fa130a031322621a0ef77e9586c15c682e61c60e1f5f31bcd416ee37d1cb'),
            (9, 0x20a00, 0x20a30, 'a10e14aae8fecd81de3edb9b2f580f5fc9b2311a5208cc868681a815ae61f1af'),
            (17, 0x8ec98, 0x8ecb4, 'dbbbadbf2fac9e8b77e3146c023da8507b6c00d0f60608266d8a0f23751552e0'),
            (17, 0x8eef0, 0x8ef0c, '3e7a0af8d280db4a2a6a8c6b6e22b41378cf02cf38ddc9139a887c28509c5e8e'),
            (17, 0x8f144, 0x8f160, 'dbbbadbf2fac9e8b77e3146c023da8507b6c00d0f60608266d8a0f23751552e0'),
            (17, 0xe9adc, 0xe9afc, 'a8fef132bea52d4bbf710c0f4364f7990e256080bab0d18328924b51ff82c04f'),
            (3, 0xd860, 0xd8b0, '8ef341478e13f29d71a787e2b638d87509370a976a063a3dbed0b9b43022d4b5'),
            (9, 0x8e428, 0x8e438, '131a7383ac39acd6938e87283bfc8b6724020a9d346f4c224c511ec21b1e9019'),
            (9, 0x8e5a4, 0x8e610, '013fe2cabdf77480efad0c2d5c770f1c332202f776258233ad28ea8561678578'),
            (9, 0x1f1bc, 0x1f1e4, 'b1e23fb96b280c38f83c50c028e559260dc97980bd06a26f974722e5a7d38d36'),
            (9, 0x1380c, 0x13870, 'fbd1151a8f5661b40a6edb59a35b7b9a7226b3ebc79c01b6f0a7e4e3da5605f3'),
            (9, 0x2f7e0, 0x2f850, '7046b83193aa32bf6386d49e4d0ce657340e4bae449774c313826c753d4bbb42'),
            (9, 0x14ef4, 0x14f30, '49c9e87db68dfa31bdc029875f1a12e6a4b630c6b9e7294fa1647c84f716312f'),
            (17, 0xe8708, 0xe87a0, '4b65e4599f3509c6ce73f59ced83f307c06e96489cd28a22e7f1d56672444a6d'),
            (17, 0x1f6588, 0x1f65c0, '9e16126f5316f3b2a47fc0e33452c53937b15490d0f2ee73e476e81a68efe7ed'),
            (17, 0x1fd8d8, 0x1fd910, '70a987e16db3b49403cb97065563f26157d0552202ec7ab45885af19d39574d4'),
            (17, 0x1f0928, 0x1f094c, '1cc5bc69d9daae7e24e742b1bbdf111b8b86b8e4eab0824cb904466c942150ae'),
            (17, 0x1f67e0, 0x1f67e8, '817b5e458dac649cbbf39cc253ac12afe3a53f178d866bccec5c277ddde92364'),
            (17, 0x1fbb28, 0x1fbb30, '5309cebcebbae268deadc64f7405aae76e4f172b4cb82d28d972b445a6f2c529'),
            (3, 0xe8d0, 0xe924, '433a22a9286ccf7ee56143a54835314d29848b2da7ae81ab0e0ddb5c778d56e5'),
            (3, 0xea5c, 0xea9c, '0a740867aa2314f4cea90d7ae4abc158041ed0e1df0dba41d0f75ea6a0865e9f'),
            (3, 0xecd0, 0xed10, '6f20fe64aace5f0eb4dfec04eb9693747f247c675c29fa0ea151ea05b6284e86'),
            (3, 0xf330, 0xf3c4, '224dc6a764a03ef32225454a980da806ab8d57e9e21b1df43695cab159ca2463'),
            (3, 0x10b58, 0x10b94, '0b2c6a69b926c5b1bff19cd1cec06e63396295afb21d937bf1af9baa7386a1cf'),
            (3, 0xde74, 0xdf60, '8cab782d76ec80b6e788ac036a7013db2bb3c11be5cbac0045967604be32d757'),
            (17, 0x7e0c, 0x7e78, 'fff30e6e1eaf8d49fb5824a9dade9478c04d91ea6f370100d3bf1c184879995a'),
            (9, 0x707b8, 0x70800, '46cd5a11c6e49c6476094f209258be5fe41718c03e8e8e46da2865ce0f3e0b35'),
            (9, 0x101cd4, 0x101d2c, '12ddb33f4a850663d4730c0c749ab2bd8af08ccb2d5ff7f8349c22759130cb3d'),
            (9, 0x10114c, 0x1011a8, '3e527fe74df36aefd14d5d5102ff3233b234bf23d63b6a31bfefb584ac0e9476'),
            (17, 0x17e2ac, 0x17e2d8, '26a8fd5297a92b03be68d378bc80c56e5d660d22b8e2ad2211c8ae811eb83e2f'),
            (3, 0x83b4, 0x844c, 'ca4d6b7d6fe8261d653f54c7d81ce2c66a71f3faff3df3f9dfde79edaf7d4eaa'),
            (3, 0xd9d8, 0xda4c, '1884aed15f78a2a60e4ace1f9b1b90076a5ebe8a94b9fd0848f6ca1150777620'),
            (3, 0xdb2c, 0xdc14, '697689aba413af35c2929304798119b00657954931f16a2bb7c3c33d5e25e7d6'),
            (3, 0xeee0, 0xef3c, '3ebd2526fdc4014d783fb4eaeefa8d763f5f34bdfecb13f471ab463a408746dc'),
            (9, 0x12204, 0x12230, '82d9aedf6d9161af9257d023db207b8fcc4ad733135525888e9748e794bc2c00'),
            (9, 0x13018, 0x13020, '84a9e25724e33ee8f034f4c0d8b71acb90f7e9463e586c0cecc6cb25e71b8c43'),
            (17, 0x7234, 0x7284, 'b3fc518d061e121590c83967543b580f30d08fa0b43867e262985ac6044a814e'),
            (17, 0x1c8c, 0x1cdc, 'd943b87c776b4edc381ba597e83ed4cd757e036ea6a7a4b9ea5a437abf0b615f'),
            (17, 0x25188, 0x25264, '067f378fdff975ecbaca5242650156f99c30c1d32d71364bf098418879a550d9'),
            (3, 0xecdc, 0xedb4, '8dbae33c5ac522a7ad759a5fab24b14f540830ce313099dbbd1e466c0ec22558'),
            (9, 0x767fc, 0x76824, 'f1bb7c9c8dff34f927609642e9dabdb2a3e6593d49835cb345bba6a603fb0e98'),
            (9, 0x863d8, 0x86400, '6c7d4ebe37f05ff8223abb6fb440a3c92f2f222e919ebd75d9ab178fd948a89f'),
            (9, 0x14ef4, 0x14f80, 'cad59839c29bc46c57593d696d1a315b12732cd4340c0e563e753d3dbfe02aa5'),
            (9, 0x101264, 0x101328, '5f9024e7762c4a338240e428c1acd9dffb5650a392da4f0a582e118f30b4d464'),
            (9, 0x766d8, 0x76710, 'adcbe1ad4e0479f3407d26bba98e86bc9a95d3f1e07bd67e231c9871687462c9'),
            (9, 0x71280, 0x7128c, '432bfdba3da338f554b946a8ad27c2334f93ca535c9a45eb9fba6ae26a949d6a'),
            (3, 0xee48, 0xeedc, 'e3ff664a19d19f2c7c7e68e4878b696d1584d24a0ba3cdb626da08dbd146b173'),
            (17, 0xb262c, 0xb266c, 'ab4aa72abb93dee2b1e270bedc6e40b6b8f1d9632720366c8bd2738d6ce6ba95'),
            (17, 0xb2ad8, 0xb2af4, 'c0daf8eb953250cbb6a555bc0b885ab08410d6e1bd8a5466eaa32cde067c9fad'),
            (9, 0x124b0, 0x12530, '818bf2d41611da3f4141c1e1f3f4f1a0d9e95f11ea6444b59410d8dc93d1d637'),
            (9, 0xfed2c, 0xfed38, 'a18ecad4eab1069d1dec848bdf39f94e65da82bf17e820e4e65aa5f2c3375e08'),
            (9, 0x101464, 0x101470, '2c9820f2f3c70ac5908fe57ef4fcc7056388a2f6f4cbc0ab9ea7a9efe7ded4f2'),
            (9, 0x1923c, 0x192f8, '29b33c6345335cc42414b4f0418b2eca957531dbe229aa68808b96a9ba95bc52'),
            (9, 0x27a20, 0x27a54, '39bd11073b3c3b69a96a231a2db7363e7e214baafdc7bd9c163a95c3f1ab0555'),
            (9, 0x2a064, 0x2a06c, 'b20d2912afe96b5bb4731dedcfad4fb427193f53c5c45ebeee782b8c44e96e05'),
            (4, 0x2a4c, 0x2a70, 'ad45789aa246fce8996e8d1127f5328113c71795b25f0437003867975cba5f70'),
            (9, 0x122d0, 0x12368, 'cb07b14aa83252800f4e1b79777d6e10d2c1b7440554a4a55fb20a5c019c0c9b'),
            (9, 0x206e8, 0x20750, '48135ee5727d65db360a19b33d8b603aa25e253ea3ab36eef1574ddb6aac9544'),
            (9, 0x29f90, 0x2a06c, '9b95554f284dd81974c720fb0322cb6bdf0c52f887c52fb77df2246383db1f1d'),
            (9, 0x21e70, 0x21f40, '9aae29c646898cb2a6b79f04e7e3bddb0f6e88dcf835e46a2ae208f0937f7d53'),
            (17, 0xa7950, 0xa7984, 'abc65577bc76d9519347d5eda09bf1c467075a5eafc8a18202ca4fa0aeca55b8'),
            (17, 0xb924, 0xb93c, 'c931f5e35d3d2e6d490f3b8937f39c3c039b426e51b38ad586b79425511f596e'),
            (17, 0xb9f8, 0xba30, 'c6e418a3e8ebb459539c9464159a499bd9d8d8a109dae3a2d5a261001dcf88cb'),
            (17, 0x1ecb90, 0x1ecbe0, '03c556cbd2a0c87622416d07ad956450183dc11251dd8b2cb7c395929e2ed4ac'),
            (17, 0xa8450, 0xa8570, '4741434a506cb093735fa67c7ccf957b876275d2c57b74b6d025c31b904c921e'),
            (17, 0xa86f0, 0xa8750, '8f464cf013ca891c532f1ad6ffbe47883a632c36368f42700d27fb3556ffb25c'),
            (17, 0x17ca50, 0x17cae0, 'e8b8ff7a6103ef49b1c5ceb10de261aec215ea8adbc5a3213d1c3504e16e0235'),
            (9, 0x13b80, 0x13b98, '49c540e3dec9e552b29850c14451fd70d16845d190418a0cbdb03fe9e9280a64'),
            (9, 0x13ce4, 0x13cf4, 'e2449480ed9e618a8dffa8ecc6c29860f57ce902347c3112b6954de9a649de48'),
            (17, 0x17cdec, 0x17ce40, '9967f57fe27d99facbaedf07f71cdccb7b5ba4e317cdd8cc1951f627fae80d77'),
            # Trap 30 rollback, timer record origin, FCC locals and bus status.
            (3, 0x14594, 0x146f0, 'ec748b06848cab3213f663889739859679af9a77824cd9be8281e3f0c052e552'),
            (3, 0x148ac, 0x148c8, '82e7b535631101ccf7573535facba7b0767208af682792dda6f91d75b2fd885f'),
            (3, 0xbca4, 0xbd90, 'cd6eda5d827321e9aa9c8fdb1305697f0c63cbd7d1b87755a2c894a62f3e51fb'),
            (9, 0xffd68, 0xffea4, 'a216bf33799b6d9abd95b3e34f7f4a39691c348ffcf8b6effa368ba51edeb251'),
            (9, 0x12098, 0x12124, '8e41bbe8ce630078373bd72e2e071b8fa227f36c94964bbcaa5d3c7c68839eba'),
            (9, 0x121c0, 0x122d0, 'c9ed97e8e17dc6330028a9596442abddff4e23f57a5ae2c9c4bd045406d45825'),
            (17, 0xea60, 0xeb44, 'e277d37155c21a90a2532d08fad78325e9adcf1c10116168c06b85220e3762a2'),
            (17, 0x22240, 0x22334, '1612678736db7cf39a71cbc2698493d01986cb740c774b25b5afa542c9720fc6'),
            # Tree slot, timer binding, profiling ISR, VMA and request lifecycle.
            (17, 0xb262c, 0xb266c, 'ab4aa72abb93dee2b1e270bedc6e40b6b8f1d9632720366c8bd2738d6ce6ba95'),
            (17, 0x17cb40, 0x17cbc0, '17e693682a8c316861a43246849a902696bc2803fd14155bbc38ebc7270e1ab3'),
            (17, 0x1f6980, 0x1f69cc, '879e945b49d96df2ed2d4dfae3a84616ea57313d37ad7d7908d9ef24b1f256d0'),
            (9, 0xfeee8, 0xfef54, '0e5c04eb5caabffa4c06869cd083f57f41e9ace55d19203a79d824b2d122c2c7'),
            (9, 0xcf4b0, 0xcf530, 'f9e7137ccc883e07a4c0e8f5ef6c0da8498563ab18f1af274c031f07903d00e0'),
            (9, 0x1aa24, 0x1aa54, 'b65fa8d64ae789ec9ec70207638746a4da0b45f09080e320cc77ad233909cbd2'),
            (9, 0x764b0, 0x764c0, '55797dfdd874884efd987c9756cc1deab169dd863845365affd293a9dcdd0680'),
            (9, 0x14e594, 0x14e608, '7f29cc826d8be7a1e61aeac6accac2f8fb655e23eed0edc2efd8851a44b1d93f'),
            (9, 0x14ea20, 0x14ea4c, '3d0826b20dbaa44de7eaa6c8984c722c75c04a12352e825578a4b2faa0cf5e86'),
            (9, 0x150780, 0x1507ac, 'bc58117287878dde5dd22b8de7ce31f89803e4e642709a66a87483dcb3fcc5ae'),
            (9, 0x144e30, 0x144e78, '244336c103de1da20964bdbb0373b95313b4039034c8e0d561f67bbcecdfa8cd'),
            (9, 0x146474, 0x1464ac, 'd999c3126bfa03d2b39e9967c01a29dec8ed9d33985dac49f40c97675779e633'),
            (9, 0x1466b4, 0x1466ec, '064e760308e71917739db8599d8a556b0e9f4347f64ee18b668fa561b70a9b68'),
            (17, 0xeb44, 0xec34, '1e7f594b3e3b7e2c644cdb331f2ee35f6e74c43865693e60c046efbdfb428ad2'),
            (17, 0x17cae0, 0x17cb40, '6d5cecd20d5a5885cfa06cc47eacdaad9303277e3b34cfe3b25c5699c9bf3d58'),
            (9, 0x27670, 0x27730, 'dec3e8fd506e09e955f5d5bec32edbe91e8b324b3677149a655d11986e35b6a6'),
            (9, 0x14e780, 0x14e794, '5c4b0e708b82b68768d5fff349a48b2133a56ba026a64719c6105cdd4cfa05df'),
            (9, 0x2d1d0, 0x2d1ec, '9c3931b2d7a284667e33bc5a9446d94cf7c2dc8a8754142697806748a497167a'),
            (9, 0x146874, 0x1468b4, 'a0a42f4449724fb3271efd70256550d7e760d6912252198cbc8fc01b46221276'),
            (9, 0x1469a0, 0x1469d4, 'c0d7e44a6536aeb782cf8cba590b2fe7414073bb5d998f48c1afdfd6d08705b4'),
            (17, 0x1f7f24, 0x1f7f54, '013682dbe66dc4b4bfa93d3314393e47e602f229a450ad4cb56185370bdbb02e'),
            (17, 0x1ec998, 0x1eca78, 'be84dec8a1d59b6be4f76dc479d1c4ed3ce6daebbd3f2c3e9f0f187f75109f1c'),
            (9, 0x150850, 0x150890, '883cb491034f0e2ca46abeaf2e6ceeb0bdd13f593b3d6f1c35336f78e9c1d1ee'),
            (9, 0x14e628, 0x14e700, '0d429f983373ec63b89e11ddafbc4343864cb5db76a8baf3c019e06cf4d9b012'),
            (9, 0x88348, 0x883cc, '933fed649246c8f1f304754c52787c60bd53aa57817211edd3fc3b25e4584352'),
            (9, 0x2d1ac, 0x2d1d0, '1901f63958c89fee505d14f3d351ca14e3ad85cce9a91856e89e20e604cb0661'),
            (9, 0x29f40, 0x29f90, 'f5c88571754720958e17983665699553e3d48275153e6a44ef390ee31f860edc'),
            (9, 0xfef54, 0xfef68, '119921ace4b8b9db64433d020a3ab3f47a7e03f45fa68c7fd81c7fc40ecd6bca'),
            # Platform options, timer service, channel close and IRQ wrappers.
            (17, 0xb29bc, 0xb29e0, '1fc7a245a7c8409e6df77b3ab71faabb0b4b68de9f8d9c933cd22d98e8d89199'),
            (17, 0xb2ad8, 0xb2b40, '5de195d858e30e55ef5095d0da6091d97d49dafc53ffafd281da1d67307ef676'),
            (17, 0xb2e58, 0xb2ed4, '64304a0da1da7c3e52905ca82c806e87e19190c16beed4f6bf033710de2c3d93'),
            (17, 0xb13b0, 0xb13fc, 'bc053e19eb8ea9090da77fe51c23872d5251e26c6d4a0519fb95dc2702f22ba3'),
            (17, 0xb1570, 0xb15ac, 'f06b6066f8df84a425fada1114187998c1ce14fd2d66662125ae72bd1d9cb9b2'),
            (17, 0xb16c8, 0xb16dc, '08f075078933871d0284a8bd19997c0e863fc4a4a6aa9a7d7edc0aaceef7b61d'),
            (17, 0x17cd78, 0x17cd8c, '3fd2758a27dbfc66748c59de923783893a2d6e759dacc9b2f7036a1c6319b09c'),
            (17, 0x1f8d4c, 0x1f8e90, 'e0a5ac47736f129cd4d110c320970ec1ffb54634540bbe94e17603c7d43a7b37'),
            (17, 0x283ced, 0x283cfb, 'b95251bb97ee7969b9690e41cba1b5c944e67e5c3d11f0fc4a1dc566f6943cb7'),
            (9, 0x71324, 0x71374, '68219f34c3e756d02ad2fc73c05ba8bf45ad238101d669b97eb364af7d4e4371'),
            (9, 0x711fc, 0x712bc, '0f3931e9496681990334c50d8257784fe3556bc4f14e0a13a7d3fc22a9507e4f'),
            (9, 0x14ed54, 0x14ee98, '8b4b659b64e1807ec39251380c4334c447e477ce99b587707e0c71fcf3769053'),
            (9, 0x14f044, 0x14f09c, '6a60be0bb57b031b00874211584d34e818846180bfc1f6b429ac71fad222760e'),
            (2, 0x200d8, 0x200f8, '3b7aaf5ec6a9fda9fe3039419da8b4bb665bb538da9752814652f9ccb159f847'),
            (17, 0x25200, 0x25240, '8b800cb8f2ce779427be6c18da6b93eeb7ba999bad72f250e4baa2acfba2f16b'),
            (17, 0x25bb36, 0x25bb42, 'd2019d653b6a42c26860271a54c362a12482cefd2b8f61790465199f6e26a9b1'),
            (17, 0x64b4, 0x64e0, 'c8ef468028b44ebcd6118aefc6405cf3efd222dac67843b50c35784c1191e81a'),
            (17, 0x1f7e30, 0x1f7e68, '3ff60cd2ca03cbb9bfe099b8ccf5c79a70b70a65ffee13409bf8601225f2ad69'),
            (17, 0x1f7470, 0x1f74bc, '738729eb12a9946a5e239891064db768481d9d3c3d763e69d589e6a858c5c180'),
            (17, 0x1f8e90, 0x1f8fb8, '59686dfc7e8eeb4ef44fa44c626ddb7bafd854e9ba9889bd987c4711609b4d19'),
            (9, 0x101438, 0x101464, '81458442e48a1a42abf4abe7ab9bb0af963ccb22d2c59d94e2d4cf9a41638743'),
            (9, 0x14d68, 0x14e34, '1785b99772f2f7c4e1bec4d4bacedc303fddecbecd1717669ef31d261f6d4043'),
            (9, 0x6cf0, 0x6d08, '47117daba8477c8c956522d83ed0f862731d45d4441efd10ebd003dd4857c959'),
            (9, 0x101624, 0x1016d8, '3620db5e9658bfab22aefad0028b1cdb10dfba47673eec6a23ee42d275dd81b2'),
            (9, 0x185d4, 0x186bc, '68a980efe030bcae84908aaa16d7fbf45e0cb7f6d057f84e35d10cb77c8cd56f'),
            (9, 0x12ed4, 0x12f00, 'c8ef468028b44ebcd6118aefc6405cf3efd222dac67843b50c35784c1191e81a'),
            (9, 0x1a7d8, 0x1a800, 'd0f0152725d1357f0fcc5d07ede445456c747cb7463fb6bf883b2a37010a9dc0'),
            (9, 0x10eea4, 0x10eeec, '10903a23de5f167dc0e5dac7ad7ada3e64eded220bfbbc93cea91d4d5f51f896'),
            (9, 0x9e88, 0x9f04, '3b910fb6de77c3b713450d32b9d11f0958a307d42d2934d28fe2dd1576a771a7'),
            (9, 0x1505cc, 0x1505d4, '2d3fd88048beb94c5466475e4d38f86eb06c5ba4d5f186b309b7237c8e7e85fa'),
            (3, 0xf008, 0xf070, 'daf98778092baea68e9d3c54796f8b64859270d042a8d5272161347e9c958a3e'),
            (3, 0xe9ac, 0xeba0, 'd5647ae9ba8ad53f29ab5404374602792b15e3fc1ce850bd84edc24b8c271f39'),
            (10, 0x26510, 0x26768, 'da65d7707b3dd9c5a18e8ae33065d7af9bb6bb3a578f991acc90dcf8d31d96ef'),
            (17, 0x17cc28, 0x17cd78, '93d9f90a78b8f82dc43637aecc15c10506a61377377eb0e38622e36fa273d84e'),
            (9, 0x14ee98, 0x14f044, '2a0df2348eb0f74101ca55a58dd2c8be2d1253ecb515f7e884bd4ffae1d1d532'),
            (9, 0x714a0, 0x714c4, '56e3088ea8366a536c6a9f7162ceef00b04f0cdb9691b25c013657bf42a4ee60'),
            # IRQ selectors, request ordering, directory initialization and device 7 setup.
            (3, 0x1c88, 0x1cb4, '367dfad6812fca4d49f995e10e03244b313964be8914deab5eec7f8f436b98bf'),
            (3, 0x2088, 0x2100, 'e50b89da8b85888341e8e202292ef1c7d6bd0a71370d94c701b0dfab1b6ba6da'),
            (3, 0x2128, 0x217c, '258b5b6c2f0e11301b8c3a7a61b73e438c9678d776046cab3302a1d5c1f34336'),
            (9, 0x144be4, 0x144c64, '7aaa7f4b824905c0382b6b9aa56b1adc8f76a13ca1837a896d9a2ea7cbcc0e7f'),
            (9, 0x144cc4, 0x144db4, '4abe6125b148fef887c229a42ae97a136a12e95a1bd1fe0cbeb155b3cca5d849'),
            (9, 0x146a90, 0x146ab0, '2fb2ac3eefca1c1a5d6c805ade5ed12255ea393c0fc658f55c88ae2d4e786cfd'),
            (9, 0x1cc7e0, 0x1cc834, 'd35ad436538d51af581080dfc73d1b14aa87480a9bae1ca67583906ef46b40ab'),
            (9, 0x2db94, 0x2dbe4, '3a8a673a38d9e17227dd59eb2a731355e97fba2d5b83bbc23df427a4556c255d'),
            (9, 0x2dd34, 0x2dd50, 'beb6036c646a313e9083a5936205bc3a0d5b0089bc4b679542d603f1f6d8f8c9'),
            (9, 0x2e150, 0x2e158, '5118d0457c4b8bf7e39f06de3b588a26b44e338c7c56a8d48648fe03fb06866b'),
            (9, 0x7a7d4, 0x7a804, 'c0ef88c3a10e55c3dcddc1ad196f8e71ce24b071fb668436b2c3d7ea7f55ee4d'),
            (9, 0x7ae14, 0x7ae34, 'd22e6cabc921acb7ac80881e4ad1c9cb6e24d87b7c5de5736bf6a434b070b013'),
            (9, 0x7aeb0, 0x7af10, '908508417aaceea09a21caafb1414ee3e35edcc5ff42c3c4b35385b6d3b9f141'),
            (17, 0x24fd0, 0x2502c, '5ff411f250c2ef983e43dd2fea3ebda455d72d5c567b245accd9eb03f3bb9f3c'),
            (17, 0x80b0, 0x80f0, 'a3c49b87e743cf6c177f5939dd8dc0b61d6fafd4a28d56bf192e557c7b9d76e6'),
            (9, 0x29695c, 0x296968, '6c2e91104df639555c714351ea393aa8ce4554d080b24e41b5f6d4b5578f04ef'),
            (9, 0x1cc8d4, 0x1cc920, '4bab00ecdc838d265aeb3157e38fc79931afcdc4cec47bfadd78ce00baffbf47'),
            (9, 0x2db64, 0x2db94, 'afb3b9ad505bede6e834a3a9a406d688ac9cbea06695297139128673ab0b536c'),
            (9, 0x2c890, 0x2c8c0, '5ec32253ca63ac26956b62b0582abf8c8b73649d3bd996a2171061b933c0da14'),
            (9, 0x9e74, 0x9ea0, '996d9f50840c6d0cf823816bfd7d79efc1b821e594ef64852825cd43e2b2ae71'),
            (9, 0x2d280, 0x2d28c, '6bcedb632063c7cb9035b0c8f83e2f5f60bb9792e719ae24269b63d31e2c5386'),
            (9, 0x2c9a8, 0x2c9b4, '379c5642cfc59570098ca5ab3b5d9b7a5c7835437509eba266559b67e79e6b63'),
            (17, 0x1ef248, 0x1ef2b8, 'e8bada5844a85e1ee98c0cf0d93837bf3948468f58c8678029e5d32d64768611'),
            (17, 0x18685c, 0x18687c, 'c072dfc7f4ca6fb10610045dfbddb22f20500469e5d144c0554b268e7419982a'),
            (17, 0x19b080, 0x19b0b0, '5d669a275903370e1a94e2c63c7d2a4783f40abc7bc3da1cfed88840826234a9'),
            (17, 0x2bf244, 0x2bf248, 'dd0fe40f56e3f238b93dcf9ff5deab4aea93d053b60cd4b11a7c3125a195f4ef'),
            (17, 0x3080, 0x3190, 'f9245f13fae9375c908ff0ee02693c767474f1c462d32c9735556efb94e216de'),
            (17, 0x1031c, 0x10358, 'ace793a4caf23d3e19cdefa2c0407c0b42cb33a1fef1a53946a2a376d60a3a3f'),
            (17, 0x364c, 0x3680, '91058f2be8c5f72c6e04de5cd3d047e83b4343c30dc7c5abcb9500395d5e2cd3'),
            (9, 0x712e8, 0x71324, '141d0dc94c5d7682b6681676b24f937d1ac769f237a7d4c30478258f05048d26'),
            (9, 0x77440, 0x77484, '9890e971fb0b0bd945c878e5b6f8256be61aab1ab46ba94e2eed5ebff4c76f4f'),
            (9, 0x77b90, 0x77bb4, '7ab2062010dab35412a1fcda18c5d9f9c67403dc98a0daa9aa462b8e98051a26'),
            (9, 0x1cc834, 0x1cc84c, '79b16165bed592386bf3aad51f6876cc0e7256b8b659292832c6e5b266d48469'),
            (17, 0x48e4, 0x4960, 'd2488da208acbc5affe78cf39cb3c91f941ca6a4e138e4430f0d553d7a0c1f5b'),
            (17, 0x1f6974, 0x1f69cc, '87b49ba272d9b7a889a98ab455784beddce95c9d5dd067060a34f80b9f624bad'),
            (17, 0x1f8ad0, 0x1f8d60, '562d15aa4d870f7a4b4518d74a463913e8c41a6e90b7bd2cf6c531b965758f3f'),
            (17, 0x2cc88c, 0x2cc8a4, '3c0fe110953a78d5df4a53004f127af3913c33d161aa496327101011429bf88f'),
            # Reply decoding and slot release, GLINK unlink, config aliases, bus teardown and IRQ reads.
            (9, 0x1472e4, 0x147394, '00a8b03c261fc2490dc98613f4b26cf13d9f6aa773bb0b5dd331ef93f76fee35'),
            (9, 0x146628, 0x1466f8, '28797cc24b76a4058ff04c55869a9b27d4f54fbb22d9251f4400e20d406fd515'),
            (9, 0x144de8, 0x144e7c, '1bd4345d4e5ca2eee989e6ed51b56f01684c30db4c325012c720c7633a6c5a17'),
            (9, 0x146cb8, 0x146cf0, '5e1efba698fc195d1e6a3b19857e7929c93f05e027c48dfea5746436a43a40b0'),
            (9, 0x150670, 0x1506a0, 'ebc9463add89544c1741fdcac0c3017d41d0ab21654643b385b8fe5969c884a2'),
            (9, 0x712c0, 0x712e8, '894cab7eb3bf4433160fd6e93646516943a9bcba175aba0ef379171e2c16d5c9'),
            (9, 0x7145c, 0x71490, '43c023661a9224e36edcd1f55cd86d03e1e7b28e50509b0c466dfc7100a7267b'),
            (9, 0x1cca4c, 0x1ccae0, '905e40acd21792e823e3ceab7f175f28e8f7baaa3a4832488cdc1151160e3e9b'),
            (17, 0x1ebf00, 0x1ebfd8, '69410ca455ae550c814e4cb7bf4f7f69430e2298843688a01116ad4cdf33430d'),
            (17, 0x250e0, 0x25188, 'f9f27cf8282b9a7fe4a96301da721aae083a6fe986c5a7f4119e1b83243019af'),
            (17, 0x82420, 0x82460, '3ff83255b114a43a4309b241d8d1a033b7a29184fbb7802c2bddff5772f65358'),
            (17, 0x19c230, 0x19c270, 'cc4b700a38b5e712276adfadb054ca918209b01e8cbf765597bdada12057820b'),
            (3, 0x2020, 0x2044, '7aaf299d8b9e6129b9d9557820e29768c6679ee37c909fa1bc6e56900059430b'),
            # Alternate allocation, controller byte forwarding, heap unlock and IRQ base publication.
            (9, 0xa4168, 0xa4370, 'd776e7f83153d3c0bf2b712a4f1ab25c2f60b56a907ec9fa9382c5fa0120d420'),
            (9, 0x39ed4, 0x39f90, 'e00ad7ab7ea2bc6e9510795d91a1b5109e1d23368a6c3042354980c5356762cd'),
            (9, 0xe170, 0xe198, '20e742a6302a882526b7a8251073b2f648e38646ffa8e797fdc5666d858dcb9a'),
            (9, 0xb494, 0xb4c4, '26138701b9a340e0afb77c7cb19ab29d1d15a12e57aa45b336e030d290f50657'),
            (9, 0x37dcc, 0x37e6c, '07d40b9aea4c21a0376de5f364dbcc74efaa4f734394bf611f6230c1597e3821'),
            (9, 0x381c0, 0x381d0, '463f795a4dc5e8cb1fe69d4a1091d977a4fb3b9649a1ec78827f75f1b3578ee2'),
            (17, 0x21600, 0x216a4, 'd4767715792b00a71ca5892b6850fdd63a86af3f85046ff1f5e38a691ba95103'),
            (17, 0x215d0, 0x21600, 'dacfd43256ab2a87068e0c6cce0c63ac92fdd33e8daacd18a5fbc2447d69059c'),
            (17, 0xa8680, 0xa86f0, '61d6f83f2ea09a8761372131da183c7aeadec45526f9f16e08959eb804aaa35f'),
            (17, 0xac8ec, 0xac910, '93f370072975aad24152eab9db17aabd614e3787df63d65696f29d5caed9d307'),
            (17, 0x2514b0, 0x2514f0, '8134d724075af0b351d1b0f8c7526c2b3c2fc144ad85581c43ad1983d0913cfd'),
            (17, 0x186a28, 0x186a58, '5d592b78a96f2a6b74d586949660744c585499f04041bbeb202563a96ebe0322'),
            (17, 0x186d3c, 0x186d70, 'c28ab0086d6bd1643cb3846bfb9539da43d3b1e91db41de381930d3b7b6e8a8b'),
            (3, 0x1c0c, 0x1c98, 'ac5c6829bc166ecfbf1a4edae9adb602b33f62850afcdd1b7cd9eef4e183598a'),
            (3, 0x2150, 0x2180, 'ee5939ce8ce97bafa56679a3a4a0dadc9016a63ea2d6f3bda2a2e8f6b7c00360'),
            (3, 0x2228, 0x2250, 'a69b74da64aec3386e94ce5e165c912a156bdc7071c892a63d309abbccbc4bf8'),
            # Item 404 allocators, device properties, copy completion, close RPC and IRQ bank write.
            (9, 0xa3d64, 0xa3e38, '81ad042f927a66933d5bfa3abc32063e57881293da18da2329998e533c933271'),
            (9, 0x234e70, 0x234e80, '00ad8bead8c23b2a59f0f157ee03028d7b3674f54766e56e64b6fb40a968f3a0'),
            (9, 0x234d04, 0x234d14, '7a13735cb14dd06c6a4c5a141de25c7b03e8f8484e69417ead5576e69ca21d0c'),
            (9, 0xa40e4, 0xa4120, 'a169815467665c41f521fcc6403338cf325b8c275b989bc4c85ef53f79c4d893'),
            (9, 0xa4894, 0xa4944, 'a14f860d435e8137f515b5c1d8dbddc21dfb373bdd1e5b43cfa0dd6ae2938cfd'),
            (17, 0xdcd0, 0xdd20, '24ae846620ef3a05f539ec3c7a4e6906e149f994960b51d57d4a317ac5da50f7'),
            (17, 0xe11c, 0xe184, '657762fe23ac37df5f59b55806a25769343e0226a38f6c8079a24eeacdf1268c'),
            (17, 0x21cbc, 0x21ce0, '77431840c3c15211bc1399d7b6dae4761e64c565a47534c05d3a7c91cdb878e7'),
            (17, 0x8df4, 0x8df8, 'c024d73d7c701c86f3a519b3036d8ec402d38dff37dc71b5eed8430f3ad13201'),
            (15, 0x23d4c, 0x23d54, '18a5ae5da0e346912fca48bfaee7b33d7ef60e3a18e784ebded0fffd5bd4f79a'),
            (9, 0x150454, 0x1504d4, 'd440a5a6e40e3b6934daf6f39bf8d27ad9533d50a63d7a1a7acada5794ddc58d'),
            (9, 0x1505cc, 0x1506a8, 'c3fcbbec5d1d597afb55e7ebcc586df6dfd2786643ab8659c592017dfe8e511a'),
            (9, 0x2db94, 0x2dbd0, '4a0670385f147b1d3a594710906d813fc0d5b8cd885e6391233d75f8cde94ff9'),
            (9, 0x2dd34, 0x2dd50, 'beb6036c646a313e9083a5936205bc3a0d5b0089bc4b679542d603f1f6d8f8c9'),
            (9, 0x2dde0, 0x2dee0, 'fce7532152ed6d83ebd769c435f8455cf51bda771923d2debdddae2a9a164e3e'),
            (9, 0x2e128, 0x2e140, '1e7fa86cd113bcbe83352c3850b0e9270e71d1a65493fa384dbe269b8e7b1a53'),
            (9, 0xd954, 0xda00, '9db1ceb5b18e4484b8722293dc6e62d4cfad9eff0fb3bedc498cf95dd55add1b'),
            (9, 0x147fe4, 0x1480c4, 'd4374f8275d03a137e9ad13e697593da5e666bb81cf45d22d5bda90ffeb3da49'),
            (9, 0x1463f0, 0x146458, 'ff8dd1ff51848230de51f455b65a40609a359e4d1002ac30753d8110a4a7c970'),
            (9, 0x146100, 0x146300, 'f09a7ca25b7d2d4d3d614a61aa223990df2817c8cbc2e916cc0e90332005aadf'),
            (3, 0x1fb4, 0x2058, 'eef2f87f2e0bf3fe59db3675fa96bac2da5152684996df88e9ebf5c073992a6f'),
            (4, 0x36d4, 0x370c, '5999c803b903ebaf49b0afefff72b1b4aeb8ea93148b66a674ec6db1413d99c2'),
            # DAL shared directory, SPMI initialization, alternate teardown, QDI and timer registration.
            (9, 0xa3c80, 0xa3d64, '0a9448812503fdbe571ac5618f1e3d61b50c2960c0246ecb84f4fa086910d595'),
            (9, 0x1ccae0, 0x1ccb68, '315ead57a55467cf45e316c2e0d599c23723c230295903c87c2671d492a7d812'),
            (17, 0x20fc4, 0x21120, '4933bc0ea8ab65118c285472b0422b0d619086bab450043706a6c276a87f8b39'),
            (17, 0x21460, 0x21488, 'f51ecb80af2fd396211f2be33f639edc1eaf377ba6c1762f5b0fe66de7e3d6da'),
            (17, 0x186d70, 0x186da8, '9c42a4566bc423a906b530e9665ddaf636395b3759d4b083ee718fecd56b758e'),
            (17, 0x186fbc, 0x187038, '72ad64eee25ac9c79d20a7417ccadf05ad99eee5fb490a4a4c8419e714974f52'),
            (9, 0x1503d8, 0x15040c, '21c1a2b9c92847c10229d11506246a0475f02aeac76b152e989aa900094eccc5'),
            (9, 0x14f288, 0x14f344, 'c0a6c20fd6539d8b46bd1d9d4680d329f558f47a07997bda99358e36bd5b3817'),
            (9, 0x14f3cc, 0x14f44c, '93b6dc3ed55b52dfd4e788173ab96fcf247e9cbdfffdef6adfae953f11e7a5f1'),
            (9, 0xd7d0, 0xd950, '6f2eb19a2f9c4fa9dbad997de174aaa8fd432245d3045bf4eba17571c003215a'),
            (9, 0x146048, 0x146060, '9e37f11b6e75c0502c7317c3150f3c2542f62c48badd51087453dd86719b271b'),
            (9, 0x1463c4, 0x1463fc, '36e8607e90342dfc6f1ba6da3101e48b6ee58c213e1fe97806ce2e6e2cfc6ac3'),
            (9, 0x147ec8, 0x147ef0, 'aa338a8d6beb17daeaaa9d630f5f1b0820a8b6dd393de8d942605e7465dab639'),
            (9, 0x147fe4, 0x148000, '9988d1ece52c5e9d818182da499a1ddf4efefa9ba68e8aa90858c94809ceb03f'),
            (3, 0x149d8, 0x14a34, 'e5d2952c018325e1947efa7889c9364180da82bf5b5f856b68743e936a5a2637'),
            (3, 0x2534, 0x258c, '7cf7b08f57af6761299a672706b2987f507bca39a7d3e9ceb44177a83b0dfb75'),
            # Platform lookup, SPMI owner reload, QDI copy slot, timer gate and heap sources.
            (9, 0x10ac34, 0x10ac3c, 'b364ee3a8156dbad4e6b38c4a38175abf612343c261f6aa05a947bc083c6c601'),
            (9, 0x10aca4, 0x10acd4, '9c654b629c1b6865c36c8a080f201da53186a6aef8fedd5424ed6f4368653587'),
            (9, 0x10ad58, 0x10adc0, 'aa1c4b081edf32f508255b2e069a34254daa212ad7ea1f3a8205c6f7c8374e4d'),
            (9, 0x86608, 0x86618, '25836434554ae0241eacf5b1a46b6e9d7772fe8588d69f4223f72b14872b0629'),
            (9, 0x10dfd0, 0x10e040, '2242cc4f0ec988e04ef55d20da3397ad96aa32c4f1d124d50917e0503419aa2a'),
            (17, 0x216a4, 0x216dc, '41b3ccc851c1bca3d9ebafeb134b945f9daf21c4af5739aa5fb30ad9eab66092'),
            (17, 0x340c, 0x3464, '8c675562f76549b663eea9deaacd2814a636dc36f63b18a7314362e8445f75c4'),
            (9, 0x33a7c, 0x33b94, '48cba721df9e2c49f6d8d51ac1172f9b801a22662d1c8f71cb848e1168298a0c'),
            (9, 0xa0ac, 0xa0cc, '7a4e838259a751c10a6ec5cd9839d313b032e7ac45ab707b49f9edf73c5f62b2'),
            (9, 0x33c14, 0x33c2c, '2294913c1279baea032c4851d4153c332aeef425de4319b5e23cbea55d5ffca8'),
            (9, 0x19834, 0x19838, '5cc6226776c5988f99ccee68fdc81a5ee15a9b9898a7a3db464042d1481cfb24'),
            (9, 0xdf20, 0xdf30, 'af37ad414eda18b7f53471823eb568f761e625e366d46444bae88578e6f1afde'),
            (9, 0xd77c, 0xd7d0, 'c71f3894bea06246686a692279318b4f62356de14faf49b309118cd0c3a875ab'),
            (9, 0x146028, 0x146048, '8a4ed17f626f00be6d7885925fcf37d02cc14e1bc84e8ec57aed4601b5a71897'),
            (9, 0x147e24, 0x147ea0, 'db521e3ea51e111131427ed6a93eff1c4aaeacdb3c650547b0aaf08c51b214ea'),
            (4, 0x5fb0, 0x5fd8, 'fa4d02866a0abd4a08dfd3fcc37ea08142065757a4f2f38a7bdb584be590e927'),
            (4, 0x6808, 0x6830, 'ce3f849f5cb28457a71146c141828eda745d85a962f5fd976625c0d5bbcb8f9f'),
            (9, 0x89788, 0x89880, '2da3063c460edaf7aedcfc3a3b0b18d8ac81020c810742c855d1121f290fde27'),
            (9, 0x150a3c, 0x150aa8, 'b3f7306a7e45fba47857890c9efdb341d548b14fffdf1892afac0e33f06faf96'),
            (9, 0x14a190, 0x14a24c, 'b23e2efdeb185ffa4a21b5a24fd543764e10a51822e93a5926cc16d9e53e629f'),
            (9, 0x14a914, 0x14a940, 'd9c85dac0f34c379e68cf291d87b70f2864850104692d0c7fd53dcea44d486d3'),
            (9, 0x150c00, 0x150c48, '676ec89fd92c78058f510c947792f3adece84faa397206f1772ca7d3a2da680e'),
            (9, 0x150ed4, 0x150f08, 'd6fee009e0e0bfe2414cd6f0fc4b8c2e63ae0c225823e9dba144a21329d60c9d'),
            (9, 0x277f5c, 0x277f74, 'd030abd4ddb60483fcd5eb9b18da224c2c4b00cbd9c278a1fc2cdd7dc3069b1f'),
            (4, 0x4ac0, 0x4bc0, '8ddd02d1952aa283b09531223fce5c2b74f77244f8394e71a8956d8017b2bf3f'),
            (9, 0x39c64, 0x39ce0, '5485074d3165556066f32d7c95f8f539f8641b6e019f3f655e41af7c22147689'),
            (9, 0x39ea0, 0x39f00, 'd1869234d65ba4f13dd3fcfbdf501b38ac96e128f71cc9ef34a140e36674cfaa'),
            (9, 0x8988c, 0x89920, 'eea3788b160bf4a27583df72914b9716fd0b8925cef714d434302385b356c2a0'),
            # DAL proxy objects, timed lock checks, GLINK TX, resolver inputs and L2 dispatch.
            (9, 0x451e4, 0x45280, '938919e78a886ef8ec4feeeebf4a79c43f12577fb164aea03f68fb81482ca387'),
            (9, 0x45350, 0x453e0, 'ddfa8dbdc3ae7343faa14b687273410837d8bc7febf6e779f7ab81845b2dba7f'),
            (9, 0x45654, 0x457a0, '825b132ac17e6050e3e7793091b3b402428e43c9c2124f464c5fceea0bf9ccb0'),
            (9, 0x4595c, 0x45a40, 'd494e7acac9304c96e8735e75092c85a20f83c84cf123970009e64f04b56ce42'),
            (9, 0x45a8c, 0x45b30, '40bd99ca2a75b2ef2d2c8ad2e4d4214abdb044b05c5daab0dc25a0745524ad88'),
            (9, 0x10eaa8, 0x10eb18, 'd6d4f8744c8379e6914ef322c5ab58265dd923884af74aabc3c356714deace27'),
            (17, 0x3c9c, 0x3ca4, '22b54fb420757b9c11b623f5a8bf8c1b9bf1d1b2e877393569f43302a67eff7c'),
            (17, 0x3464, 0x34cc, 'b20226442a66b2eaa77e50e0c367bfb21f49691a7d36188a2f27ae739c1aa661'),
            (4, 0x3298, 0x332c, 'b44636e7efc6f142fde1ea8b21846ca2159332b71f74c968cd48bdbc0368d8e5'),
            (4, 0x4938, 0x49b4, 'a782b79d0fdd01c10f6e78bc9398a4daa437bff9d6b509515fddbee81dd8722b'),
            (9, 0x20998, 0x20afc, 'b17a77b5ec2cf8d40da5ffe9183b76fcdb654229641a146e5dbaac164ffaa316'),
            (9, 0x20b04, 0x20bd0, '161ad0eef8576cce0ddd456cf46b434eacf74405639b0616a78746fbb17e3269'),
            (9, 0x8f2cc, 0x8f2f4, '15ea87242e263c1f3de522610cc7d30f3dca0f797e99c636c47c2c287d43ba4b'),
            (9, 0x150abc, 0x150ac0, '0f79b9d030eed9d3b7f93cd546ae7d7d247d6d25c6a9134fe809ad12a57dab9d'),
            (9, 0x14828c, 0x1482b0, '3fa612e323924a5d988319b6ad44b792610a6b4da7a3896ba294afd6282a46e1'),
            (9, 0x151080, 0x1510b0, '5da484d7929dd633892919c88409c17683638080cf94253feda4db942765ff18'),
            (9, 0x8f30c, 0x8f314, '24882a0980f6cb1adb8e96761821989f26dfaac4655eafe57a36c17dd122e289'),
            (9, 0x8fe38, 0x8fe5c, 'e87b28244dd0ce14e91124c2345a5feab026bca5daf9a6e30e3e64f8c0cb661a'),
            (9, 0x8feb4, 0x8feec, '9013f464fdecc2ee4074136bc0a72d962ffd3a1ee91587f839a67b2bb700a522'),
            (17, 0x1fc150, 0x1fc248, '6a7d0226fb54d05682f19f4b5757ee301fdb5de9841981a0e97d6db6b9f47976'),
            (17, 0x251630, 0x251738, '86415c8e2a1084dfca191a60dff4bed46a63481b5d8b153020ee57faa20aba03'),
            (9, 0x935a0, 0x9363c, '5c7f9b7217d338f4f07821b81d9b3d3e956a1dd875a88a2d5743823b1e882dfb'),
            (9, 0x92b98, 0x92bfc, '978eb03245e67bbddc95993342b8818ce087c6d377d98162b63732ae480b48da'),
            (9, 0x15970, 0x15984, '2d8f0f93304e00ba722034df0af5621102161c513fc3e5f6f6499fdf7981f669'),
            (9, 0x21704, 0x21720, '373b34a49d34cefc7d2ac98c3db6ae934bf0ea98b708c7fc95f1b637241d3c51'),
            (9, 0x148170, 0x148190, '9365690726a87cd9826718c6ec07fd543f60d6f63da0091ce9dc1b34ce66b82e'),
            (9, 0x1484ec, 0x148510, 'ab254a48dbd478f221d4254c4d98daad70b52cb6b97a66c0c8d25088be0f5445'),
            (9, 0x150bd8, 0x150be8, 'ea25aa9db85d47a5a8a9ed25e1eba808c5fe3e0b8ee2e495015685cb413191af'),
            (9, 0x150d80, 0x150dc4, 'e65718efaf108f795a5d905a3c29b11ad13e69148201852b52ca39563d93a78b'),
            (9, 0x151020, 0x151080, '5f289801f82924096efce9cbd53b45bc7aadb5f894cb245df2f3b571cc4dc3aa'),
            (9, 0x150dc4, 0x150e40, 'b7dda04d0f137551e5e4295071990a35f90c96b7bb3f29dcaa568aa9881c1b63'),
            (9, 0x1510b0, 0x1510ec, '09bd0a86345b48fa8bb0fb2143c2cdd8898c538c907a7381d3e67afaebbfe626'),
            (9, 0x125b08, 0x125c0c, '1f42705d2a4e5b77734fcfc4a2c2d1276a936103b4ce4c007a17887e73e5f54a'),
            # Shared DAL records, device handles, SMB lock reset, reply reuse, timed unlink and resolver calls.
            (9, 0x1cc6dc, 0x1cc6f8, '8226a52c591b10b41032d37ed71cebadb4f68b6375b3a53dc8788ed39ca4a7f7'),
            (9, 0x1cc89c, 0x1cca94, '50f08ddaada54af7b517b96adaa78b7dc8657f15807f70dd0eca4ccc10692c35'),
            (9, 0x10ea14, 0x10eabc, '20640bcd16610db89337597adbc8dfe95c69026b8c64bf8b8ebf6f3251555280'),
            (17, 0xb9f8, 0xba58, 'e112056a15235e1c388783432adf3cee04cea95fb46c447682d38b4148025550'),
            (17, 0xbd50, 0xbe00, 'af9118f8c7801b1312e71106966bf948bd4f0283f539e7d5f2b3914cdadf5a34'),
            (17, 0xa7950, 0xa7980, '6b094114fa9e9210f10a9f0cb083e7f854e5ad38d4ca474cb51eedda5636530f'),
            (17, 0xa7dd8, 0xa7e20, '8428f8ff11bc4b2bbfe93fe04b6ae9a1986872d80b023722df8e23f2b65b35e0'),
            (17, 0xa8680, 0xa86ec, 'dbd708195954783e5c7e0c8a0e552fefaa93a6cf0c8d0873daa4c45bc6f09bc6'),
            (17, 0xaae30, 0xaaf80, 'cbcb61abc743ca96f603b0c88881433cddd4e9f8f893b5fe606fca04d9b98c04'),
            (17, 0x80f0, 0x8130, 'b985744b6935ea83c2043b4f9b90517f574896ccf372d4743f0ebdb2db28fb77'),
            (17, 0xba2e4, 0xba3e4, 'a17da4478feb796ee23da7fe41cbc3c6cca0733b7f12f57cec10a63d75c8d759'),
            (4, 0x4800, 0x48dc, 'c920ac7d76fc27d428bcdfc60a709c7e0f4cd4bead74b22afd9cec856951a809'),
            (9, 0x1482b0, 0x1482e0, '46361cc18b53941431fc5811c1cf13680071298d923b9a0e16f66ad22ecc7af1'),
            (9, 0x148510, 0x1486e8, 'f3772dc582f379955c917f22bed441bc948060e138bbb7cd9193cda06abe82ff'),
            (9, 0x127f10, 0x127f24, 'ef05b9f411ea821b0cbdb67315e7cd0f31ca60a37b0068e0c9b66ccbafc22c7a'),
            (4, 0x49c0, 0x4abc, '86d6244d9aae3d9963616c97b0ea8730a5e94ae34f16700df298eb00041da6a4'),
            (9, 0x148348, 0x14835c, '4d5f97a352ea506234e958e245bd216e891ab65fa4124738bd42ad9ae9e62683'),
            (9, 0x148704, 0x148748, 'a9b0f874b7fafaef2868fec45ccfbe4394da8ae1026191059809d4de929d7f96'),
            (9, 0x148874, 0x1488a8, 'e1bc4e9b729afa2658b3eabc75baace21860aac5eb2155d4ebb05141078ba9cf'),
            (9, 0x148960, 0x1489c4, '0276f4839f719fad7016f922e11727ab324ee2afa8651deaf896375cff5ba7ff'),
            # Device 7 fallback, SMB teardown and opcode 73 connection state.
            (17, 0xbfd0, 0xbfe0, '5cebd5ed7b06923ca007e4fa6dc8303f558d9a4f990876d561eee4e178f4ccda'),
            (17, 0xc580, 0xc5a0, '6483c1b10dd680c1d5f547e0de8013c7717e32d3477bc521469523b0cef0ea07'),
            (17, 0x85040, 0x85284, '4a7750ee9b69f59c84319f3e0ade209e5beb0198dca48e8f8707bd727658cac3'),
            (17, 0x1f5480, 0x1f54d4, '19c30ba500a310cd3633f8c0163ff484c3d72bcc54a8aa64f8b7a3605597d258'),
            (17, 0x1ebf00, 0x1ebfd8, '69410ca455ae550c814e4cb7bf4f7f69430e2298843688a01116ad4cdf33430d'),
            (17, 0xba4ac, 0xba4c4, '5c71a0c15283d545b995be97d943f311dc4700937e079fd6fbc4b728dbdfc67a'),
            (17, 0xba5d0, 0xba6f0, '24aceb97873b9abc1977fed660a368e2744d69814c7045bf71ddf4f96f62f030'),
            (17, 0xba790, 0xba810, '05fb01f385823c1a07f223776483a424898936ab959e4621c0de00af3b3811df'),
            # Platform descriptor and copy, device 7 reads, reply submission and wait queues.
            (9, 0x1202f0, 0x120410, 'd9c5e44454b339bb76d19d42fe8b7bdbdb387325f67cb3eb627ee0190b1aab47'),
            (9, 0x1204f8, 0x120588, 'c93ad9d79c82f1f62cefb814ad22d071cd73ebd81f0b1d85c03c2df12aace033'),
            (9, 0x268bec, 0x268c44, '73f87dd5c1a3ea07ed922838130a0e67af2c38df44d4a53c5afd15dd3b6bd37c'),
            (10, 0x56c98, 0x56cac, '5570844d222ba081a5ec68e30bb320c657bbdb839306264805ba8c686d87b6e4'),
            (17, 0xb83c, 0xb878, '2f71ac109d0866d02acb6de686d6094c7d1b7e4bdbae766c80ef5ba12e22c4b0'),
            (17, 0xbbe4, 0xbc8c, 'ea3a0b159d0844fcbea6dcc57ed643324c947c9cd507f12b40aaba34e269e462'),
            (17, 0x83860, 0x838b0, '3007623eef937d74d007f360fbb4b1652b2704149850e8d139c1bf20651da4f2'),
            (17, 0x83b90, 0x83c10, '679eac7459315b7a370483452f26e43a5cc3cb8a0b8b6ae3ee12bf9be113693f'),
            (17, 0xba8b0, 0xba920, '6e9a0a806f96af9361d67d7e5ea105a6fbd3d859d9aaaef8df34e7a7a7bfd1ef'),
            (17, 0x48e8, 0x496c, 'f75134fcf6c5373735abf1d7bf0a25e6ebb811ab1a6e74f1c19cae868026d057'),
            (4, 0x2f90, 0x3194, '663aeba8da80e071a8ccbbf568d12a37032a7f81d3718d2437bc37552bbac8b5'),
            (4, 0x3480, 0x34f0, '01223e17b30c8513a769f2d06f14fbcce60688d39af99d62a7f3d2fb9dfcdfbb'),
            (9, 0x127d94, 0x127f10, '5c713f49ec8513dbc15fbad48a598727f054ea255c41dc070cc3ffa32dd462d0'),
            # Configuration object, slot 140 gate, operation 1 reply and QuRT mutex paths.
            (17, 0x30dd0, 0x30dec, '49ecd66f47afad4648b405bf7ebbe8afb8187c4b9ee92198173ed34e3842a1d6'),
            (17, 0x539b0, 0x539cc, '7a2197e6c23bae0ecb41de217835ccbcf93666941b927d26bb19b0d85a3d8701'),
            (17, 0x19bf80, 0x19c038, '93ab6a1819014885eb797e030915de973644683a9ad8d779e2d2fb14fb51b1aa'),
            (17, 0x19c0c0, 0x19c0d0, '99709261387e7bdeff3997a4693db84b176a73eca42d27d7e98f1b48b198d60a'),
            (17, 0x19c2f0, 0x19c548, '508eea46d445d10d1278836ae0d75136eb9b3094a1f66fbae745b3bd3918c6ef'),
            (17, 0x1f21f0, 0x1f2284, '97af2fdd41763b7940cd0cacde05062c0ec5f421253ebee02e63b82db2899cc5'),
            (17, 0x1f9cb0, 0x1f9d0c, 'cece880ede50e5aa7400191d8e7996690565e90de6614e1a131cd17c0a586884'),
            (17, 0xba330, 0xba3e0, '5998aab87cdfc9e6f5b9dc47bce4608f712637b0fa5010ef6372915bfebc639d'),
            (15, 0x52b8, 0x53b0, '7699c8a7ff5b3daa9fe4f3cc8e1448cda98583ce6e0412d9145a42dfaff6a426'),
            # Distinct 336-byte singleton and 360-byte array constructors, role and slot dispatch.
            (17, 0x848a4, 0x84a60, '2aefc862c2ab187f8d91c88774ae94090afac5c02f3c01e4102736188811d598'),
            (17, 0x84d84, 0x84e54, '8aec6a6de4b9e8600c785abbb0038f928489538ed6bb73d2d24d37dbe3c4fb38'),
            (17, 0x1f67dc, 0x1f67e8, '8ed51f461cbd54eebeb94d532877863559b9cfcf69e9f8b88d139ffddb5b9c2d'),
            (17, 0x1f75f0, 0x1f7618, '88e17cebb395d3dfd0562684f02229ecdffc296e99ad0adb2d540a721b83bd0b'),
            (17, 0x1f9560, 0x1f9600, '15e22b922a58ece1f45b021ea80b74cf0956c42f72cb6e1afe50b9a4a2685262'),
            (17, 0x1fd6c0, 0x1fd848, 'e7f49e4b864031bf02f16b5ee925f45e6b9a3045c0f9456bdce2595f123a49c8'),
            (17, 0x1f6370, 0x1f64f8, '98b97c09092c89c97338970974dfb2f622a12f0dcad4a12288ec44b4c2340006'),
            (17, 0x830dc, 0x831c8, 'ef317e1e5418c4154ab53107a09146a0a385fae51b001179126a4ee245d7970e'),
            (9, 0xe178, 0xe198, 'f846d5f83e0214b70636a088c8f1bace77b96fa6fc40d55deafedb6adb2f6472'),
            (4, 0x2ec0, 0x2f30, 'e2ac53bda90ad70a2efdfdc36ca8e77bcc1672f713481f6ad1d1925622da852c'),
            (4, 0x5c14, 0x5c24, '22cb3c7f1306736e2433b66b877f21d559229c68db11d7cedc2cbac6729483ce'),
            (4, 0x6c80, 0x6d10, '27f78a53b14d5dc4a96a2ea7c609ef9dc0703716c21bfbfa9971bc3157bedf7b'),
            (3, 0x9f80, 0xa048, 'ea5c7dd93c450ccc78c82c64796c7d3c7c45e64e5d30d3f1e689e2d3463c2672'),
            (9, 0x7c310, 0x7c478, '15abfc8300276a21e7e23defe241c0810d7ef37aa6d13dbf771aa02da5707b42'),
            (9, 0x7e150, 0x7e15c, 'b1b33823bd00bfab253ce5ae68abaf5d9d56aa17ed311051b526604ea70ac27f'),
            (15, 0x23818, 0x238c0, 'a6437903ee9ac09cae1cafd63cdef4af821a164fb8860698032d0d7f5e1287d0'),
            (4, 0x16bc, 0x16f4, '7983a13bd962bedf8d6599f43848f4d3c2b40a13a100a6caf0a0a04f3243eff6'),
            (4, 0x6884, 0x68a0, '825076a0370d048211d42f7f3c3b1ea8ff4c84fdb41a44ac9331f1d8d5a3ea2c'),
            (15, 0x5cdc, 0x5d08, '4ba918087cb5b327c396761b4e57b3228261a2178b31b9d1760a757772640b5a'),
            # Saved context, process bounds, context-specific TLB probes.
            (4, 0x3f98, 0x3fa8, '6cbb7960bbc505ebba31134ca3f7cd451f058b3936168648e78f19de986b8721'),
            (4, 0x4420, 0x4450, '454d859761728ef7594f22c793a65b224a7c8b8ae7d4108d95306b9e94fcb567'),
            (4, 0x4478, 0x44a4, '549f9772255eb7c59580e9d7944ce98f907af50166d234cb0bb1194cafc04aac'),
            (4, 0x45cc, 0x45ec, '458d9cb3a7902e33b9077a9939e0acc8a0fd3d4bde5ea7db7897a1c043b774ad'),
            (4, 0x5b80, 0x5c24, '874de582f0b35b5725821f0ee4c2da597cbe3cda955f0ee171fc67f91cc992c3'),
            (4, 0x5c30, 0x5d50, '7b93f973b02779b07cd593c7c144505e2dbf3f6dca35f561520e68f92aa6d56f'),
            (1, 0x29a8, 0x29b8, 'f338c1fe998d2d020db26f8ab67bd0de4f16b0b0c890cc1197436de10b6b40bf'),
            (1, 0x2a98, 0x2af0, '6451ed838535f26cceb8af4bfba618b49525944d49f3fcc4574afde89cdb6876'),
            (1, 0x2f40, 0x2ff8, '8625806d7a4454bea6ffb8c81e2b5322e08e1c1a923bb5b1fa1ce0a5e7ad1bc4'),
            (1, 0x2eb8, 0x2f18, '3c90e1a09dc3dfa840bd0ef98378f38a207dab4a3bff38c7e6e0cbd2a897ed76'),
            (9, 0x743e0, 0x74410, 'd2382e88784ee108dbdb6e593a4fbea9ef1e12274116efd5981c274e234b4fc4'),
            (15, 0x59d8, 0x59e4, 'c126616d82568b80e554d27812d08ec968154adb710f5d2d0ca82de17220bbd5'),
            (9, 0x7a650, 0x7a6b4, '1ca5e7e973d79c0281d5c78ec4bad0b4783461c43b51f026eb11a6c4281ed0f9'),
            (9, 0x712c0, 0x712e8, '894cab7eb3bf4433160fd6e93646516943a9bcba175aba0ef379171e2c16d5c9'),
            (9, 0x7145c, 0x71490, '43c023661a9224e36edcd1f55cd86d03e1e7b28e50509b0c466dfc7100a7267b'),
            (9, 0x7ead8, 0x7eb00, '41da968b6e9f56ab1745fd8905267e8a403e439773ceeaa9915db7c01e729096'),
            (9, 0x805f0, 0x80610, 'f7265c6fee8aca44be31b16877f3b0024349e6b56f1ffcd2afae7a0a829fa06d'),
            (1, 0x40f4, 0x4114, '0dd155bab27b8139dcf7a84a04d6ad98204e448511a5b921b461b1f7b7f010a8'),
            # Scheduler priority paths, config setter and slot return.
            (4, 0x2af4, 0x2b68, '26e77d9b50c375d071cf7b17abd3f1f8b8d7a0c931c524984993561bee3a6153'),
            (1, 0x4a60, 0x4ae0, '635920d64569f702ceec5ca7da659b4a1f5d193c8a8eb702d905618373638d3d'),
            # Lock waiter handoff, recycled record IDs and relocated flag readers.
            (4, 0x5074, 0x51e0, '0447c98bd98a252e72c7eb7d5086db15767a7c7f304bb842d22d647c986c7afb'),
            (4, 0x24fc, 0x2540, '602514df98e0d3cec0ddfe2198cea9c76413b1e0cd108769fb0c65f987476c54'),
            (3, 0x56d0, 0x5824, 'fd08ddd3b57bab88f52bf5d34266f5886e49ec1cb12173d968c58572b3de4a49'),
            (3, 0x6334, 0x6378, '86d20505748c6211e92298709bc609b1e127597105d81b8e605a47efa7b3740c'),
            (1, 0x158, 0x180, 'b943b5cff71649ec0bf20b0f406d03491a6373cd089f488846fc43d6b6de2ea8'),
            (1, 0xd6c, 0xd90, 'ec161bb3bff4b938d8c126a200308f4f9f0f67656bef0cb495f9becf5f9c2e63'),
            (9, 0x7d500, 0x7d50c, 'af56cd637d69175ea10aeab9702ceb34b1a93ed2d84f089ab6953d16a3518f6b'),
            (15, 0x5f28, 0x5f50, '3385c989d13903cc9aa4572d448f5d1d6c1e728564500980dfa4289cfa7fef71'),
            # Operation 1 lookup, handle 4, method registration gate, lock slow path and flag aliases.
            (3, 0x5fd0, 0x600c, '79f36e8526b4ff678324fb8a0ad9c952ee43ea2bece0a474e0a0e1b820730ab1'),
            (3, 0x626c, 0x62c0, '27f2deb1d56e88170f282305aef54f9d31341f4075251351fc02a94e35ecde0d'),
            (9, 0x7c454, 0x7c488, '54ad9408741c0ebace1fcbf11fe4a98a540afd06c9bcbbb254e8d7f880c7c2fc'),
            (9, 0x7d528, 0x7d57c, '8bab5db1dcc26d678b0fc3fe8b9348457df776309d1b4fe65c310b42c20cee47'),
            (9, 0x7d618, 0x7d684, 'b249db7e62658f991ef215b50f8d83519b9dc52f24d132ede410f3fe502ba266'),
            (9, 0x7da10, 0x7da1c, 'b3a7496d8c791dcce83c0f1bd56c1da4ab3f502a185651e9ef9b765c87f838c3'),
            (9, 0x743f0, 0x74410, '76929e45c8466f3b0fd40caefa8aecadbdd12c2b6aaf0b0dbf7ec94a16e0946c'),
            (9, 0x7e1e4, 0x7e258, 'db9d52bc755dda7e3e17ce7825a4e39198dc723a655dafc0bdd47877d7385a51'),
            (15, 0x14464, 0x1447c, '1c94262610c1f30256a36e7f54976d22233de7a319c54ed2dbdafe613e81102f'),
            (1, 0x17c, 0x1cc, 'b6ae992be61ddf5b30ba3a24ad407166858ddfe4007fe79667d83f3139b37227'),
            (1, 0xa08, 0xa1c, 'd867d711f27a0ac765e57544a63bc3a2496adc0ec963d32f204385934e6b8c5e'),
            (1, 0x1730, 0x1798, '17077f34aa45998769849a1a15fe5c43f984978b81387d16bdeb7f8ae142442a'),
            # Heap lock hooks, operation 1 jump table and snapshot flag lifecycle.
            (9, 0x39eb8, 0x39f3c, '49e9b938054f6d6e54e4ee4e66d6b5e547ab84e439826629bb6232a8f1f97671'),
            (9, 0x37d44, 0x37d60, 'b7057eb6d53dfaf3dfb7d74a54989c8291caf3978c40af11339b9d5cf05a30c8'),
            (9, 0xe170, 0xe18c, '685e02223717bacdf7a1baaca2ff48ac741fac0290ac30cc71e095cac0bbfcba'),
            (9, 0x37da0, 0x37dcc, '87c9c0cab0345461e66049b5c2543fb71411c26a7b51d51768aa4d98f79898b6'),
            (9, 0xb494, 0xb4c4, '26138701b9a340e0afb77c7cb19ab29d1d15a12e57aa45b336e030d290f50657'),
            (15, 0x4fd8, 0x502c, '23b9a1cdc2cd100f1edcf7872e840f2251df5bcd19066e924f1a4d2aac58b675'),
            (1, 0x4e0c, 0x4e10, 'dd7bad95c6de216b5ab13ab66eb569798f76d8754130b8c35361d1b76e13f170'),
            (3, 0x67c4, 0x67d8, '6a46716552305a02ac9b6a8a59ac64c4595ed7f2bd3c5dbd5cc950ca18b11dab'),
            (3, 0x6cc4, 0x6d30, '5e9724b11a6fcdbacc6a56f8f55e8c9e07db23dbeb3eeff5297083a8389d4456'),
            (1, 0x2920, 0x2974, '918e835f8dce5513a1ab1aa6a733e16cd9411f8c679771eff6c0f1c29ca93676'),
            (3, 0x4bc0, 0x4bfc, '39ff1700312062edfe37d8518fc0709c58d3db45ffbff11d6c5bbe653ca14232'),
            (3, 0x4e40, 0x4e7c, '4049e3a396c9b430bfc591c75d639d5fc1d07508706c8694fb339f5163673167'),
            (3, 0x4f40, 0x4fb4, 'd603208db54bf21dd261cb704bb712d15a28e010115b8dcf4ae6d79076417abe'),
            (1, 0x273c, 0x2750, '5a9f2617d3d7dea5cd3636c4f4815ac6dce2f92122a37d04723caa7d17e94a7e'),
            (1, 0x28e0, 0x2920, 'e709cbde3b686e547fe16da20850cfc661618fbd84bd321995754154f1f3f88e'),
            (9, 0x39f3c, 0x39f94, '1aef0733292b1d749b973cab335ab64ecb9a9cdc8bee04d2a21e7253446a27ce'),
            # Adjacent cache CAS, trap 28 result, method 200 copy and process list publication.
            (9, 0xe110, 0xe124, 'd487c12a4c6c63fb44a1d23771f70790cf4713bbb618022b58f72b7edfbbd9c7'),
            (9, 0xee5c, 0xee74, '9a190107b706f339f284aafaf39c78a045fa9045d49841ee6c76bafd660d92a7'),
            (9, 0xeef0, 0xef10, 'cf04ee25afecb77ce76fcee5f413c7b21802992b3637cda9747a396604bd2aa2'),
            (9, 0x77b10, 0x77b64, '33b2186922f604abf2afb8d698de6789c34c4122bb69a1d7ed9f0a20f2f3d963'),
            (9, 0x7da1c, 0x7da94, '04221b2bab9f195bac2fd244ce463e1a2cebad342b879c34d54fa0be9ab4398a'),
            (9, 0x7dbe0, 0x7dc34, '0aaf45288bfc7908a290832bd82e22dc4e60bd3be1c414fbd71b062913e0cbf9'),
            (9, 0x7c930, 0x7c974, 'f4a13e22c096061bad4353493b9091aacd5ccefc7d81c335372e992e82e6db45'),
            (15, 0x5a20, 0x5a8c, 'c88b5a1d2474c51278a75ff624a00d8238b668754b7dec6362894821ba057906'),
            # Allocator handoff, callback list removal, snapshot clear and resume continuation.
            (9, 0xd77c, 0xd7e0, '6260611dceb1b914f1c0671a974ab74d63395ccee0e386132639d031a485f2dd'),
            (9, 0xdcb4, 0xdccc, 'e8e969d00ae95d6ab047bdd1464ec9fc16f20e8ba09d663c1f40411b7cf87f6d'),
            (9, 0x2a26c, 0x2a2c4, '9121a0691ceafc222d5029ee9c7b775b27321e297b0f56a2d3b5fda0fb99c0bb'),
            (1, 0xb40, 0xb6c, 'e84e616c748b4818e984e57a0a8b7220e9df6cb139ae7ef5948b872f7efb6205'),
            (1, 0x7c4, 0x7d0, 'b4ff170abd8d31ad2a5199069ecd5599f334430843336135e9023e10b40418bd'),
            (3, 0x19f8, 0x1a28, '8ff1507e96564450360c0c67aa5ba81fd79402f8c2644ccbfe8e0431ad1f6b21'),
            (1, 0x2df4, 0x2e40, 'c9d2ad33f978d2edbbb8747b21e52a5e73153dc85317a30ff18ab7ee8be3d840'),
            # Directory scan, callback selection, list insertion and resume vector.
            (9, 0x234b0, 0x234f0, '6e5b47f73035fafd4990528f6e164b939399ff1c2a4968811ac2a004fd10f007'),
            (9, 0x2a1b0, 0x2a1f0, '190725ef4e5bfba104abe483659e29d6017463a9b67f0e0ddab1ed154b328963'),
            (9, 0x2a2d8, 0x2a320, '05eb0aaf24fe7d873fbec08bd40043578cb645b654cf81c62df3d2bcde292429'),
            (9, 0x2aa2c, 0x2aa90, '5a44888e6d55824e23ac3175f7b876a5f799bc8fabeb3a6e2882055fcca9355b'),
            (1, 0x2a84, 0x2a98, 'c46f9775930f64b8314593583b6ad1f324c4020eac89f4490f8b8faaa147a369'),
            # Exhaustion handler, source forwarding, startup object and indexed TLB read.
            (9, 0x7d688, 0x7d6a0, '0b00e2bc32e40819710d93542316046a70ed3e8e49aeaded1d0642f9c8b199e9'),
            (9, 0xd510, 0xd520, '0cddd9042de836beb320020580dc50c847d0a42907c188de718153f9745f9b62'),
            (9, 0x2a244, 0x2a26c, 'd0019e54b52cfb3ad862c62c27d3ed16ab2da6d41f778f410e3ae506f7479ac6'),
            (9, 0x7fdd0, 0x7fe10, 'aca95da4aedd62bc8a9a22200b1610b2cf68d499a6087aa1e397f227acad7e19'),
            (9, 0x7feac, 0x7fee0, '09c953ea6aa82bcc0d3050f2f6babec0ca0c3b025c7b216bcf702fe257d7b5df'),
            (3, 0x4e00, 0x4e40, 'eb152d2e54b51d6c5b9c5a8b938f1e91cbf1fe454798d497be30863798b05909'),
            (3, 0x4f50, 0x4f98, 'c85805ff4c80712b9635dc1a31bb3aed1165509e657ecb3892ba066c20d324cd'),
            (3, 0x4bb8, 0x4bf0, '2360b672ba6797843339412351e8946e2cafe3f020e3e27866ee087230e32cbf'),
            (3, 0x4c70, 0x4c8c, '406f11fa0ac7bd1de7273bfd552837e2d0b3415a99dba5d9f5913fd1c1b9101f'),
            (1, 0x2f30, 0x2f40, '53d76ea4587b1b2365703b385e519a2f005883178ca735df5e8aec84bd0bdfc4'),
            # Attach arguments, file publication and rollback, ready queue and last TLB slot.
            (9, 0x7fd40, 0x7fd88, '404a4a09f2c2698a5c07eb92b5e603f7957684d1fc54f79b37d926848f9d50de'),
            (9, 0x7ff10, 0x7ff70, 'f73cb2d125ded6f531fd914a2524033db6e97ccaf370ebd5736519c98745c1cc'),
            (3, 0x45e8, 0x4600, '73c5c633afc16b18f1b8c2c8483f224e1d2ea37a032c3a70e0228106b33d4f07'),
            (3, 0x46e0, 0x46ec, '9a16755a52eb4f63a4a8ee777d823339ee7e5a246fbc21d4b99f3416067e8773'),
            (9, 0xd38c, 0xd3b8, '4950a380d826e4c292e6dcd8f452c203809c9760d2312a7288ee36c55c0a2d79'),
            (9, 0x89950, 0x89984, '76881a1e016c79ff57aefc408f59303346f9f2a7e6ce74f32ff6f486ddd0aff3'),
            (4, 0x2738, 0x27c8, '2120e3ddafd09be54db65ac4e7077fa32a1f31ba87e11df8ca696093bfd42c5e'),
            (4, 0x29c4, 0x29fc, 'c2ee5b127438922e03e848b096440cd55153e00b62894c181c1d0f6e79c17091'),
            (1, 0xf44, 0xf74, 'e269c7a574d547a91d27e214ad890d24b3e95868da29b0033567b4130054347a'),
            (1, 0x2f18, 0x2f30, '2a5b62333d3d5f7befde46beb456b8e205a69d5ffce0398c66f1bf815df24ed4'),
            # Root directory consumers, context publication and saved translations.
            (3, 0x7274, 0x7380, 'ce46bb6c594d793f5497c68619dd3cbd6db80e47a18f59c54c6beaf28e06f491'),
            (1, 0x700, 0x70c, 'a6ac22ccc094418e547428b14474d01895740ef5bc3634f7ea8d142ff07d0d36'),
            (1, 0x48cc, 0x4a5c, '4f241bd7647cdc2e817b8d88f23612bec9749bbd73cd87c4e4d2966937060bac'),
            (1, 0x640, 0x6f4, 'be309ccbfbcd567703157a9893d2e16887cf2c9299ef3dbaff7fc12c71ad28d0'),
            (1, 0xa94, 0xb48, 'c97e29da5141f2f1f246b9f313b0e56fd3b04533812fed4033d8ec80a94d66a8'),
            (1, 0xf74, 0xf98, '3d04d9ded1af8017088870abba48494952a1ef4cb5331cafc96940c9ecee4b32'),
            (1, 0x1a48, 0x1a8c, 'b13c59d33b680ca7594ffc947364e2be8f23c6215bb33bc700a4dae1646ad42b'),
            (1, 0x26d0, 0x270c, '9aff15c05f9221916bde85813a26a42a95f2c09d09d0ac3cdba4258fd2df779f'),
            (3, 0x4ab4, 0x4ad8, '190404d8bed6cab2db08cdf3d06f5084b726d269dd23811d1fe74ffd03d0ab8d'),
            (3, 0x7160, 0x7198, 'e8d72452bf6538337535ad31d4857d3b3b839988120998cf02c36a93aa118ba5'),
            (3, 0x7380, 0x7394, '4a4823029fd5474fec51ff1e9a44ca4f5d8408abc0f7ea695041b730f82cdaa9'),
            (3, 0x7410, 0x74a8, 'c1befe65b62749e1df5223f44f8cabea465d14251ddef946eab1c84e8d1e2044'),
            (3, 0x74f0, 0x7544, 'c8fec5a35e33b46f2bdb6abebe7a90c02155eb0d1929cc1b7cf97095ef995e34'),
            (4, 0x26f8, 0x2738, 'f599ed4e240b52a3aba3bc97ff9c7d56e12b328de484d1e037235e30b7c951d6'),
            # Method 150 list publication, SIM and RAMFS wrappers, attach gate and TLB helpers.
            (9, 0x7d2a0, 0x7d314, '0432103fe1e4af0963efc8aa009faf871a9dd829f7110c489287d049681fa8aa'),
            (9, 0x7d460, 0x7d48c, 'b7bf039dc7730f2f09c860133f164dac9757180cff556cd7b8431e66d0f08875'),
            (9, 0x7d654, 0x7d65c, '166f9226ada5d311840f231a3f8f0be4add70ffcdb9f75e4b236aef873e6da30'),
            (9, 0x81608, 0x817c4, '602be97c33d5ff457f1050376ae418e98a4cf5d542ce58c8821b1d56c5cacee5'),
            (9, 0x81930, 0x81b90, 'bb8d0dacb13722e6cccdd095354322f8d522a68960213c27234e1b9f807a1f8e'),
            (3, 0x43fc, 0x4464, '23a562041558e354050015e7c509cdea5963e020f6752c6cc98601d2f8733328'),
            (1, 0x2ec4, 0x2f3c, 'bbea00c7b238d81ad14f90635ac7e14bc00055eb3808eb9b47366fe8f1fb2ed0'),
            # Early indirect target, method 151 provider dispatch and paired close.
            (1, 0x68, 0xe0, 'ef09daceddb0087f9d9d41ba6ba4ed7bd2022b975b46974adb991b1ad5bd036c'),
            (1, 0x558, 0x570, '7d244829d14a21a63c32bae154b41e6b6e40eba13ca28d87ec22e83284de66f3'),
            (1, 0x1aa0, 0x1aa8, 'b99faf2388c01bdcd1e0bcb8edd3bfe802b84cd51aabf599d71f7a9cc9ace146'),
            (9, 0x7d030, 0x7d264, '15e23078942bf36a20fd95af926c3e40e55720ef2feab23fdc7a012f9606f824'),
            (9, 0x7d314, 0x7d320, '4e696771eaa5e7050d0a50013592278d7e3ebf060c35352155e229649c36cdd3'),
            (9, 0x7d3fc, 0x7d420, '24edd1fc6c1756c9aafc2ac4a09d55111c599778bcfaa7c6f632884968e506c5'),
            (9, 0x783cc, 0x783e0, '61313764c7aacfa894027fd0a3ec3b51b1b150f3ef7a5d50b0926cbf31f1faec'),
            # Trap 28 fast lookup, method 46 descriptor/error route and boot relocation.
            (4, 0x4544, 0x45cc, '2cb3719108dc6dab163de70450879c09d2747c4a5683d337c0a4130ec90a8a62'),
            (3, 0x3f60, 0x3fdc, 'ac120666b2b6b5eaeaa3cc62f1e85244568de6c3ba16f336101b6ad890781591'),
            (9, 0x77830, 0x77870, '93a3437e4b0ba8a96eb499394d06141231c2ec0a8f8683bd80263e7fea97ad39'),
            (9, 0x77924, 0x77938, '8ae695d1b215870138d28de13c480938d8f9785ba982e5f507a8a5370735c8a1'),
            (9, 0x77a94, 0x77aa4, '16e14907ed656fbf49b5e74d03b8c424f334938b7ba2e9cc6f203e1b516fb79e'),
            (9, 0x1955e8, 0x1955ec, 'b7558570272b6b3a05c9ba5f755a0125e36efdfde3670b07dfa36bd6c3c9532a'),
            (9, 0x815b8, 0x815c0, '58656e2f80b2044dc46ba3f25ab8e5034deff5b115f78c98ee2d5ff3dc94a8e2'),
            (9, 0x89c60, 0x89d0c, 'b2c7b42d6ff6ebf5acccbe989e35e07b744cf55a031a8914e7817448945dc843'),
            (9, 0x782b4, 0x78304, '6f1808f808dbe47e3bbe5990bf809db2616b954d36d7bcef489ecabd54ca4abe'),
            (9, 0x7a544, 0x7a5b0, '9f6adcfb1624a69d47163472352f87e6b6ba39b611a741d2716cc5f6b9b5ade8'),
            (1, 0x158, 0x18c, '4a88eb7af58b702e0a35add0158c37b1f70cb07b09b905209bf3c5b990c24eac'),
            (1, 0x9e4, 0x9f8, '5eb0b3b1c53b09de36807b34de05f18baba958f4e47166cf58be5109bfe274bb'),
            (1, 0x2958, 0x296c, '728b53cf403c17c7c48bb3335df1b0aefad44192a38b516c01cf75086024dae1'),
            (1, 0x3124, 0x314c, 'c3c6553a74d715e97880b131d469f43dcf5a0d8a6702f6a73bea886ed3f63f51'),
            # Root caller, descriptor mapping, client lookup, common lock and release.
            (2, 0x45dc, 0x4604, '202a72ae65029af59a51d1a12d9656c2726a3eda7e7f7b32bbfd77187e2f06e2'),
            (9, 0x77798, 0x77830, '87506c7aaddb7bec757265648fa2e24b3760c2f5091ba4bd15c878f41086df29'),
            (9, 0x815e0, 0x815e4, '3416afff46f708222eb1496d7bd0b13b275af2a2189a50a51ac2042f3872f257'),
            (9, 0x89d74, 0x89dc0, '2069af9554d19b132921a6e449e3286509876e2927e5ce39cb5010a3edaff625'),
            (9, 0x28798, 0x28840, 'a686106bb903d7572ce33bd3049783601a3047a49c9ca1f9d210bcf281dd9d9e'),
            (15, 0x56b8, 0x56d8, '10cad5c8b306e94b7d3ec1a2dabdf486a2b07012f64118f43ebfd887247ca5de'),
            (9, 0x7c9a4, 0x7c9e0, 'c6c9c40d5cb3262d8c9cb9cd6d294218c338127022a598328ae9da8c1c655594'),
            (3, 0x6d30, 0x6dbc, '5cc19f2421cf8b5154dde799c62c0863f62823608ed5f535f07765aa58f4fbd2'),
            (3, 0x6f10, 0x6f44, '2efddead437180825ad7dafec0e27a9bd239c7c54834f1507395decdc697c5cc'),
            (3, 0x725c, 0x7270, '4326686dfcf7b8058bdf177ed831c25eba9c1dcb11abb99a033f217573aef184'),
            (4, 0xdbc, 0xe00, 'd60284ab53f67165b5c5cb871fc8116546af58a8e52b387148be518112eff97b'),
            # Launch configuration, method 46 dispatch and free-list publication.
            (9, 0x776e0, 0x77798, '59ffbea7bb9f766e5f456d0de36e78639c026173379eb27b593e90304afa9f06'),
            (9, 0x77b7c, 0x77bc0, '9e63fa7cba8a73b594b04727cf105f2d41d702e5c049cebdc95d5429ab9f4d27'),
            (9, 0x77f18, 0x77f78, 'c840d2313743bd9900fd8c6da4b98594123db4c7dcde3eccfdca926ce6ab3d31'),
            (9, 0x78044, 0x78080, 'c348788fa74d95bf32952474fe584cd9f017e1bbad7751d5bff08bbfaed9f5dd'),
            (9, 0x7c758, 0x7c7e0, '25d198a97430da19e8bce9b5f1cc09d284132c6dcb9a83ade54a5a247be00eb7'),
            (9, 0x7d50c, 0x7d528, 'b00cc31ee1d505eaeebc9dbc45779fc91fbc396f22c266b997afa770bc99441a'),
            (3, 0x5818, 0x5830, '97de321405d5555e2f05ab51c8fcfafb52fc509f8da42a8d8e12f952cbbf9c20'),
            (3, 0x6034, 0x6064, '1b57d65b61d5eff65ae92a7ebe226fb1c10fcf9ae83a6970449f72080f71a275'),
            # Launch output providers, predecessor of clear, context recycle gate.
            (9, 0x7a258, 0x7a45c, '5a94367d8d805970976cdba634a60083dea2863b31ffc6eea53bbaa9ce142b4c'),
            (9, 0x79fd8, 0x7a158, 'f7f971f08a06ac4513972748eb146698b761bd021fc4d220560e8bdbc79d9c87'),
            (9, 0x79290, 0x792c8, '2503739d0ae452f39946846b21abfdb0beae7d85b574ff9235376bec494545bb'),
            (9, 0x79390, 0x794b8, '1b28339c78ce6094c38c60ef6150c5c9493680a31c8ff6853e332ed1b598b961'),
            (9, 0x79c64, 0x79c80, '4d1abca000cd350325fed1242ee7a8e3cb1a9deff710b700b0afa18a63666e0b'),
            (9, 0x7c254, 0x7c274, '7b9c73575b105a0f153fe268727e6aadae60741994d19b34b08c76164df30d9c'),
            (3, 0x62cc, 0x6350, '24d03455d38336bbbec46dd0490706268d805897f021354ed35dcdb15d735ae6'),
            (9, 0x7e778, 0x7e7c0, 'fdfe0a41a3cccb39091c71de34744d89734df12f0e0b398f572a6458f0f56611'),
            # Charger record construction, independent method callers and context return.
            (3, 0x6f80, 0x704c, 'd22dd4267e68a43f4231a1de44b167ae819a66e44d0254c6d2a7c9dd2a36b47b'),
            (9, 0x77f78, 0x77fb0, '8f772bab48eb58738508eaef18c50e7e8cc8c99387e0b23d6d5951d8cc1b908f'),
            (9, 0x77ffc, 0x78030, '5bb8bf53c4dec558c5a2062ad4663a96c4e6fd2f081aca9cb8d2702246cfadb4'),
            (9, 0x780e0, 0x78190, '12e980bba672f3769eb96c8ce4646802ad9df281d4cc8d7cc0c4cd8409add879'),
            (9, 0x1f51c, 0x1f54c, '4df44523b57ea3a8d90825bef7310a22f088946bfb1fbe1b6d5c2aa555382daa'),
            (9, 0x2e544, 0x2e5b4, '4846be14f4c8644a4b82a85e3d22e229ffde5b71745ca1af71c7123192f56dc4'),
            (9, 0x7a45c, 0x7a4e0, 'c99af21d5a039ae122bffd170a7b1653545b83c4b50ad950bed08c64cac93bf5'),
            (9, 0x7c274, 0x7c2d4, '26fada10a1a07edccc6327288ac19c7f97cf5d67471ff6532b62e0f32bbd1c30'),
            (9, 0x7c2f8, 0x7c310, '130a6e412b3c287d8313064d11f9016d9f5daa1467cc1660a2473528f2efb70f'),
            (9, 0x82104, 0x821c0, 'fe3f3dc40e7931e8d29c521b94e292c2b1d259503b6a41a13364c5e27807ea7b'),
            # Saved ELR vs scheduler continuation, context publication and PID return loop.
            (3, 0x2b3c, 0x2ba4, '6a85f6e6a0a5d7bf30587932bccf3c723e8587968512d0587be2fec78cc71560'),
            (3, 0x5c4c, 0x5c60, '770c8465eb89cc6808cd1b668a0c346e5b1e85291e13bc57ae063c55d78a9320'),
            (3, 0x6064, 0x62cc, 'f13d3177d03e692f8b7b607fa83afcf6e832c3d628b579919edfbd6ce854d888'),
            (9, 0x28528, 0x28534, '7e17e0760b7f2bf5b91b3b461ffca07499537ed548879c2f08b22ae30d780da8'),
            (9, 0x7c2d4, 0x7c2f8, '2b18bb232faf90bdba1c71ee229e19545e6a94f177289c306be4b6b6c3341df7'),
            (9, 0x7e538, 0x7e594, 'febd6526d3359b2a05e496f84f2ce339ad6bc81ebb1cde9da6b32b090d62a42b'),
            (9, 0x7e674, 0x7e6bc, '5d11859bc1fe4592d346de6169afca6aaf5fd63253a8bc98fe81e84ed30f972b'),
            (9, 0x81ef0, 0x81f18, '05879b846e39ef8314c5ae1e69392aedf51a91e1fe7f127a473d0b61d17dec3b'),
            # Dispatch trace operands, chained context, notification handoff and ring copies.
            (4, 0x2bec, 0x2c18, '5f6db7d35d2e98264b89c9dfc2e35b36d040cbf588c0c3d1b863131b9ba705a0'),
            (4, 0x2cb4, 0x2ce8, '010b245bd4e00d0439f66a1e27032f9e6e8536c48b8cca3c497484ad0ea220f6'),
            (3, 0xfe8, 0x105c, 'c9cd7508b1cb523385cc69fe3a16d381fb533014ea9887176646088108bc7599'),
            (3, 0x5a7c, 0x5a90, '4da7d9b14bff91144a90c771fe5fe3d18c7cd009a96bfcdec29a3eb9a9838cd0'),
            (3, 0x2fe4, 0x3070, '77d74a5426835b8e21526d1983fa6d79ca58cb701ce430602ec88918c108b8d0'),
            (9, 0x81f40, 0x82104, '4b12d07739a53afc5a29bddf4ed8d55f85374ce16e3df1f3d580b563b097a13a'),
            (9, 0x7e4c0, 0x7e538, '402b5efc3199187fb70cfd921346a5704c2b0fb5ef02db928396fda234b78ccf'),
            (9, 0x7e594, 0x7e674, '9648c48a1b164c96d4265bff798a49e2f93f441c7bdec659c775bbc6c2a7a3cd'),
            (15, 0x23a78, 0x23ad0, 'c98e5265ed881e2b68d496648c6ca94bde7971d32ec0f04aaf7835a99db7f7bc'),
            (15, 0x23d10, 0x23d50, '01fa24fead38640b55e0413caa3339f414acf28e97092a03df57a149f9aa4097'),
            # Launch record, priority comparison, context copy and deferred cleanup.
            (9, 0xf018, 0xf078, 'e1f8fe8db9294f49fa3d79f2b35ec99ccee3f7ab51d1c948c2529a79bc4fd91d'),
            (9, 0x78260, 0x782ac, '7f289db96a5f964862d531171e30a1de18ec4358b6b497eb33ac5fff59f6b1f5'),
            (3, 0x2e64, 0x2f24, '745f762b734461fdebfdd0607755d76f0fb3cad1703c162d0392dab4befa9af0'),
            (3, 0x95a8, 0x95d0, '5e2b14f6b05dcfbd508e6de50b4c82438ed4b75be8e0800d9be304dfedd1d6fe'),
            (3, 0x1514, 0x1520, '21de7b48a66d28d094528261cece49ed4521377992c926c2a8777f729b488cca'),
            (3, 0x58e0, 0x5a7c, 'd470b9521e51768c1ff49a20ee119b73e3f83684aaa5b7ea1b434de7ff86f02f'),
            (3, 0xe4c, 0xebc, '9347a1562b07650ee520ff56f1716d33811b7946ab149dd2feb599fa10bf87c0'),
            (3, 0x5b84, 0x5b8c, 'd801263786545eaf65bdc0cdfec9f8664634977e70e311dc56e04da8f3b36d65'),
            (4, 0x24b0, 0x2540, '2f8904f0af39a69699eb6e5a12eadb291af47b95120ff5c68d05af42e46ea90a'),
            # Boot handoff, event list removal and method 13 descriptor providers.
            (1, 0x120, 0x19c, '1cd3943afe8c53e0a120c15acd4ac61ffef7d031daf2fe5e886333da620bdac5'),
            (1, 0x750, 0x7d0, 'b4533bf1d3f3cfc0af047b962651e1eb3744537085a5819dd040b33eb92f0369'),
            (3, 0x19f8, 0x1a8c, '286acbfb0b868e18dcf90d4ddc662900b6d6efdbca47f6104f1c186d1d532da6'),
            (4, 0xa60, 0xae4, '38f2313ef55390b15edbe5a60e280f53277ffcf1497f02a28552e61a450503df'),
            (4, 0x5af4, 0x5b28, 'ef241b130cfee8833b5c8ee6ba6445404292ceb695f759588e4cd35fe55601b6'),
            (9, 0x71480, 0x714ac, 'bc821fa889a407cdcba93cabd48f9f71339a6b008dae6007cfdef04de6116fbd'),
            (9, 0x789d0, 0x78a40, '3899535c723f3280e4f0c703bf3c82d6421e726cf887e5dfc9bdb39be8f3b1b4'),
            (9, 0x7e1e4, 0x7e30c, 'ade9d7826114ea3520c2a6377c41de1cc9215744c105c2aa63fa012c2c2e7e72'),
            (9, 0x78c40, 0x78ca8, 'bd884ba3536955bdd1a503cdad0462c0b16a0133db20cd4f8d1b5656d7f6f54d'),
            (9, 0x79c20, 0x79cc0, '6e6d6d0a27672f82f658e76b760f186b86ccbe62a1fafd8e1dc3a5bb20cea3e2'),
            # Observer publication, competing consumption and method 13 service records.
            (3, 0x10624, 0x10750, 'd7aed3b14e3e2181bce0dcca9c6a56f71395d48df2ca29fb7bb8361931ab2336'),
            (4, 0x5968, 0x59e4, '72ebc45c51489c1bb6cbcf475112dfd0c9f7b39127a92ba98c3198c66cb39c09'),
            (9, 0x786b0, 0x7876c, 'adb3b2892738432b614f63cb08297973e6bdff39ccc9d4844a52b56715ed3310'),
            (9, 0x78a40, 0x78be4, '47bd5372e390044d795cc11a17afa79d4b5156b047f890402b4e3696c0ba2e6a'),
            (9, 0x78dd8, 0x78e50, '8deffc73693d0b8e0bf9438a6b30d5b2d9baa803a154da771539fc9f1f2605a2'),
            (17, 0x260d0, 0x26110, '5f6c345c0373be75e16be4ea8a1434566fd25ff916d3e99a035b90824676aef1'),
            # Query output initialization and the fault scheduler tails.
            (9, 0x776e0, 0x77784, '8e64766dfd0f0f7d7df9c48e21db33e39496765fdb454467836695e2a610ea84'),
            (3, 0x125c, 0x1288, 'd1a3ebc6f3461333e9adfb676f2675260005c585b78d74d4dff53bfa983a2a58'),
            (4, 0x2b7c, 0x2be4, '16f205232a9fef5e3db124e3d95e8556068220241effc0edfc3806d15594543b'),
            # Startup zero ranges and separate pointer publication.
            (17, 0x0, 0x110, 'a8f85753f5d602cabf0eba47e432bdf59f3e92301b6d23cb7270d599ef3f124f'),
            (17, 0xf7d4, 0xf7e8, '29ae95f09212eee7f838af04b1682a94d37bf3d8a7ee670170bc36c9d05886f3'),
            (17, 0x2b0e0, 0x2b100, '245f1ff50fe76d4584a40561a146a2117e01e85421f251e5dbbdfd66ac4482e6'),
            (17, 0xa7950, 0xa7980, '6b094114fa9e9210f10a9f0cb083e7f854e5ad38d4ca474cb51eedda5636530f'),
            (17, 0xa7a94, 0xa7ab4, '032f1db0fd22c31787bc209ff0bc0ceb76e12f02d5c886277470be14a0981aa8'),
            (17, 0xa7bc8, 0xa7bd4, '86fea8c0bf4aa2603a0ffa596a2c264933b21a689f24d3e4f7ba7b4e9ac9e24b'),
            (17, 0xa7cd0, 0xa7d04, 'ef03e8a37f2d853f8cd359799e4034a7a2d781acbec5aae939698c131d1864a8'),
            (17, 0xdc7d4, 0xdc800, '8d9ea89d7e9a04eb2e049b418f44ffec763274ea0b5a2570eab0e97576349929'),
            (17, 0xdc8a0, 0xdc8c4, 'c3f177c43e3e270498d9504a46347cc9479c40bc31a54c0cbce020c6aab87f33'),
            (17, 0xf848, 0xf8d8, '096bf64167daaad7d10cad7063a44d25f0600d4c041140c244721f339c9c82fb'),
            (17, 0x259a20, 0x259a38, '33eaf8b18e26ed3b0d5829738ccf20dc70ddbc4c36d4ccc840c4d6a22ba8921c'),
            (3, 0x2c28, 0x2c54, '64eb6ba5b490ac5ca26188d9daa8834a735a97eeb8428e19c5d76bedb9fb3526'),
            (3, 0x3f1c, 0x3fd4, '0439233e4368d5420b29e9ea92033de7e6dcdbbd1df76f8c5808a6f0a0451d6d'),
            (3, 0x9508, 0x9520, '266869aca65c1ce78032be0cacace107c7e2edfd563aa0f0f26bae4080e8d254'),
            (3, 0x4600, 0x4614, 'a8bca4e54ffa628c0543784f861fc129e39fdf86c1aa3d300d81ae2819cab8c2'),
            (4, 0x4464, 0x44cc, 'd443ba0d3412715a9e31415d43412b67c9f70f2c993ca49f1a19b8be2f08e9df'),
            (17, 0xa7a84, 0xa7a94, '0e4fadd98619f5e6411cf019bbf8f04f876fcc4a4c6b6deb67e68e4d2c311419'),
            (17, 0xa7bb8, 0xa7bc8, '9c35befb4bd9fe72392e0625caa26df895c287a51839aef15c657970e88c660e'),
            (17, 0xa7cbc, 0xa7cd0, '280fca3e5d06d6270fc885f6aed5d79efaea574ab3b3be4fc84b21f4d522952e'),
            (3, 0x5d5c, 0x5d70, '683f703e738602fb11a4e8aa00e6b885344845a6ba1958d31b1aab2438ad542f'),
            (17, 0xdc8c4, 0xdc978, '5b4161c8515134c5d9b5c4a6e57050b4e8cf0615e4bb315de8a4010510c9ad92'),
            # Registration gate, secondary list removal and asynchronous queue.
            (17, 0x260d0, 0x260f8, '2a8d724fe2c5ad3e079721537c463d483bb018f4ac6d83ac937ffeab76284658'),
            (9, 0x76ec4, 0x76ef4, '31f5264a43ab2eb71891348a6982d081248e7f7a914175dfe29e8ed35f8df398'),
            (9, 0x2c4a0, 0x2c53c, '92213d2e693cd3c9005f597bb261421c3dcc8e1c7888ffd62fd7f3b1d0c8e79d'),
            # Handle close wrapper and two-word trap return.
            (3, 0x68c8, 0x68e0, 'acf0e77b091d58ca42b10a08d6366e09425963d881f263b2204dd202204f9e98'),
            # Registration reset and bounded service comparison.
            (9, 0x18180, 0x181b4, '6bc5c1465ec399bed56a76382f9c9f121aec24c0b067e2bb59facfe4b404529c'),
            (9, 0x7d618, 0x7d620, '26f45147148a2dc9c1d60c1c596f894e99345de7d1a4a788fa819c62f33d1bff'),
            # TLS error consumers, context handoff, waiter decrement and named open.
            (17, 0x85f0, 0x8620, '57025ffdb8f83934da2725a6613fd937f430da69e993b71702af782bb0ccc986'),
            (17, 0x8c30, 0x8c68, 'e57dacd5b73a7b2a90567151316ed277cb3fbdc0c7f5670576039dad3f70dc9a'),
            (17, 0x28b98, 0x28ba0, '279f1386917a9d1d28e41e0990f570c1cae21f9740ba7697120167e72a96da64'),
            (17, 0x28ecc, 0x28ed4, '0301377db24c058e953614b6dc88324a2f5b8152c5dae26bbff592ac5fd4b183'),
            (17, 0x187294, 0x1872cc, '586766cbe3e28b1786c4a738ff5168f99a6d03eedb553a5b4d45ba5f4514724a'),
            (3, 0xe4c, 0xeb8, 'ea0d3e89332a71c8c005aedcc9687fce42c7dd5ceb94e4adf68627e18ff7ba35'),
            (3, 0x113c, 0x115c, '51bd58717401ddb9e3da94340c972fde39d331eb935490ec6ab29516287ceafd'),
            (3, 0x1218, 0x1284, '97c46d8ee06c4927239d8f1305ea7ecfb16887b5f9737bc8b9b530a707beef8a'),
            (3, 0x33d0, 0x3430, 'c9cf27b825e8d6453bf7996c225a51058b56be04529935d22f9814d5c1630c9a'),
            (3, 0x5a94, 0x5ad0, 'a7bf9e87d8d1cc3795de24917fc9656bedc8fe456df466acbe35fe3cafc2455b'),
            (3, 0x5e8c, 0x5e94, '0fffd9599c49f899a711bfe0c157fb20761df5a940b3e7c3252f6380c9a35924'),
            (4, 0x5a04, 0x5a2c, '640d8096e0b0132e5c7030206ba302d2779e057271f7cafc42e74479ea3e12bd'),
            (4, 0x5af4, 0x5b68, 'e459764bb7f565ac3594937fa00287873785d98cf17957a9f0c4be8e18c18365'),
            (4, 0x2ab0, 0x2acc, 'f13c74dde2bf3375d39a2f18c5613094071b0875e5ced543605a4eec2a60c114'),
            (9, 0x7d620, 0x7d674, '7fa5d86245a8701de64d7b1dd4c6d794cbc30e24135fe48469e1c629c0889247'),
            (9, 0x7d270, 0x7d2a0, 'c3d0db17033c6312fcd15a875f1c54ba4274a0d45bae16b26f2322d552d6eab2'),
            (9, 0x7d3cc, 0x7d3fc, 'a286361fa617258cb3d0bfb4454fff2d9f4e3bbe8786ab24174c254fcc4dc8da'),
            (9, 0x7ce80, 0x7cf24, 'cebb2fea91e96657754aa7842859f86635cf4cc9bd0cefc7c011aa8fde6c5065'),
            (9, 0x7cf24, 0x7cf98, '895da2ebe30db9105e7a19afbf2111dc15f31a3ae7430bad40868cf7d1da30a1'),
            (9, 0x7cf98, 0x7d030, '376669d613ce66d06ebcf34987e36ee677231f6137e8e6466eb775c23a528f31'),
            (9, 0x77784, 0x777e0, '410585ba8e2faf4fd4f506657a6b95507df292c88c718738a71079225334ed27'),
            (10, 0x26aec, 0x26b3c, '78a05653a1fab3df384345482ea8dcdeeb2ee5132d57c7d68f44e305f46578c7'),
            # Key failure returns, requeue, trap 28 restart and allocator query.
            (17, 0x26164, 0x26174, '0c181541649f25cf6c9e00a71f6f81c4a20c6c195e0092b53492dd236db599ee'),
            (17, 0x8610, 0x8620, 'bdc7a21286b808bf15c46b87dbe50fb75ffcccc0a4a5e908b527d4b82c354d76'),
            (17, 0x8c60, 0x8c6c, '2d319c8e907a96de5351b87902f9415c133e76d82c9d903dc12b7a6033acd8d4'),
            (17, 0x1872c0, 0x1872cc, '4172cc0cb7f6d2fabd91ed9408267be0bba0796efc182d59daca75d879f4565a'),
            (4, 0x26f8, 0x27c8, '128c31a31076ee22559fe47529c3accb4a9fb66c489e12cb2d9e470841904938'),
            (4, 0x1874, 0x18a8, 'c92f3a0c2b8320a42da27eb7ea4105bf8fe0e0241e20a16322f59eee177137a8'),
            (4, 0x29fc, 0x2a70, 'a842e24ac3bac7cd24ef67b263572a7f3d5518cac4f714f1da0e60cc05b6a0c6'),
            (4, 0x2a70, 0x2acc, '01bc15487595e06482dc5a53f5f4b38a7f193c98a16b1395465670bb2829e70c'),
            (4, 0x3c14, 0x3c2c, '2bf38871587885eb39abdb89fb8e5c501a2477a0fab02353c5d4bbea86cfa636'),
            (4, 0x3f08, 0x3f30, '390baff709cde9f2041b7683afc759dfbe55c28bc0bf9bcf35d17f92ab9fe7a6'),
            (4, 0x4520, 0x4544, 'd9ed10cf7b6d7823c5aaee547a7e7321c22fcbfa3c970b8c560cd4588534af87'),
            (4, 0x4598, 0x45c4, '477713b29cf61b2976e580b9ba3387e41b0b2ca5d48436cdc080b7de4d07ea26'),
            (3, 0xfe8, 0x105c, 'c9cd7508b1cb523385cc69fe3a16d381fb533014ea9887176646088108bc7599'),
            (3, 0x6470, 0x6540, 'c65e1b60d0546e1c0de69275ee9b3849d3dd1b239f2012c606a1aeb9f82cca15'),
            # Trap 28 operation 5, physical mapping reads and named-object aliases.
            (3, 0x6540, 0x6660, 'b6db9d2d236ea8f678d0f92c33103de0bcff8243041bcd05b866e38070a6d48f'),
            (3, 0x6660, 0x67c4, 'ba8d5afdfa7fdee9e86e2d0029e073f0f7362c70f40095fffaeb0cf6a9fbd990'),
            (3, 0x69ac, 0x6a14, '6dd66c0f2e6c2f2d45e8309554cd9b639a8f49d5916ec5d34b74cd9203f3ff81'),
            (3, 0x6c68, 0x6c78, 'b6ca934157c91ae33760bab38d1e27d9a496627690ac20692e26fe8120789f56'),
            (3, 0x59e0, 0x5ac8, '3e23cbe37e27b6be08f9d99e9cd04106f4e688e6d7096aab383e3542db362132'),
            (9, 0x1f3dc, 0x1f3e4, '1481aef217fc2085dec8f3932bceea3e36a59594b8a0de14051bd6c8a2fccefc'),
            (9, 0x77784, 0x777cc, '949eb128f1230bbd1d810760a8a22cde60bebef0051f236ff08dfa65bd5957d6'),
            (9, 0x77870, 0x778e4, '4c46c7ba8eb53d76aeb4c8e907c2768603159c83cb95af1fdf1fa1e5db3d192b'),
            (15, 0x5a24, 0x5a90, '6be75527b403cc3676cd5b13d75c0d34bc3e65d8ecc0abc041fde883f9c489fe'),
            # Slot lookup, ready queues, saved continuation and cleanup consumer.
            (17, 0x4528, 0x454c, '20544a51faca45c5a74cedf060969b1536f94cfcc478784c602ad32af169a2b9'),
            (17, 0x26110, 0x26164, '16b3d99e904607e97f1220b4d236e0aa20172031a6570c3ce489aeee065dd5d9'),
            (17, 0x187290, 0x187294, '204bff1a4af47311d9779606150d14a6cd08d1b5f0d5ad6c4e5340234a5e589e'),
            (4, 0x28c0, 0x296c, 'e28fb69c0ab0e8871a0f57f68c999938f6ec74e6386251839c905434459b4630'),
            (4, 0x2cb4, 0x2ce8, '010b245bd4e00d0439f66a1e27032f9e6e8536c48b8cca3c497484ad0ea220f6'),
            (4, 0x1740, 0x1770, '746d27481dfb57816d32d5fb7a81c421878be56f099d63543ba0194af37d3149'),
            (4, 0x18c4, 0x19b0, '8a3d1e9bce1fc0de1cb27cea6c09cb71cf967ae9a420ba8f47c5e3fa278daaaf'),
            (9, 0x7ee80, 0x7ef38, '477606c0b9c66d8de6fd04ac2a0a42604a20d469835c80ea18c6af2034d000cf'),
            (1, 0xa40, 0xa68, '9456d7c07da71774d8c6b00eed5572efe21760b9bd8def28741440983b650452'),
            (1, 0xfd8, 0x1088, 'e7392c62a0788fa8616abd0ef41d3fc33b6f5e3754c6273a674ca6242b0c2a0a'),
            (1, 0x1128, 0x1170, 'ab4775260b017552819da2111ebeb1c9cead6ed95f4e9b68d4db1218bc10eb51'),
            (15, 0x14658, 0x14760, '7395ea8cd6363fa3c9a1f83914164a5e3434e9e987b389df8c6127a0c0367c26'),
            (1, 0x3e00, 0x3e40, '5810c07a8238b0b75061b738557beedb1246b2466c54f7966a12dc3fdd3f1c8e'),
            (3, 0x8fa0, 0x905c, '608a095db87f85f793bcf696b0183a718ca7fdaaefc71e6669e32beaf9e1d31b'),
            (3, 0x9080, 0x913c, '89e2828fba2a9fc658925a74f1ff5b6c59d6eb4a4f62659d1315952d1292eec6'),
            (3, 0x8e48, 0x8e8c, 'a45a7736fee5062fb3856e854b603d5767e5b1e2699576dcc53e7e4aa2f8703d'),
            (3, 0x91d4, 0x91f8, '02dc864ac9b80f09874060d3a8bfe2c563baebba70702b199ed2bac0f977e964'),
            (3, 0x9214, 0x92ac, '306007afbeb9714802830c9ce6572ff8898a4da5f75fd1fb21f0afa31863db6d'),
            (9, 0x2e360, 0x2e3bc, 'e65807691a88011d71e43f3b87ae07da7972934d96d7da4ac82238443e6e0e67'),
            (9, 0x24c5c, 0x24c98, 'b987d7d948210d6621aea4f919c8128cfd6a9cb3b61a2ee4c0f7c0e5eb71f4b7'),
            (9, 0x2ac80, 0x2ad40, '37a51508542c4e19cda0fed8f66b8fbfe3ef3867055160489c4c00e9350962d7'),
            (9, 0x2ad40, 0x2ae10, '9477ad5059bdf22263da220bd3d823fc66ff11f15433bd4c526a57e19bca2c39'),
            (9, 0x2ae10, 0x2aefc, 'a8119a5d07c45af8fd282723d2b70b9e4226acd6fa6d28643342987392c402b4'),
            (9, 0x777cc, 0x777f4, 'bff763d35a59d59acd4ea2677ae7ed19f13bf4b7f53fe924b4d37d6b9b87043d'),
            (9, 0x778d8, 0x77904, '959f0b1c954d0bc547fdce97ab034c611c1272eb61f10755292cf195e553f6a9'),
            (9, 0x77998, 0x77a38, '2afcc78a71977dcbf4351204d0ef7d15b51e0e87b5bc2be7dbb4e7f32c900912'),
            (9, 0x77b64, 0x77b78, '47f30f94b7174b97b838a94d785c09c45708ba00dbe63e4a72881aac9b85c688'),
            (9, 0x1f864, 0x1f8a8, 'fdb5593350d4417a5735411303b6b85defb25fcb577b8afea36ac65548065682'),
            (9, 0x7e0ac, 0x7e108, '06c32c3b265ee33bf5dd1da9cdc824f6b13e59effc3abae453bd6e14c093fbb5'),
            # Destructor publication, scheduler handoff and PID cleanup branches.
            (17, 0xe92c, 0xe9a0, 'c8d0cb81e4631ff57a410d80a0d9399e4588b70fffc2189611116697a2f7bf2f'),
            (17, 0xda74, 0xdaac, '5ab46e9a16f40debea00de576ca537f2cd1ce15d01a8417970def2aa041b0025'),
            (17, 0xb400, 0xb428, 'b6833ea7ba6dd1ba1f97c476c9f06d6b529044724d6187b9373af1d1ab85bdac'),
            (17, 0x186940, 0x186950, '36eea7c91864659a670723a2ecfe96f74dd1c5b0feff8a420e7166b8ea67d2a0'),
            (17, 0x187250, 0x187294, '581c6dfc71dfb0d6ac04eeda5001e359c6d0e7a85e1e04df29263da5322ba28d'),
            (17, 0x260f8, 0x26164, '85799cccc978f225b03881593909071557b57aeda6723417fd44bda02fa1f2f1'),
            (17, 0x49c0, 0x4a00, '66196bbd5ea6f4b6eb7373949b4259e80325b34f8cd1256badacfab7e714b2df'),
            (17, 0xf4a0, 0xf520, '8d99341d54dafbc2595df9cba8fef26ec785ce3d7df352ea15c4d99ce4635f0e'),
            (4, 0x5af4, 0x5b74, 'c27a8e93a035c81759cdc50122c9c849eab5d40552a68486f4e1b81916f1aab9'),
            (4, 0x2540, 0x25c0, '3bf007887ebe1f9787c09807bf4d46f62002b97588ce7be65166cf698ec743bc'),
            (4, 0x2af4, 0x2b7c, '0ea1b8bf4189c675cca32850cb6e5823a560cdad9ee8fb2053814981f2e50611'),
            (3, 0x1250, 0x1284, '341d4b1022a31fa2b02d07cccef2413de6014315ef8c9dcd865ba049322eab52'),
            (9, 0x229a0, 0x229cc, 'a37770b307f50ae769d2cc201df643d5c85d7d0358c58572d66ce828155163ec'),
            (9, 0x2836c, 0x28444, '80ee2f7a7b3a98c0672e3b6555d9888180eb3c997c64fff7c19a0bf3f0ee8413'),
            (9, 0x28480, 0x28528, '9878205ce56d9afc7db9d3f6662444f88e29abf673de7705ab3ec6b8f923961d'),
            (9, 0x2b210, 0x2b2bc, '98da387273159c5b66eea82e9cdf5f63c55b0e9077aa69fee8627523bb9a2a7c'),
            (9, 0x242cc, 0x24360, '0f951239d26809e7eaafc71fc993ace6c596b1502075cd7d7784e88b82603a1b'),
            (9, 0x31098, 0x31138, '2623131714f5a4afce2441cb01a6b92a7873c0a428679c9ee2915b66ed6a5a84'),
            (9, 0x76e80, 0x76ec4, 'f4b2833b605b43501ddb7ba6c0a32a0e0ba1a2f4f458321a25cfea5c4052155b'),
            # Per-thread slots, trap 39 routing, group retirement and PID lookup.
            (17, 0xe9a0, 0xea60, '3b4eb7643ced8a6549e286ad0c93a1a60eb53ff27fd498917ef5b8cb13121a04'),
            (17, 0xef64, 0xefec, '6fc28d24fb9f4e17ed8d11170fae96cb84cbeab5a6acb18327a86d3ca00c901a'),
            (17, 0xf068, 0xf0a0, 'e5a94986c23f162e8a446a5188412f0d8496eb5aab8549da621d46a8ff82d979'),
            (17, 0x25e78, 0x25ec0, '73ce841b046b871546fd9d5d7a653fc861ecd05db107aa364194b9e9b1905b73'),
            (17, 0x18753c, 0x187578, 'c44650d53e1bbf7d6848591169ce5a6ad662390f9ff9c5d8f72a026c002f13c2'),
            (17, 0x8c80, 0x8ce0, '61130ecb10b881c7009b9f3f65215b62292a74e7029e76096c3e884ae522a430'),
            (4, 0x17dc, 0x1824, '1d2ba30b0c687f7fbbb75b6292e0409a6f949bb11f7031f1d307ce4d75729f7c'),
            (4, 0x45ec, 0x4688, 'c9ad7bbba3d904bcead61cb6ec81002e68d1b21cc04db79534f55a26684cd378'),
            (4, 0x5a30, 0x5b28, 'd7884045bb62ee8ce5b83a4e52a85ee9320f5685c057d3af27b63a2f5d1b0515'),
            (9, 0x30ee0, 0x30f24, '6f9a9189d094848db7ccf8e56c4be3da3f3913829ae3362ada36f581156d5b72'),
            (9, 0x31004, 0x310c0, '67dbcd039c498bb4a48f0c75a18b9811461620db901913e79b8d6bf3941cff1a'),
            (9, 0x28330, 0x283b4, '17f83b96e87ef90029e07aff5acc492701f4b19ef9e64b4aefe32d1c4a3c0f3d'),
            (9, 0x28444, 0x28528, 'e7651bee3943ba4860ac8eb3e18fcfb9c1912046b2b4deaae10a6ed6d3541bca'),
            (3, 0x105c, 0x113c, '8039b9d2e33c566794ed9233d50b9e5caba5acb6b33d6f82649088ceb31d1624'),
            (3, 0x113c, 0x1204, '68fca0222aecd0e966a125ceafb13ebe82c1e28bc0a09248eb99f54bf060b390'),
            (3, 0x1204, 0x127c, '9d2d70ee48fe954363282b07a299fc9ffc331b5289957007d67ef5e97dc1ead1'),
            (3, 0x2f60, 0x2fe4, '9250e48b6794f0b1cb299b4f2e06c5ce80db0e3d5b0c3c90ec87daf811b8a0e9'),
            (3, 0x4728, 0x4730, 'c11db0b158d5c6582304d6a89e8545c8e93127c65db17d7e657a1640adc265b4'),
            (3, 0x47f0, 0x4810, '84b70774bba932aebb517be60e40130c401de671654f30b502a664a6170e24ff'),
            # Wait buckets, callback slots, GLINK receiver, proxy publication and cleanup.
            (17, 0x6970, 0x6a04, '1aeaaf06b10b7d52e31bb5ff9c6413dcb971ad3a7083d2db810ac8195c4252e6'),
            (17, 0x8cac, 0x8cc0, 'ca437ccad2dbc9e3c066ba1bc5869d88a54b5f868568cccf5f14e63ecdbd4dd7'),
            (17, 0x187438, 0x187484, '7b79be80c73cbc49cec2ccbff2d01343e333f52232aff8de17ff93c51de85f71'),
            (17, 0x187504, 0x187548, '61ca47a3ba45fbaafc56e8e178cbc82719a49e7ed1afb62292ac223e4a5d2f0c'),
            (17, 0x187580, 0x187614, '9bc745e84ba6fbe8a2e4daf4ae9ad215fcd275303ce9449a01440b5064ff1afc'),
            (17, 0x187614, 0x187688, 'd66d98680b9503a076c8c8c67bc8a6f9497f9b09a90f37372d2367934890f465'),
            (17, 0x1877e4, 0x187820, 'b7a6aa4f5d1af4c82fdd922f17bcce59c89012265e0d59cc0ad9385c0d67736b'),
            (17, 0x18783c, 0x187890, '07fee1ab6f5cea4f0da266192ff350e84543976000b9ec9e5ef29df2af5c18e4'),
            (17, 0x187964, 0x187978, '9853499279c4fa4256ca9f88c1c4e6afcb224e0e184523d3615d56b4860617e1'),
            (4, 0x3120, 0x3164, '2055ccdc6c9068693718f043981a7a6a9f3249fbfdd08224bd4760dac9d00077'),
            (4, 0x332c, 0x33a4, '9c37c11e95e3ac873f80f2903ac3df1d3378dcb01cfa5f15a4767dd1ab239acd'),
            (4, 0x33b0, 0x3460, 'f5218b31eb55ccb2ebbc95c76cd21e9660210c35442e11b36fbcad6e46af452a'),
            (9, 0x7da54, 0x7da70, '1d7aade9705dc01670b7e9d04bcdc43e7afcd31429f2b8742671af3618d4b15c'),
            (9, 0x7dad8, 0x7db04, '12d1abf0b282d0a15a075e3f74f36002d3afb843c7e404fb1b99c0a759fa8242'),
            (9, 0x7db04, 0x7db6c, 'b1b4266609057621069e738886d4ca035f5e231fd477e2993e57384ad6ad1d9b'),
            (9, 0x936f4, 0x93700, 'c86897d99efb2cee0fbfa2307926a9b504f712296acf980742d941fe5f42296f'),
            (3, 0x58e0, 0x595c, 'f9c68f0ba7b48ba9e4842beb4482ac359d28a127d6179e298657f08d33d96a24'),
            (3, 0x595c, 0x59a4, 'bfad930680b88a636cdab1517226a117c3b60f21bcac57006f48ae8201a5bcc3'),
            (3, 0x59a4, 0x5a0c, 'df4e36ed9d2850c12530bbcb212ceb84672f0e66cf5c69ada38ceee5ddae8868'),
            (3, 0x5a0c, 0x5a7c, '8cf15d2a77d1a593591f1ca9a1147e36096300c037205dfb63970d9cfd93e7b8'),
            # Contended lock, endpoint event 3, method 81 and operation 4 lookup.
            (17, 0x6ab4, 0x6b00, 'cc162a7ac411920727ffc980c762e01ca0a20623803d77e7c33d7cb5d0044057'),
            (17, 0x6b74, 0x6b90, '9e76cccd4c9496f67506db812bbf54d0f27ea5a3c5cd0ce775b9af6a816b2d16'),
            (17, 0xe934, 0xe9a0, '9e0f4457dfec4e83f5bdece8208ad65cc9810f457dd3c75c25c68e5f731bc472'),
            (4, 0x2f90, 0x304c, '65c5a597b3c6571d4df2b79c1841d11d025b77f09672bfebbfcb6cc19ec229d2'),
            (4, 0x30bc, 0x3120, '65433882e7dea18b843aaf389bae08a4fdf3fa89ad68f3c8f044e3b1d83e951d'),
            (4, 0x32e0, 0x332c, 'eec5c52cc5fbdd62fd13d8ded7362cabd99ad7c241e06fb97610eef88985a99a'),
            (9, 0x93228, 0x93238, '3fbb0be35acc0b2e629ac70ab3b503f3601998b329b447f4c2bb3af7cc6cc51f'),
            (9, 0x93374, 0x9338c, 'ad760a29447d0bd821aab9425d823f03e0f064df3a31ec91adb3b0cc01e507f0'),
            (9, 0x8f2d4, 0x8f2dc, '69296b01ce4750be1787f4b965f1b6927eadbd38d8f80f55ee316bb5eed076d8'),
            (9, 0x8fe60, 0x8fe70, '28560cdf94a40c63b6ed290830b1bbf7023d9786fe010af56594eced3ef1f06e'),
            (9, 0x8fef8, 0x8ff10, 'd2556a14d6cecbf66315058cdeab00d6940616e1b3c043d4c61bae1187a545bc'),
            (9, 0x92990, 0x92a18, '9c16ecc30829328e440c7a0103cec3c2d23027ee0f4a1fa94b620c47a9f10b57'),
            (9, 0x92a44, 0x92ae0, '0fb8cab5479cf60bd7c7334a1db70d8f0f84331074a9a40eaf5cfad4112cca94'),
            (9, 0x92bfc, 0x92c30, 'c9e3062375e3d97b4ed00fe6b103d6a7f861e6432108fd08576505f2c5e1fd51'),
            (9, 0x9365c, 0x936cc, '38ac57054bc4d33cdec0723f58cbf5670c501e47a03493721cfa266a5991caec'),
            (9, 0x7a67c, 0x7a6b0, '3f67996ba3dd900143395b9dde0906d95399387afeacaf9e3b13c383ba2fae34'),
            (9, 0xd2f0, 0xd350, '7085c106d17409ffc1498108dbf49eb7ce12beb434257a6d0de937e897375c8e'),
            (9, 0xd570, 0xd5a4, '14cee7ad1545036dfa20224e701d2511698c68b7d78257f03acc952af14f6652'),
            (9, 0x31068, 0x310a8, '4022bacb13c036ee7fc43098ba7f9b87a0d98c2290bf8d458351e0843d1715d8'),
            (15, 0x82b8, 0x82f4, '6906d52b7887d0e43ae72d3a8d5a56eb9724394b5805f4d1799dbefe606f08f7'),
            (15, 0x5800, 0x5858, 'd089142f319f4c53f7aaa1648be513877bb4b56591488f15377976137dbc61cc'),
            (15, 0x589c, 0x58b0, '1e213a369adc43b4cd3026cd8c3b73bd9f6bb3d41adc8295a4fb08a3564b9f51'),
            (15, 0x5930, 0x59bc, '74875ff1b8d89fc2180f66c61fc4dba0c2fe93edde60735922dca69b7f8e0d41'),
            # Trap 26 selectors, operation 4, QDI missing slot and channel-local wakes.
            (3, 0x148cc, 0x148f4, 'ec4b9cf6368b81e5c09b0782ec7a21dc83215cde0294bce139f4f1b0202d4552'),
            (3, 0x3300, 0x33d0, '4bcf2cc206588006fcb46cf981ca1906e0e4258625b8dc695a4aa980e180f37e'),
            (3, 0x4448, 0x4464, 'da864831430186188d74d40cf41404e6d59b21e84a71ac635a2fa4d6c3308dee'),
            (3, 0x4490, 0x44b4, 'c6685feb8483fb08197988e1e9be0cbde9b3b4c808cc4fd955463399e541dc5b'),
            (3, 0x47dc, 0x47ec, '9b2c642d6a0e0e84c5542a561b5e59a48b3be36bf000b0b9efb6dc585d60ba4c'),
            (17, 0xf4b4, 0xf53c, '4a67d7d82cbb92d67b2d76b4cb814ce09fe1d28221aed887c4550a79a756009a'),
            (9, 0x1284, 0x1290, '78580d6f0bc37fa4f748e5e8c87511500eb86d254b91e68c72208e734c9007c7'),
            (9, 0x90378, 0x90400, '8cae0e19301c03fc9f69db1871a70673d7ef298cfd1bb957bf9815abf6961475'),
            (9, 0x90474, 0x90504, '6643fe0d344a8161cafc3f8412a2610ebf8a4773d0a49e0a7ef165b6a720a00d'),
            (9, 0x78654, 0x786ac, '550fbc1606439f253bd82b5014bb1c84c8b2bbc07eccaf7b8b5ab8c9bbcd7302'),
            (9, 0x75b38, 0x75b60, '305cc37b3398dea3ca1722ab1da21a76e001c8096e24718fa818a8898e121056'),
            (17, 0x6a38, 0x6ab4, 'e2053b6edc866c175c61849bc8d818914739914598d024f464673e754af01ec4'),
            (17, 0x6b40, 0x6b78, '1438291f5ad15c345bf40c733f542873226c878bd0bd1f41b26a06505be9a0d3'),
            (17, 0xe934, 0xe994, 'ab07bd32195477814ea66fb3b8e21392d837feec754d6fc5736a6e4869c003d7'),
            # Startup flag neighbours, reaper delivery and checked versus unchecked dispatch.
            (17, 0xe920, 0xe92c, 'a01f6924b5db47ab5ae915814851ec1bcef5135a3b56538dc8816c3f7892faaf'),
            (17, 0xfa48, 0xfa80, '37e410ef0a4f2bdc695439dfc7e8e852a025395a7e41eeee5680dd64956b4242'),
            (17, 0x10248, 0x10250, '071dcc58ee9d505ba575fa963ca9789dd8abb3a1c7bc0c926622ce498d879983'),
            (17, 0xc0650, 0xc0678, '9466edea363383e3edda33127156cf4091541c1d0d26c0140f20ae21da335853'),
            (17, 0xc178c, 0xc17a4, '052f4e0b524183fb9ca3fbc3eae7e5d1c3872bb88966ca787ee16c3ab4bf9023'),
            (3, 0x44b4, 0x44c8, '7ad3950763e9b9b92153d5f5335a73be3455a9dda72a869f6a068acf67604148'),
            (3, 0x44d8, 0x453c, 'ad16acb1ae1ce12986e0c64932157dc362ec7406eaaa3200e49aa5f572942e92'),
            (3, 0x46ec, 0x4714, '54a14712b558e79b47161d91a218549390385d0f0bbc29fe944917c4e4ac60b5'),
            (9, 0x1f3d4, 0x1f414, '88a0314bba3e9ae34ec82d10dede13dd291a66bc5e556db01ae9f04432927ba8'),
            (9, 0x282f0, 0x283b4, '4d4e695eb9ef700b8d83ad1b996658296651f890dea785e313c7578559ef3bf8'),
            (9, 0x28444, 0x28490, '0a757e5bbd7dc78a923d99f68403db4b207b5901f96a879659ab9cd64915e3c9'),
            (9, 0x7f4cc, 0x7f4f4, '3648c91a8c2fcd81736b11b3ea8bd828e6d52d1f870d4b66b700c2fd7f137c35'),
            (9, 0x88cbc, 0x88d00, '9af460775041e49134fd623e74b7329e46f2a8df6023f8121bef187e4b851449'),
            (9, 0x88ea4, 0x88eb4, '833d86d42b76bb6b0b141fdf11460d3f2c564572ff12859837655cb7fb1f0a92'),
            (9, 0x88f40, 0x88f74, '50769992ae90f482dc8ea9c125f4b75822217b025a121c53d9278a53fcba76e7'),
            (9, 0x75b38, 0x75b5c, 'db6a384b5a92b607d06d4f1c51d9887ffb41ca62d14b74ca040dbfe3f6f00229'),
            (9, 0x78678, 0x786a0, 'f42e42c3e2c2412933c6c4fdf14d97e7daf617c3e36c0e35f9fc62c6f8e4ab9e'),
            (9, 0x80090, 0x800d8, 'e21344049f864036e1ec9676e89ca8f60c09a1c19d68b2df77fa54c2391941db'),
            (15, 0x5f28, 0x5f68, '5e52fc2b44711aa2894dfa3905ed69ad63e2a982efdcb9161dec1d305c407746'),
            # Startup gates, retirement consumers and method 80 replacement.
            (17, 0xf450, 0xf4a0, '66513a6d69bccfc4555f5a82deffcab1c537a7581c61300a0dab3879c2654199'),
            (17, 0xf53c, 0xf570, 'b9a1734fe81ce4a12949c5dd277e44e105e04e88d23818d59921e8c04b4e2392'),
            (3, 0x5830, 0x5860, '237f86fa8cd55b4bb6c0facda0c0ae738d8ef6d8cbf3f3cb8f3b2fd9d6ef634c'),
            (3, 0x2f60, 0x306c, '79266d6fc5fb5bdc4b8fbc2254ed961b36cd192a9d56ce32b0333d3d8fe4487f'),
            (3, 0x4714, 0x4740, 'a978ab01de6f35a2b52ca1fa6a27fff1a770bc18fb8a49bfae66929cc9143f3b'),
            (3, 0x47dc, 0x4868, '7dce2660315b5f2edb90d41d393fa5421e489239084902312482c3897f5e4634'),
            (3, 0x49dc, 0x4a00, '470350dffd1feb3fdbba74adc464566cb2b1f2c42760fb9930221136dacbe90e'),
            (9, 0x75630, 0x75684, 'aeeddb0c7fc9be51e8da54fe47256acd9d665f5d4c321d8134c05ecc14631229'),
            (9, 0x78218, 0x7824c, '1e5663651c064a0101f90470aa8790c0a6a4248df2446dbe0ed841bd01b6d718'),
            (9, 0x78654, 0x786a0, '36adb328b3972472ce95facd942b2429f43b0911eacfcff53b8f61474f1abbe3'),
            (9, 0x7febc, 0x800d0, '44a8cd6e3c576565cbf51ed8754c9a4c3313b3b729c65ce547e1593144d301fc'),
            (15, 0x59d8, 0x59e4, 'c126616d82568b80e554d27812d08ec968154adb710f5d2d0ca82de17220bbd5'),
            (15, 0x5a24, 0x5aa8, '84d7c674ac3d09d9f667353bed935ca5ebe4701fac9823f90093f51ca5cbc982'),
            # Context initialization and trap 103 record publication.
            (3, 0x2d80, 0x2dd0, 'a86844e2594cc31a88865727c2d61f0dd4f74a5ef7aa55d62650d554bc14afd2'),
            (3, 0x2aac, 0x2b3c, 'b9c5ee88aa7e83022bcf78296557941ba9aaf909318f188b1bc6af5eddcc5414'),
            (9, 0x753ac, 0x75494, '3953ca930fff2386f5647a8ff59ba1951be83c34abae10d4e209b561d3615b62'),
            (9, 0x756bc, 0x75b58, 'b2b5a263bc508cc64c09d0b82844c6088c821062a829cf36e6b357b0c6d64d8e'),
            (9, 0x7c4d0, 0x7c57c, '80c74b72638b184d78cc0d51740f0e1e7c172c9a671970c65c66e8bdac4e3b0b'),
            (14, 0x7550, 0x7580, '17b0761f87b081d5cf10757ccc89f12be355c70e2e29df288b65b30710dcbcd1'),
            # Startup callers, context dispatch and reference transitions.
            (3, 0x5918, 0x59a4, 'b6c810fc014fa1c3d6c0ce5dbb2e00db1a7014458ff73d1f6d5e9c41ee3f4d82'),
            (3, 0x4220, 0x4284, '1ab27d76f90d4818647fb0521b7e70bb5c89bf6dc0d09d3db930dbe99ff7d327'),
            (17, 0xf4a0, 0xf53c, '3cb54ad97ee298c7de22103fa9d5011a41b372c2e339ba8b1a620072a9fc809e'),
            (17, 0x186134, 0x18616c, '3d101ea61bff08e4e5ff0fd79235326e5161ada4d45700bb729f26cbda7d6b55'),
            (17, 0x24e9b4, 0x24e9ec, '7a9c95ea8b62cc7e807650c83078460ac1f2b9ce9345b4f5011cba6aa76814d6'),
            (1, 0x4d54, 0x4dd4, '18905cdbcffd2172bbadd2de68c65a16890580c6e28874e11f257e93cf6cbf97'),
            (3, 0x43fc, 0x448c, '8f6c7a6b427c992fb92fb4575ab520fc08c99aadfa8c65f5ba74d6991703632d'),
            (3, 0x2cdc, 0x2d80, '249b1b4e6c8473ae4247d66300b46589d0de39706dbd847f4ae9b516a9e65712'),
            (3, 0x3394, 0x33a8, '777d043edfcd2bee2f0c980cbd5e6f7d20742ef6bdfd94deb91c2a42c3484c9d'),
            (3, 0x5860, 0x58e0, 'a51bcf3064c83a390b4961142ddae4155bb91deabad3601464942990d7289cbe'),
            (3, 0x58e0, 0x5918, '65c68f09d14e10cfbe05103f470746b22cabca4bb233b8fdf34c9117358ba1e9'),
            (3, 0x59a4, 0x5a64, 'e8de4a5b2ec1c9c6175b70be1b1f9abad20b800aedf371714a42c85c586ac3e9'),
            (3, 0x5d70, 0x5d8c, '36f1903da11c181a06bd31b09c7097847e74ea294562fc527505247834573099'),
            (3, 0x93e4, 0x9404, '7116ee55b7342ba669b03f79b0a65e670fd071c44e7fece36c644362e0771549'),
            (3, 0x9508, 0x9524, '2e85af8ac24bd6fd9825c67f31e1004507bffc78e5ee92bc77b5d14841faabfb'),
            # Scan error return, bitmap release and candidate saved context.
            (17, 0xc1108, 0xc1130, '399809c8c50a66afa483adee15ab3737caefa047549651d55cd67a02f8339ec1'),
            (17, 0x25fec, 0x26004, 'ed4781128f5606789f10ab30320b260bc0cb5b5253f17c8fb0731b3e3ae04d8a'),
            (17, 0x24e9ec, 0x24ea20, 'c047705468d4a75d5015ebbc97189b30f510f9e76731a2311c20c91b1e462324'),
            (17, 0x26004, 0x26030, 'a926019d199cfecf17c1b27c5e1f5c1b83d4e4a84fa316cc3d7fab05f5d9603f'),
            (17, 0x2b0fc, 0x2b11c, '80c870e6022657599c3645dd9bd0286231ff0e9e24404879029d48df42100b5b'),
            (3, 0x63d8, 0x6424, '2eb2e068dc005c2c9e63a6aecbb3a7aa6b0ff190628217df6cb4a9ea944d950d'),
            (3, 0xff68, 0xff84, 'baa2b34fdf9b0a04772091c96e57ce526cea3076ec420ee5460f15f607c27368'),
            (3, 0x5bac, 0x5be4, '5fd60db6e3a8185b323a1e5d1300b8918580bb7f7d9ba102d07ecb0cbccd0900'),
            (3, 0x2ba4, 0x2bd8, '600edf2532506f050b3c60469e693a1d49061524928972cbf7e29fe0d965119c'),
            (3, 0x92f0, 0x9308, '8dfcb81be5a2c0b5ad7b56759851f44f6e09d90751813a23043b6264bd0a28f7'),
            (15, 0x5c38, 0x5ca4, 'fcfa94347750b8ec8504c3c077f017a534558a7999fb4b1009338fd6e91ccf7a'),
            (15, 0x5ca4, 0x5d0c, 'de69c08d45fd3f606d4af22362ea70ed78b0877ad58091bbb03eb281849d2d71'),
            # Separate reference drop from handle retirement and profile reuse.
            (3, 0x2c54, 0x2c78, '0cfe0934361787785bb7bcf054ad1b5a22ca4e4f03731f440d6158c3b61a41a5'),
            (3, 0x5b18, 0x5b74, '40da0fdb33d1325ac2dc5a68181e32824e7f50b663a7771bf42284a18dc0cc84'),
            (3, 0x5f00, 0x5f34, 'e90c02be168ddaac91b1445b781b4dea273a7a787167e13fbb37f690e53344c6'),
            (3, 0x5fd0, 0x6034, '2bda2c9dfc47f7b35b2ff7096a9fe1ece6c9dfe41114f662239f9cea31e91d86'),
            (3, 0x62d0, 0x6468, '3ad0418a2a1a5c68f975472ea663abb34283921f29dded41390f58166defd320'),
            (3, 0x6d68, 0x6dac, 'd56cb487dbc43488c8c39826979546decaa51b574e6da76e7a1486fded7e6fca'),
            (3, 0x6f34, 0x7034, '010fad661a82a313f63fed6e8dab71356a3442f6d3575fe0f7d14d69fea07671'),
            (3, 0x7218, 0x725c, 'b762fdf33f246828da7dee15ec17ed1267cc6577120fc5e4ba916dedf14c7181'),
            (17, 0xc0540, 0xc055c, '7a1bcbb314836352ec2405e5cfe3e65b2cbadcf9aaeb45953c9bb0a76dc5310b'),
            (17, 0xc1680, 0xc16ac, 'ccb2db62d0bd0aab2fdce6238e1393daa48b329fdbe70d7e515dd38cd1a72ccd'),
            (17, 0xdc2e0, 0xdc304, '5603edc0f0bd65637364adf2261fc1ab3f7b7882fd3969bf188cf4839a2fe646'),
            (17, 0xdc6dc, 0xdc6f0, '4130f37672010821bd148e448f5a81f66e50b864c56af8f9e2dcc7489710c2cb'),
            (15, 0x5a24, 0x5a8c, 'b20d5713f44b47d4dcc73be801cbf564d7503fda1446746e216b70e41a03754a'),
            (15, 0x5c08, 0x5c80, '1ede52a2002111aeb68c26f6a872a52411ece40c74d758a4daeccb080b9b7520'),
            # Object attachment, selector records and candidate client 4 method registration.
            (3, 0x1b58, 0x1b78, 'a66514282d63b6ea81bcd9138e1fc50ceff18d5338968cf255b190aa19805025'),
            (3, 0x5ad0, 0x5b18, '9cef1eb1e709243b15db1f721d4db8e62e9843b15f2e0f2aa88242bc2f712c7e'),
            (3, 0x5bb8, 0x5be0, 'a1ba84335836524d5c0ed36d86059e90a6887bc7cb08681088a6d75e96e7d56b'),
            (3, 0x600c, 0x602c, '1f32f7022da13f2a72c668fa920e41e6d6254d87b88c346f76a0d865dfaae3e8'),
            (9, 0x1374c, 0x13760, '388c4b88cb0cd7aa14deb13e718ad17a291e6b9c14235ee9532a4a8a54a7de46'),
            (9, 0x1f4b0, 0x1f51c, 'fc18022457348429719dde2870f504a2160969a4b78981b67ef16745de61b49e'),
            (9, 0x776c0, 0x776dc, 'a59dd3a5e9b98d91948fcfbc16ddade26bcf622477a16fbedf804eabd4f6fa61'),
            (9, 0x78408, 0x78444, 'd57b4f7fabbd09a4e9f2fa2c8769354852735c401d354403665125988b027d11'),
            (9, 0x7d618, 0x7d670, '9085fdeacaae4b45a01551c77740caa296da5455e42ef03d3e78e0729f86bde1'),
            (17, 0xdc42c, 0xdc4d0, 'bc4e5ece95db60954f586a2a1809c83d162a56107d730dc5f412f6c6f980fb3b'),
            (17, 0xdc978, 0xdca1c, '6d3f9c8db1e660549aae826b4a8d97b9c88a2efd550b4fc7663c10c98092b345'),
            (17, 0xdca1c, 0xdcb10, 'ef86027bb23b8917ed81639a4581ba9ef72c4445661e4d1fb1b35af63dd34058'),
            # VOOC before configuration reset, parser guards and trap vector inheritance.
            (17, 0x2b0fc, 0x2b184, 'abd7e1671ad626a229fd1bb72d046b9e6f9fd033af94b3c9d7576d87741c9be9'),
            (17, 0x2b278, 0x2b2ac, '6cb6058c545338d3974491b98e745a0d33c440955224bcd92004acd9ee862a32'),
            (17, 0xb25f0, 0xb266c, '369aa39b38dc523717741f211e923e3d05e6faef179cfbe05d22b44aaad2c25a'),
            (17, 0xb276c, 0xb27a4, 'd3eea143e27dddeafd45acd5e96839036a42d245acaf02b654356aa7b206675c'),
            (17, 0xb27cc, 0xb2844, '33d399bdb03611edd042654dab70fe31da38bf69ee05095bb3624e4e24201956'),
            (3, 0x5bac, 0x5bb8, '71503cbf35d817ebc7cce6a94a9cb588ca2ec3d76430010ddd401b2508caf545'),
            (3, 0x5d44, 0x5d5c, '685e0edfd284ed48f6eb180f3cbadc87d05a164328c833f28828d862e6fc2d57'),
            (3, 0x626c, 0x6288, '00c161c938f7539229a1af3a3c4376511c72f348295fb24fdc21eddfaf8ca2a9'),
            (3, 0x14a34, 0x14ab8, '34485a15b1fc750bce7d49133ce65a09002dc34c3c97c5c48b6d6c1f7027ef61'),
            (9, 0x7c2b4, 0x7c2dc, '823624ee120d19819bdb5cacf5641b6762f56aa941d28673635d6278fb7fc261'),
            (9, 0x74270, 0x742d4, '3f2036a3cd36eea82b842f05641204d52877c8a0acbca44bffb00eb708a0a5ad'),
            (9, 0x862c4, 0x862dc, 'f571a88e97652ce962ad3acbe16b45e4b74ecdb283c81911ec5f23451de0d831'),
            (15, 0x5c08, 0x5d0c, '8f6739a6378c0bd4011cea920317982551542ce7a17aa4133432c8d1edb3cbad'),
            (15, 0x13ed8, 0x13efc, '7e62e800d98a0a317add69d5dc6b10b6bf0b9673a0912b68dd3e86a078ee8363'),
            (17, 0x116d0, 0x116f4, '7e62e800d98a0a317add69d5dc6b10b6bf0b9673a0912b68dd3e86a078ee8363'),
            (17, 0x2b0e0, 0x2b120, '16624de044b4cb10af74fbb7b8d7c7353ce01d7312b4368dbeeb7d5ad000792d'),
            (17, 0xc178c, 0xc17a8, 'c8cf9059791c05e2d06ecb0901a5e646371ec01106e0a89cfdea04473725b0f2'),
            (17, 0xb2518, 0xb25e8, '3cf3fe0d032cb5e1372ae1b55cb55199f4288a710894fb5505ea00ebd06cce85'),
            (17, 0xb27a4, 0xb27cc, '5e59fd9e87a0c040151c17673122b23b3fac663a020632db88bde2ce21909c83'),
            (17, 0xb67c0, 0xb6838, '222062d2bc7fe9909a40a84ceef3802017812cf81c75616b89833c403bbcb9dd'),
            (17, 0xb692c, 0xb6950, '43f7c92a206e185628196582383f4a61fcbccc1c8ee437c7233b3781c0074c34'),
            (17, 0xb7058, 0xb71c0, 'e41ff46e05222b9b42e3bf2f1bd798cd0eccb1cc6fb96c85174c68ee3db88c71'),
            (17, 0x1132f0, 0x1133c8, '66574ae716772d7df6d74cb4ad812753ca230ddaa4005ef80c9138952b7283d6'),
            (17, 0x113df0, 0x113ea8, '5b64db977579a01c99b63e6808efe00687d0ec7612824b8d422cb22da0a589c6'),
            (17, 0x122200, 0x122368, 'deb47abf1055a91a25ae9198a15704ef640b5c579816730706575fb50f1a7d3e'),
            (17, 0x122410, 0x12245c, '715bff1c0ac1ac03af5a04708e8943e89b6262a5dcc689597327fa64e4405147'),
            (17, 0x122580, 0x122590, 'ad21616c135271515965aad145595062f3a60e376d8f416ecb85524ae26f1292'),
            (1, 0x77c, 0x790, '53942633e05c6056f7a90c2b058007caedb37c024c79bfc60fbec4bae182e66d'),
            (4, 0x20, 0x40, '1eb2b1744027a1e731d293d68d316d79ff072dd154d2e6480ce6c887242dc553'),
            (3, 0x3fdc, 0x4284, 'bd247b1bea951961afcde11854a7d23a6cd4ef04935534f47e0ee3ea542a2f14'),
            (3, 0x30c0, 0x3170, 'cfbab1571dc732d5c0e09a686b48461a9d94a0e1d16bff67e7d6a665eca4860e'),
            (3, 0x10218, 0x10248, '0b41a7b50debd32781bfe0262da9059ef68236606e96e0085dcea835d42e242a'),
            (3, 0x14b40, 0x14b58, '97939e2e5d3bce6782c2318a396be1b119071301fa3ccd5ff1c00461f937f5f9'),
            (4, 0x13bc, 0x13e0, '121782a526350a852adbe792fd750ac9567a0376963e03585ab3385a7dceb21b'),
            (4, 0x1420, 0x1424, '7fd02d8ea42519fc421672bef6f06969234eb320e888db5c685e134979422a96'),
            (4, 0x1790, 0x18bc, '2f9549fbf51bb311c28161b362009146ea11cdb8c1b026cd9369e71a5f7c9059'),
            (4, 0x4400, 0x4420, '36c742186f6bbdbfd6ae04bf6e4573781df9a21df5aa0e8c731eb81b319d0a5e'),
            (4, 0x26f8, 0x27b8, '096690453c60dcc7ad0988e1df8d11c083e77f6e1461af90425106aeab7a387e'),
            (3, 0x1bc8, 0x1bd8, '2e67126d1f8497caa77c630e81757e4a00c428e7b05ff6e0d46fde53a5448a1a'),
            (3, 0x2030, 0x2058, '2b7d0f9e443867c3e3920d012dd6a4d6cb003136793f257b846c12a12ff00662'),
            (4, 0xda0, 0xe00, 'f4d2aa4bac916bb71885fc2b43da91a0e3961152cc0b9302511e34d0c0fae97a'),
            (4, 0x3aa0, 0x3b70, '09b88dff0bc4a76b992c0cfdb1003c3bad75d51d539715363955c6f5ab99b948'),
            (3, 0x14da4, 0x14e70, '42d20d4e8a3db4e974fba4e4251f68f8e86ec4b7ed2e14a37f5fcc56f602a609'),
            (3, 0x1be0, 0x1d34, 'fdce20b5b143e94f70c81b287bcc7fc0c1debdadde7d312c32f9f4fb8fd9c8ec'),
            (3, 0x1f80, 0x2030, '58a0ce7135b97fd171afb62f3324849ea32fa06b45c021563e8bc8cdc87e134b'),
            (3, 0x1fb4, 0x2058, 'eef2f87f2e0bf3fe59db3675fa96bac2da5152684996df88e9ebf5c073992a6f'),
            (4, 0x3b40, 0x3b70, 'b195cbf003550cfab5a2c1ffcbce3ff0f9c112f5b5f41995eaeee9466c8fe88c'),
            (4, 0x1424, 0x1428, '5b5e4856e7f0ce8d3885a97caaf4052e04d813aca2a7c779365ac2bebe8f506e'),
            (4, 0x1640, 0x16bc, 'b7a80bbe826e3d264768147b1be869b203eb31a21a5853c275ed6566d5ea30ff'),
            (4, 0x1784, 0x1790, 'd0824bc180f8a89f99efccbace99a119a2d8d08d8eeff41044e0476a5a765940'),
            (3, 0x14b58, 0x14d4c, '85ca282970c9854d7382cd9d66d5b8e2ea90ade1dc341b65f4211de672e5e175'),
            (4, 0x34f0, 0x3514, '4bab1a0b2e82bef3613997f478e7ee2e53fa9c8fbba0d48f69df8c2fc6c07cbc'),
            (4, 0x38fc, 0x3aa0, '9967d1ab85477b056ba6e819eef0fd34d134300c10dfb10d4cf3dfe6254d0012'),
            (4, 0x476c, 0x47fc, '95adb613cf53a0684a627b93d4ce525c10a1aee843f8b5ef01bbae070c1676ee'),
            (3, 0x1d34, 0x1d5c, '4eeb8bf284b8684cf422859e325f16113932f7d4188fa92135a9b3b8ab817ff3'),
            (3, 0x14d50, 0x14da4, '4a9f68f3028dea4c5c578745777b62415e884a4dad9006db7c6e2e08f4978ecc'),
            (4, 0x3bbc, 0x3ca4, '55d1206aea6fd2c872c5fbf02329c34cb7cb8357504465f59f4b640c0323b74d'),
            (4, 0x1400, 0x140c, '765b6b5faebb46faac9db83c7fdc54c96494d753df95a4735cb30ba861bfc11c'),
            (4, 0x1550, 0x1574, 'defa32bf0df80a726c5bf50c00b473188da8ba4bd66dda0248c4a6c947f44480'),
            (4, 0x1d68, 0x1e1c, '9194cabbf46a465f35aededdab0968d3e76d37a3ea4f452e4c44bda4b3f2c7f1'),
            (4, 0x1fa0, 0x20a4, 'cef223311b45a3af3cfd2fc86eec46673e50e611977b1db28f5b0818fd0aa7ae'),
    ):
        require(hashlib.sha256(retained[index][start:end]).hexdigest() == digest_hex, 'ADSP trap path')
    for base, first in ((0x9dd0, 0x2669), (0x9e48, 0x2369)):
        for offset, address in ((72, first), (96, 0x2651)):
            require(struct.unpack_from('<6I', tables, base+offset) == (address, 0, 50, 100, 0, 0),
                    'QRD vote register descriptor')
    for offset in (0x2689f8, 0x26e798):
        require(struct.unpack_from('<12sII', segment, offset) == (b'iusb0_tot\0\0\0', 0, 100),
                'USB vote descriptor')
    require(segment.startswith(b'DALDEVICEID_SPMI_DEVICE\0', 0x25653b)
            and struct.unpack_from('<II', segment, 0x2572a0) == (0x6025653b, 0xc422529a)
            and struct.unpack_from('<4I', tables, 0x1658) == (0x6025653b, 0xc422529a, 0, 0x6025afcc)
            and struct.unpack_from('<I', segment, 0x25afcc)[0] == 0x600207c0
            and struct.unpack_from('<I', segment, 0x25afd8+36)[0] == 0x60020ac0
            and struct.unpack_from('<I', segment, 0x25afd8+40)[0] == 0x60020bac,
            'SPMI named device and read/write slots')
    for table, index, target in ((0x2c7b50, 3, 0x1d2374), (0x2bf36c, 6, 0x19d778),
                                 (0x2c1fd4, 0, 0x1b3628), (0x2c26c4, 0, 0x1b7464),
                                 (0x2c3708, 2, 0x1bbf8c)):
        require(struct.unpack_from('<I', segment, table+4*index)[0] == 0x60000000+target,
                'Vote selector and event eight dispatch')
    require(struct.unpack_from('<5I', segment, 0x25a380) == (10, 11, 12, 2, 13),
            'ADC threshold status mapping')
    # Logical ADC names and candidate PM07 rows. These are static descriptors only.
    for logical, name, row, channel, scale in (
            (11, b'VIN_MUX_DIV16', 0x255c98, 0x12, 16),
            (12, b'USB_SNS_V_MV', 0x255c48, 0x11, 16),
            (46, b'USB_IN_I_MA_PM_07', 0x255c70, 0x17, 1)):
        pointer = struct.unpack_from('<I', tables, 0x71c8 + 4*logical)[0]
        require(segment.startswith(name+b'\0', pointer-0x60000000)
                and struct.unpack_from('<II4xII12xI', segment, row) ==
                (pointer, channel, 1, scale, 7), 'PM07 ADC name and descriptor')
    for index in range(5):
        require(struct.unpack_from('<I', tables, 0x80a0 + index*156 + 124)[0] ==
                (0 if index < 3 else 0x600f24e0), 'VIN divider callback')
    require(tables[0x56e4] == 7 and tables[0x95b0] == tables[0x95b8] == 2,
            'External gauge PMIC index and wireless IRQ previous requests')
    require(list(struct.iter_unpack('<4IdII', tables[0xa8a8:0xa908])) == [
        (0x3654, 4, 0x3607, 0x3675, 0.1564, 0x60251630, 0),
        (0x3654, 8, 0x3607, 0x3677, 1.17594, 0x602515e0, 0),
        (0x3654, 1, 0x3607, 0x3671, 1.955, 0x602516a0, 0),
    ], 'SMB alternate measurement descriptors')
    require(struct.unpack_from('<4IdII', tables, 0xa888) ==
            (0x3653, 8, 0x3606, 0x3664, 0.48875, 0x602515e0, 0), 'SMB input current conversion')
    for logical, name, bsp, count, index, code in (
            (46, b'USB_IN_I_MA_PM_07', 0x2553f0, 28, 14, 0x17),
            (55, b'IIN_SMB_SMB_A', 0x255430, 5, 3, 6),
            (56, b'IIN_SMB_SMB_B', 0x255470, 5, 3, 6)):
        rows, size_ptr = struct.unpack_from('<II', segment, bsp)
        require(struct.unpack_from('<I', segment, size_ptr-0x60000000)[0] == count
                and rows + count*40 == size_ptr, 'ADC physical table bounds')
        pointer = struct.unpack_from('<I', tables, 0x71c8 + logical*4)[0]
        require(segment.startswith(name+b'\0', pointer-0x60000000)
                and struct.unpack_from('<II', segment, rows-0x60000000 + index*40) == (pointer, code),
                'ADC physical channel match')
    # Follow the DAL name record, property list and BSP pointer for each current source.
    require(struct.unpack_from('<4I', segment, 0x256b78) ==
            (0x60256c78, 0x60256b88, 20, 0x60257150)
            and struct.unpack_from('<2I', segment, 0x256b88) == (4, 0x60255330)
            and struct.unpack_from('<2I', segment, 0x255330) == (0x60255300, 5)
            and segment.startswith(b'VADC_BSP\0', 0x256cb0+0x19c), 'ADC DAL directory')
    require(struct.unpack_from('<6I', segment, 0x255328) ==
            (0x6025538f, 10, 0x60255300, 5, 0x60255328, 1)
            and segment.startswith(b'ADC_WORK_LOOP\0', 0x25538f), 'ADC queue pool')
    require(segment[0x25aed0:0x25aee8] == bytes.fromhex('454610111213151618191a1b4a4f50525354555c5d6c6de5'),
            'ADC error snapshot offsets')
    for device, name, bsp in ((1, b'/vadc/pm8550b', 0x2553f0), (2, b'/vadc/smb1398_1', 0x255430),
                              (3, b'/vadc/smb1398_2', 0x255470)):
        pointer, queue = struct.unpack_from('<II', segment, 0x255300+8*device)
        key, offset = struct.unpack_from('<I4xI', segment, 0x2572b8+24*device)
        require(pointer == key and queue == 0 and segment.startswith(name+b'\0', pointer-0x60000000)
                and offset == 0x480+12*device, 'ADC physical device')
        kind, slot, end = struct.unpack_from('<3I', segment, 0x256c78+offset)
        require((kind, slot, end) == (0x1280019c, 24+device, 0xff00ff00)
                and struct.unpack_from('<II', segment, 0x256b88+8*slot) == (4, 0x60000000+bsp),
                'ADC physical BSP binding')
    require(struct.unpack_from('<4I', tables, 0x2488) ==
            (0x6001ab30, 0x6001ab40, 1, 280), 'ADC driver callbacks and device stride')
    for base, methods in ((0x259a4c, {4: 0x1a4c8, 8: 0x1a4fc, 12: 0x1a53c,
                                    40: 0x1a5e0, 44: 0x1a5f8, 56: 0x1a640, 64: 0x1a674}),
                          (0x259a9c, {4: 0x1a7a8, 12: 0x1a7cc, 24: 0x1a80c, 40: 0x1a850, 48: 0x1a8b4, 52: 0x1a8cc}),
                          (0x259ae8, {4: 0x1a9e8, 8: 0x1a9f8, 12: 0x1aa0c, 24: 0x1aa38})):
        for offset, target in methods.items():
            require(struct.unpack_from('<I', segment, base+offset)[0] == 0x60000000+target,
                    'ADC method dispatch')
    require(segment.startswith(b'PmSchgChgr_SetDigIterm\0', 0x28a5d9) and
            segment.startswith(b'PmSchgUsb_SetUsbinCurrentLimit\0', 0x289586),
            'charge termination and USB input limit labels')
    require(retained[9].startswith(b'/sim/\0', 0x22dc34)
            and retained[9].startswith(b'/ramfs/\0', 0x22dc90)
            and struct.unpack_from('<II', retained[9], 0x22c348) == (150, 0xf0181270),
            'method 150 file provider registration')
    require(struct.unpack_from('<I', retained[1], 0x4d54+25*4)[0] == 0xfe5275e8
            and struct.unpack_from('<II', retained[9], 0x22c3c0+(80-3)*4) ==
            (0xf011138c, 0xf0111570), 'review attach source or file handle operations')
    # Same raw word at both restore sites. This does not establish a live translation.
    require(all(struct.unpack_from('<I', retained[1], pc)[0] == 0x6c02c000
                for pc in (0xaa4, 0xf68, 0xf90, 0x2f1c)), 'review saved TLB operations')
    require(struct.unpack_from('<I', retained[1], 0x4d54 + 26*4)[0] == 0xfe527600,
            'thread attach operation 27')
    require(struct.unpack_from('<II', retained[9], 0x22c350) == (151, 0xf0181270),
            'method 151 handler')
    require([struct.unpack_from('<I', retained[5], p + 40)[0] for p in range(0x9f18, 0xa0d8, 64)]
            == [0x7f, 0x7e, 0, 0, 0x68, 0, 0], 'trap 28 group permission masks')
    # Profile pointers can change independently of a thread's copied selector.
    require([struct.unpack_from('<I', retained[5], p + 28)[0] for p in range(0x9f18, 0xa0d8, 64)]
            == [0x7f, 0x7e, 0, 0, 0x60, 0, 0], 'thread profile masks')
    require(segment.startswith(b'/dev/glink\0', 0x2b8135) and
            segment.startswith(b'GLINK_QDI_GET_CB_INFO failed: %d\0', 0x2b828c) and
            struct.unpack_from('<I', segment, 0x2b80fc + 2*4)[0] == 0x601877e4,
            'GLINK receiver and state notification')
    require(struct.unpack_from('<I', retained[9], 0x2328c0 + 6*4)[0] == 0xf0104000 + 0x9365c,
            'endpoint event read dispatch 262')
    require(struct.unpack_from('<I', retained[9], 0x22c3c0 + (83-3)*4)[0] == 0xf0104000 + 0xd350,
            'method 83 copy dispatch')
    require(struct.unpack_from('<I', retained[9], 0x22c3c0 + (81-3)*4)[0] == 0xf0104000 + 0xd570,
            'method 81 object close')
    require(struct.unpack_from('<I', retained[1], 0x4d54 + 3*4)[0] == 0xfe527490,
            'operation 4 cleanup target')
    selectors = struct.unpack_from('<16I', retained[1], 0x51d4)
    require((selectors[0], selectors[3]) == (0xfe53791c, 0xfe5378ec),
            'trap 26 constant and revision providers')
    require(struct.unpack_from('<I', retained[1], 0x4d54 + 4*4)[0] == 0xfe523000 + 0x44b4
            and struct.unpack_from('<I', retained[1], 0x4d54 + 10*4)[0] == 0xfe523000 + 0x44d8
            and retained[9].startswith(b'Reaper got exit on PID 0x%x\n\0', 0x22d3bb),
            'reaper registration and receive operations')
    require(struct.unpack_from('<I', retained[1], 0x4d54 + 4)[0] == 0xfe523000 + 0x447c,
            'thread context operation 2')
    require([(retained[5][p+60], retained[5][p+61]) for p in range(0x9f18, 0xa0d8, 64)]
            == list(enumerate((0, 0, 2, 2, 0, 1, 2))), 'QDI selector defaults')
    methods = list(struct.iter_unpack('<II', retained[9][0x22b4b0:0x22b4f8]))
    require([(i, fn) for i, (method, fn) in enumerate(methods) if method == 61] == [(4, 0xf017c408)],
            'client 4 method 61 registration')
    require(struct.unpack_from('<I', tables, 0x7194)[0] == 0x6025653b and
            segment.startswith(b'DALDEVICEID_SPMI_DEVICE\0', 0x25653b), 'pre-scan DAL device')
    # Literal pointers only. Calculated addresses and runtime writes remain possible.
    for address in (0xfe528bac, 0xfe528bad, 0x602ef760, 0x602f0460):
        require(all(struct.pack('<I', address) not in data for data in retained.values()),
                'review vector setter or b18 table reference')
    require(struct.unpack_from('<5i', tables, 0x2460) == (0, -1, 0, -1, -1),
            'second b17 trap table defaults')
    require(struct.unpack_from('<5I', tables, 0x1760) == (0, 0xffffffff, 0, 0xffffffff, 0xffffffff),
            'IRQ wrapper dispatch defaults')
    _, _, base, _, filesz, memsz = struct.unpack_from('<6I', header, 52+18*32)
    require(base + filesz <= 0x603d6998 and 0x603d6998 + 121 <= base + memsz,
            'runtime PMIC records outside file data')
    require(retained[6][0x65b8:0x65d0] == tables[0x7410:0x7428] and
            retained[6][0x6dc8:0x7034] == tables[0x7c20:0x7e8c], 'USB duplicate dispatch tables')
    for offset, name in (
            (0x287b48, b'PmSchgTypec_GetCcOrientation'),
            (0x28ff26, b'PmWls_SetAiclOptionsCfg'),
            (0x2903fe, b'pmqbg_sdam_get_periph_fifo_data'),
            (0x2912aa, b'PmSchgVooc_SetVoocTxData'),
            (0x2ce631, b'dc_get_power_supply_properties'),
            (0x26429a, b'battmngr_plat_scpqchg_qbg_r1_enable_wireless_tx'),
            (0x266236, b'battmngr_plat_scpqchg_qbg_r1_update_wlstx_otg_context'),
            (0x26d5a9, b'battmngr_plat_scpqchg2s_extfg_r1_enable_wireless_tx'),
    ):
        require(segment.startswith(name+b'\0', offset), 'PMIC dispatch label')
    require(struct.unpack_from('<3I', tables, 0x7410) == (2, 0x600e9a00, 0x600e9dd0),
            'USB peripheral init and removal slots')
    # Only the observed two-word table load followed immediately by a word load.
    # The low five bits of the latter select its destination register.
    loads = segment.split(bytes.fromhex('b275030682c78291'))[1:]
    following = [struct.unpack_from('<I', tail)[0] for tail in loads]
    slots = [((op >> 5) & 31)*4 for op in following if op & ~0x3ff == 0x9182c000]
    require(len(loads) == 45 and following.count(0x7502c000) == 15 and
            sorted(slots) == sorted([0, 16, 36, 40, 44, 48, 76, 80, 88, 92, 100, 104, 108, 112, 116]*2),
            'direct USB table load offsets')
    vectors = (0xfe125c20, 0xfe125a20, 0xfe125e20)
    require(struct.unpack_from('<3I', retained[5], 0xa0) == vectors, 'trap dispatch vectors')
    check_mask_dispatch(retained, vectors)
    require(struct.unpack_from('<I', retained[9], 0x268bf4)[0] == 0xf0409c98
            and struct.unpack_from('<II', retained[10], 0x56c98) == (0x2000139, 0xf0224358)
            and struct.unpack_from('<I', retained[9], 0x268bf8+36)[0] == 0xf02243c4
            and retained[9].startswith(b'DAL_PLATFORM_INFO\0', 0x268c30), 'platform output provider')
    require(struct.unpack_from('<2I', retained[10], 0x227e0) == (8, 0xf03d57c0)
            and struct.unpack_from('<I', retained[10], 0x227c0+3*4)[0] == 0xf036cbec,
            'platform directory slot')
    check_gpio_directory_name(retained[9], retained[10])
    check_spmi_profile(retained[17], retained[18])
    require(struct.unpack_from('<I', retained[10], 0x231c8)[0] == 0xf01035f8
            and struct.unpack_from('<3I', retained[8], 20*4) == (0xf04b45c0, 0x478400, 0),
            'initial method 78 boundaries')
    # Handle 4's first ten registrations include method 78. Selector 5
    # indexes the fourth target after subtracting two at 7d57c.
    require(struct.unpack_from('<II', retained[9], 0x22c310) == (78, 0xf018157c)
            and struct.unpack_from('<I', retained[9], 0x22c264+3*4)[0] == 0xf01815b4,
            'method 78 selector 5')
    require(retained[17].startswith(b'DALDEVICEID_SPMI_DEVICE\0', 1613063483-0x60000000)
            and retained[17].startswith(b'spmi_devices\0owner\0', 0x25b7ac),
            'SPMI owner properties')
    require(retained[9].startswith(b'apps_remotectl\0', 0x275938), 'apps resolver name')
    require(retained[9].startswith(b'remotectl\0remotectl1\0', 0x277e56)
            and struct.unpack_from('<I', retained[10], 0x57d5c)[0] == 0xf0254a3c,
            'resolver service registration')
    require(struct.unpack_from('<I', retained[9], 0x277f5c+2*4)[0] == 0xf0255020,
            'resolver request selector')
    require(struct.unpack_from('<3I', retained[9], 0x268bec) == (0xf02242f0, 1, 0xf0409c98),
            'platform descriptor attach and ID list')
    require(all(struct.unpack_from('<6I', retained[18], off) == (0x2952, 0, 50, 100, 0, 0)
                for off in (0x9f20, 0x9fe0)), 'USB limit descriptors')
    require(struct.unpack_from('<I', retained[10], 0x44884+64)[0] == 0xf0104000+0x2eda4,
            'GLINK ordinary TX wake callback')
    require(struct.unpack_from('<I', retained[10], 0x44920)[0] == 0xf0196ef0
            and retained[9].startswith(b'/dev/glink\0', 0x232931)
            and struct.unpack_from('<I', retained[9], 0x2328c0+4*4)[0] == 0xf01975a0,
            'GLINK service or method 260 slot')
    require(struct.unpack_from('<II', retained[9], 0x26b130+12*4) == (0xf022bd94, 0xf022be68),
            'L2 lock and unlock selectors')
    for n, vector in enumerate(vectors):
        require(struct.unpack_from('<I', retained[2], vector-0xfe106000+45*4)[0] == 0xfe003299,
                'trap 45 queue lookup')
        require(struct.unpack_from('<I', retained[2], vector-0xfe106000+86*4)[0] == 0xfe102c8d,
                'cache operation trap vector')
        for trap, handler in ((32, 0xfe002f91), (17, 0xfe0030bd)):
            require(struct.unpack_from('<I', retained[2], vector-0xfe106000+trap*4)[0] == handler,
                    'mutex waiter vector')
        pair = struct.unpack_from('<II', retained[2], vector-0xfe106000+95*4)
        expected = (0xfe001150, 0xfe52cf80) if n < 2 else (0xfe0013bc,)*2
        require(pair == expected, 'trace marker vector changed')
    require(struct.unpack_from('<I', retained[18], 0x72cc)[0] == 0x60283452 and
            all(retained[17].startswith(value+b'\0', offset) for offset, value in (
                (0x283452, b'IIN_SMB_SMB_'), (0x2559a1, b'IIN_SMB_SMB_A'),
                (0x2559ed, b'IIN_SMB_SMB_B'),
                (0x2cc023, b'Info: %s: smb139x_get_iin_current_pmiv010x: isns: %d mA, status:%d'))),
            'SMB139x current channel names or log units changed')
    for entry, name, target, length in ((0x1ef3cc, b'qurt_mutex_lock', 0xf0041b40, 16),
                                        (0x1ed56c, b'qurt_mutex_unlock', 0xf0041bd8, 60)):
        index, address, size = struct.unpack_from('<III', retained[9], entry)
        require((address, size) == (target, length)
                and retained[9].startswith(name+b'\0', 0x1f2ffc+index), 'directory mutex target')
    # Literal targets in retained segments. A name lookup or
    # computed address can still reach these functions.
    for target, record in ((0xf018a1dc, 0x1ef0d0), (0xf018a1e4, 0x1f2ca0)):
        literal = struct.pack('<I', target)
        require(all(part.count(literal) == (index == 9) for index, part in retained.items())
                and retained[9].startswith(literal, record), 'trace wrapper pointer inventory')
    require(struct.unpack_from('<I', retained[18], 0x20+36)[0] == 0x6000bfd0,
            'remote platform proxy method')
    require(struct.unpack_from('<10I', retained[10], 0x30) ==
            (4, 0xf02ed004, 6, 0xf02f055c, 11, 16, 5, 0xf02f6ffc, 10, 0x5756),
            'trace dynamic lookup layout')
    require(retained[9].startswith(b'lib%s_skel.so\0', 0x276438)
            and retained[9].startswith(b'%s_skel_invoke\0%s_uri\0', 0x276471),
            'resolver skeleton and URI formats')
    for name, target in ((b'dlsym', 0xf0256740), (b'__dlsym', 0xf0256740), (b'___dlsym', 0xf0299200)):
        entry = trace_symbol_index(retained[9], name)
        require(struct.unpack_from('<I', retained[9], entry+4)[0] == target, 'resolver alias changed')
    for entry, name, target in ((0x1ef0cc, b'qurt_trace_get_marker', 0xf018a1dc),
                                (0x1f2c9c, b'qurt_trace_changed', 0xf018a1e4)):
        index, address, size = struct.unpack_from('<III', retained[9], entry)
        require(trace_symbol_index(retained[9], name) == entry and (address, size) == (target, 8)
                and retained[9].startswith(name+b'\0', 0x1f2ffc+index),
                'trace trap wrapper changed')
    for vector, irq in zip(vectors, (0xfe537b41, 0xfe537b41, 0xfe0013bc)):
        base = vector - 0xfe106000
        require(struct.unpack_from('<I', retained[2], base+20*4)[0] ==
                (0xfe0013bc if vector == vectors[2] else 0xfe52b3c9), 'trap 20 dispatch')
        require(struct.unpack_from('<I', retained[2], base+67*4)[0] == 0xfe005075,
                'trap 67 tagged lock entry')
        require(struct.unpack_from('<I', retained[2], base+28*4)[0] == 0xfe004521,
                'trap 28 tagged entry')
        require(struct.unpack_from('<I', retained[2], base+39*4)[0] == 0xfe004679,
                'trap 39 tagged entry')
        require(struct.unpack_from('<I', retained[2], base+32*4)[0] == 0xfe002f91 and
                struct.unpack_from('<I', retained[2], base+17*4)[0] == 0xfe0030bd,
                'contended lock wait and wake')
        require(struct.unpack_from('<I', retained[2], 0x1e700+4*163)[0] == 1, 'root priority default')
        require(struct.unpack_from('<I', retained[2], base+26*4)[0] == 0xfe5378cc,
                'trap 26 dispatch')
        require(struct.unpack_from('<I', retained[2], base+103*4)[0] == 0xfe527221 and
                struct.unpack_from('<I', retained[2], base+46*4)[0] == irq, 'join and IRQ handlers')
    require([struct.unpack_from('<I', retained[2], v-0xfe106000+106*4)[0] for v in vectors]
            == [0xfe537a35, 0xfe0013bc, 0xfe0013bc], 'trap 106 registration paths')
    require(struct.unpack_from('<4I', retained[2], 0x200c8) ==
            (0xfe537b58, 0xfe537c30, 0xfe537d4c, 0xfe537da4), 'IRQ operations')
    require(segment.startswith(b'ufcs_qup_unregister_isr\0', 0x2e7a50), 'UFCS ISR removal')
    require(segment[0x25b00c:0x25b010] == struct.pack('<I', 0x60020dc8), 'SPMI unregister method')
    require(segment[0x2c7c64:0x2c7c72] == b'ChargerThread\0', 'charger worker name')
    for model, main, indexed, method, slot in ((50, 0x7f60, 0x8718, 0xec550, 0xf9230),
                                               (71, 0x7fc8, 0x878c, 0xece10, 0xfb6e0)):
        require(struct.unpack_from('<I', segment, 0x294ea4 + 4*(model-32))[0] ==
                (0x600ee41c if model == 50 else 0x600ee468), 'QBG model jump')
        require(struct.unpack_from('<I', tables, main+60)[0] == 0x60000000+method and
                struct.unpack_from('<I', tables, indexed+28)[0] == 0x60000000+slot and
                struct.unpack_from('<I', tables, indexed+60)[0] == 0x600fa8a0, 'QBG model slots')
    for model, trigger, control, read, result in (
            (50, 0xf2f00, 0x81d8, 0xe1fe0, 0x7778),
            (71, 0xf2f60, 0x8274, 0xe200c, 0x77e8),
            (76, 0xf2f70, 0x8310, 0xe208c, 0x7858),
            (89, 0xf2f70, 0x8310, 0xe20bc, 0x78c8)):
        for base, target in ((0x295328, trigger), (0x294114, read)):
            require(struct.unpack_from('<I', segment, base+4*(model-32))[0] == 0x60000000+target,
                    'alternate PMIC model dispatch')
        for copy, delta in ((tables, 0), (retained[6], -0xe58)):
            for offset, target in ((control+56, 0xf12c0), (control+64, 0xf13f0), (result+48, 0xe03b0)):
                require(struct.unpack_from('<I', copy, offset+delta)[0] == 0x60000000+target,
                        'alternate PMIC trigger, status and result methods')
    # Join the virtual child array to both the property and driver directories.
    for child, name in enumerate((b'/vadc/pmk8550', b'/vadc/pm8550b', b'/vadc/smb1398_1',
                                  b'/vadc/smb1398_2', b'DALDEVICEID_VADCTM')):
        key, queue = struct.unpack_from('<II', segment, 0x255300+8*child)
        prop, name_hash = struct.unpack_from('<II', segment, 0x2572b8+24*child)
        descriptor, attach = ((0x259a34, 0x1a6d8) if child < 4 else (0x259a40, 0x1a918))
        require(key == prop and queue == 0 and segment.startswith(name+b'\0', key-0x60000000)
                and struct.unpack_from('<4I', tables, 0x1670+24*child) ==
                (key, name_hash, 0, 0x60000000+descriptor)
                and struct.unpack_from('<I', segment, descriptor)[0] == 0x60000000+attach,
                'ADC physical child attachment')
    require(struct.unpack_from('<6I', tables, 0x9f80) == (0x2707, 0, 50, 100, 0, 0)
            and segment.startswith(b'Info: %s: mcp_cv_wls_sub_startup_main: aicl_results_ma=%d', 0x2c2ba9),
            'wireless AICL result descriptor and log')
    require(struct.unpack_from('<4I', tables, 0x45b0) == (0x6001d098, 0x6001d09c, 1, 0x568),
            'alternate ADC driver callbacks and device layout')
    require(struct.unpack_from('<6I', tables, 0x9f38) == (0x2a52, 0, 50, 100, 0, 0)
            and struct.unpack_from('<12sII', segment, 0x26e7ac) == (b'iwls_tot'.ljust(12, b'\0'), 0, 100)
            and segment.startswith(b'WLS_ICL\0', 0x26e807), 'wireless vote and limit descriptor')
    require(struct.unpack_from('<4I', tables, 0x25b8) == (0x6001c570, 0x6001c574, 5, 0x660),
            'physical ADC driver callbacks and device layout')
    require(struct.unpack_from('<6I', segment, 0x25a398) == (1, 0, 0, 2, 3, 4), 'ADC result mapping')
    for bsp, row, den, num in ((0x2553f0, 0x255c70, 1, 1),
                               (0x255430, 0x255f20, 40, 41), (0x255470, 0x255ff0, 40, 41)):
        require(struct.unpack_from('<II', segment, bsp+24) == (28900, 1875000)
                and segment[bsp+57] == 0  # Poll completion.
                and struct.unpack_from('<7I', segment, row+12) ==
                (den, num, 0, 3, 0, 7, 0x602556f0), 'ADC shared current scaling')
    require(struct.unpack_from('<6I', segment, 0x2556e0) == (0, 0, 1875, 5859, 0x602556e0, 2)
            and struct.unpack_from('<I', segment, 0x25a8fc)[0] == 0x6001e250,
            'ADC two-point interpolation')
    # Model 47 has a null reader. Models 74 and 76 share the second table.
    for pointer, fn in [(1613719768, 0), (1613719884, 0x600ff1c0)]:
        require(struct.unpack_from('<I', tables, pointer-0x602ee000+68)[0] == fn, 'QBG scale reader')
    require(struct.unpack_from('<6I', tables, 0x9f50) ==
            (0x2962, 4100, 0, 63, 0x601f8fc0, 0x601f9160), 'USB AICL descriptor')
    for base, down, up in [(0x2c86d8, 0x1d83b4, 0x1d82cc), (0x2c89c8, 0x1d9904, 0x1d981c)]:
        for command, branch in [(16, down), (32, up)]:
            require(struct.unpack_from('<I', segment, base+4*(command-1))[0] == 0x60000000+branch,
                    'QC threshold dispatch')
    # Only the observed rows. QBG shares its fault handler across three masks.
    for offset, mask, callback in ((0x5620, 2, 0x52880), (0x5644, 4, 0x52880),
                                   (0x5668, 8, 0x52880), (0x596c, 2, 0x80bb0)):
        require(struct.unpack_from('<II4xI', tables, offset-12) ==
                (0x2900, mask, 0x60000000+callback), 'USB fault callback mapping')
    # Peripheral table rows for USB, charger miscellaneous functions and SDAM QBG.
    for index, init, models in [(2, 0xe9a00, [32, 41, 50, 71, 68, 60, 46, 76, 89]),
                                (3, 0x1014e0, [32, 41, 50, 71, 89]),
                                (9, 0xf2d10, [32, 41, 50, 71, 68, 60, 46, 76, 89]),
                                (17, 0xff2c0, [47, 74, 76])]:
        row = 1613714400 - 0x602ee000 + 24*index
        require(struct.unpack_from('<II', tables, row) == (index, 0x60000000 + init)
                and tables[row+12:row+23] == bytes(models).ljust(11, b'\0'), 'PMIC peripheral table')
    # All 62 entries, including unsupported IDs and the three-way alias.
    models = (30, 32, 31, 38, 39, 41, 47, 48, 49, 50, 74, 71, 46, 76, 89)
    branches = {model: 0x600dc8c4+12*i for i, model in enumerate(models)}
    branches[90] = branches[91] = branches[89]
    require(struct.unpack_from('<62I', segment, 0x293490) ==
            tuple(branches.get(model, 0x600dc978) for model in range(30, 92)),
            'PMIC model dispatch')
    for model, target in [(32, 0xe9bd0), (41, 0xe9bf8), (46, 0xe9cac), (50, 0xe9c64),
                          (60, 0xe9cf4), (68, 0xe9cf4), (71, 0xe9c8c), (76, 0xe9cd4), (89, 0xe9cd4)]:
        require(struct.unpack_from('<I', segment, 0x294bd0+4*(model-32))[0] == 0x60000000+target,
                'USB PMIC model dispatch')
    for index, reader in enumerate((0xe6b50, 0xe6b50, 0xe86f0, 0xe86f0, 0xe86f0)):
        table = 0x7c20 + 124*index
        setter = 0xe5eb0 if index < 2 else 0xe7750
        require(struct.unpack_from('<I', tables, table+28)[0] == 0x60000000 + setter,
                'USB input limit configuration setter')
        require(struct.unpack_from('<I', tables, table+88)[0] == 0x60000000 + reader,
                'USB input limit configuration reader')
    digest = hashlib.sha256(segment).hexdigest()
    require(digest == 'f5024d5b6a5dcacef936ccecfb72b659fde377e2341e9d6e1ca9ad22c8c68e86', 'ADSP segment')
    for label in (b'battman_bcc_read_gague_parameters', b'usb vin_adc=%d mV, usb iin_adc=%d mA',
                  b'batt voltage = %d uV, current = %d uA', b'schg_usb_set_usb_ovp_cfg_drv',
                  b'VBUS_OCP_CONTROL', b'USB_POWER_SUPPLY_PPS_GET_CP_MASTER_IBUS'):
        require(label in segment, 'review remote charging labels')
    # Hexagon packets reviewed at the b17 load address 0x60000000.
    for start, end, expected in (
        # First platform passes device seven and the USB constructor.
        (0x309a0, 0x309bc, 'e7bdbc38be4aecee83f0ebf9a7ed59a5aad4691d11b9b2eb1ba7be27687c13e1'),
        # Second platform passes the same constructor.
        (0x53980, 0x5399c, '8bc7b8d4c942b7454457fe87a224a4183281f377280d8d062efb4ac092910df3'),
        # Get the shared USB object.
        (0x1ee8c0, 0x1ee8d0, '965593b5017878be72a75c4c58254c409d9c43f90d53fb9265f9ab935067a401'),
        # Allocate and clear 336 bytes before invoking the constructor.
        (0x1ef200, 0x1ef2b8, '83eaae70e19232790c92beaab5a2dbf348750f0032532a966ed67ece1658dcb3'),
        # Set device byte five and install slot 96.
        (0x1f6640, 0x1f6740, '21d47f512d36281d40614c4b59e2fb9012cfd4a3dc547db36b156bc787a439ef'),
        # Pass the USB descriptor to virt_reg_read.
        (0x1f7010, 0x1f7034, '467b3347d7ba4bda4a92b11c287e7f1ddf5453e6d3337e87c4f56aeaf9e0f26a'),
        # Check read status and range before conversion through descriptor offset 20.
        (0x1ecfb0, 0x1ed12c, '814baf8ab28e253e6c3ecebc6246b78545b4cc07ce84964dae64ac0abf2c19cc'),
        # Three voltage ranges split after codes 6 and 46.
        (0x1f9160, 0x1f9260, '2af865c036cc34328815a04eba856d9449e551cbe6b62a028445c9342d90a1b6'),
        # Single byte read on transport zero.
        (0x1ec1d0, 0x1ec208, '7e57e1214bc7f0ae146599eaf67215cddc28512573401ba2a9815d5a632ed409'),
        # Selector 38 and configuration byte zero gate the ignored gauge init result.
        (0x200d7c, 0x200de8, '56f589595796d3bdc55c979bdaaf20bcd1102ec0a8538c0056b0485f0bf9e3b9'),
        # Property handler returns its separate saved status.
        (0x200f0c, 0x200f3c, 'f006dfe2ded35679474615073be33a92bfe8e1e4d351926e35199563ccd863df'),
        # Gauge stub defaults OS type to two and returns init status for nonzero type.
        (0x21dae0, 0x21dbd0, '670c0e11f98837b0a2c7bbd50582250f22f631a08f7d8c07447f003d7d8d227a'),
        # Subsequent platform helper overwrites the stub return.
        (0x52a40, 0x52a94, 'aeb4a5d455eda19cded8fc09397c0bca5fbfeca76981d4b6bf599181ca41e6ce'),
        # Optional gauge setup exits use accumulated status.
        (0x20f3c8, 0x20f44c, 'cede09d8f189f16fae094e1e7f4090825917f0cf271a5b15ea0d5f68190ec9d0'),
        # Configuration byte 12 and SMB master address 0x68.
        (0x84288, 0x842d4, '36180282dd3b09566b08876bff1183a3a1396bea8e54ffc9c41fc108a137341c'),
        # Second SMB context at +360 and address 0x69.
        (0x843d8, 0x84414, '39a635d92a0c0febb369b207ade7460aa813c1888c5012a461f525dbfcd9b2d5'),
        # Forward context to SMB constructor.
        (0x1facf0, 0x1fad0c, 'e9b36bd09ab9b9986b8163b63322649f85d6ec39940d2f7cbac806706c03a756'),
        # SMB150x checks subtype 75 at 0x105 before installing slot 100.
        (0x1fb600, 0x1fbb6c, 'cb83fa5e337cbac2b4f72b2ad5f69f0a2eb742a7c1cd9d08f2c8c5096984e86f'),
        # Absent slot can return success without filling the result.
        (0x1f9890, 0x1f98f4, 'b3831f8c474240f2edf4d9f18ffce906b61f2589ffa4fb61ad8f3a462a90362c'),
        # Composite VIN request uses 0x3010 bit two only after combined status succeeds.
        (0x1fc520, 0x1fc8d8, 'd600869e485cb69e4e35373ae09ef27908ef46989ddeac30e12cacddff022b25'),
        # Two earlier statuses enter the gauge initializer accumulator.
        (0x20f194, 0x20f1d8, 'b343a117d63b2602ac52177d1957c341e6ee712b77be387b38c5d3be5765d7ca'),
        # Store the charger partner value at object offset 30.
        (0x1d4d70, 0x1d4dc4, 'd993c4da1fc8ead38a83c09ef1b0b2d7c2b7033f358f665b874277fb22c84e9c'),
        # Type-C path passes the indexed partner byte.
        (0x1cd554, 0x1cd588, '696a69e2903abf6e93efcdbf4b147b9037816f8b9eb86243238f96fb59f653f0'),
        # UFCS path publishes and forwards the selected byte.
        (0x1cd910, 0x1cd930, '263f67a6d3565ae03e3a4c8cfcb2ef646a4b6de204bf3d5df99a2f1895d44fc0'),
        # Another path forwards partner value 13.
        (0x1d17a0, 0x1d17f0, '1456804f1a10bb4a292bff811fe6aa12cd01eb8bb64945aa0d386c589c23c449'),
        # Argument zero selects the platform configuration object.
        (0xb24d0, 0xb2550, 'd7bb3d26cd842a8fb6ed238b67fe700efd06ac38f5fb09de4ebf7055c2be7ab3'),
        # Store the allocated platform object.
        (0xb29bc, 0xb29d8, '9733a46b6c991d1fbd94a44356285fa20698d52314df90ff035672875845a205'),
        # Parse ovp-fet-cfg at +50 and trace-resis-setting at +152.
        (0xb2eec, 0xb2fac, '656edeb79ce8196c589e20ff54dc1c6df479901752f56ca7019ecad2ab91ad10'),
        # QC increment and decrement limits for partner 12 and other types.
        (0x1d8250, 0x1d8434, 'ca2f7ebb28887fb5443cece33832581915c8d1d30a723059baec4bd8d267cd91'),
        # Second QC counter and target calculation.
        (0x1d97a0, 0x1d9984, '2494bcac880b85c3f9f09d971af360f4e0096bf8697c96d3a166350461aa0547'),
        # Slot 324 dispatch differs from the operation at 328.
        (0x1fac90, 0x1facec, '661edd5d30211558ddc8ecf1ee8d251bf912e329a6b8f275981d6e724bd54077'),
        # Platform selector comes from separate handle operation 36, not platform_cfg byte 42.
        (0xab210, 0xab2d8, '4b4154b88e74d3788a821ef7c6247d7ca4df8e977a61f6ecf7201b51108e28b5'),
        # Parse plat-id at 42.
        (0xb2b44, 0xb2b5c, '69e2852caba6263afde8ea2f8c71eb7a2983694afa3932d53089395f4f93bd7c'),
        # IRQ setup uses layout zero, role zero and platform offset 50.
        (0x82bd0, 0x82cc8, '472ae0d07b859ed0d0d0eb993bfd078859086388d968347e7a5d46fc1ef4961a'),
        # Skip roles three and seven, otherwise build 24 descriptors.
        (0x81ab0, 0x81c3c, '2536d15bf731da91439e367316150445482e08916ed3e6d95eecddc54c5a57d5'),
        # Descriptor two installs the callback and sets enabled byte 84.
        (0x81c40, 0x81ca8, 'c4cbc504d286503357c8acfd2e8c1e1b4b4423a63b2aa3c5bcddaaabd4d02333'),
        # Subtype 75 selects base 0x3000. Generate bank and mask, configure and register.
        (0x1fb060, 0x1fb414, '711003768e766201e8fa388a229f7e7e4731cabad0c1943667c2cf8a29763746'),
        # Descriptor helpers use offsets 20, 21, 22 and status offset 16.
        (0x1fad10, 0x1fae84, 'f2a92da456cca0a374546d40695576fdb6380c7063d27e9f0818f26f306a205d'),
        # Index two acknowledgement, event 15 and unconditional zero return.
        (0x82360, 0x8239c, '6e32bf9f6f9beb2e6e37c629dcf149805e05f56d7783fa8fb23b689adb986442'),
        # Event index selects a bit mask for the common helper.
        (0x1d2100, 0x1d2150, 'aec89aa17931925dc516e79f4aee6fac7fa185ca215989d4852d9f2ab83e0355'),
        # Charger wait, bit-zero exit and low 25 bits in ascending order.
        (0x1d1de0, 0x1d2090, '6be7b9d534365c71ec8f2bd65922b7357bc6e21f8fa845c8667c730354609799'),
        # Charger state machine handle.
        (0x1d2754, 0x1d277c, '04c155e5927d1e0b5dc0b85bb8b38e1ef59dd7b29ee55038f81982079b1f1503'),
        # Core setup and event screening.
        (0x19d030, 0x19d3f8, 'fbba40fc2a1119a61fe25a45c3d332e8484d8eb9b63082f2954be4bc55b0bfe2'),
        # Screening jump table indexed from two.
        (0x2bf36c, 0x2bf3c8, 'a30b11f9e015a67f54f35d10c815b8a2d97414ec39089861895e01f9e7527482'),
        # Default screening allows dispatch.
        (0x19dacc, 0x19daec, '344acfe72ff2222cde0a943880ed80a5ccb6d97696117f1026ed36bab5b9de0c'),
        # Nested state dispatch and screening gate.
        (0x24e450, 0x24e750, '5ba0a48bd9ea3af5d448e6a0e467d6a14244af8b336560c70072a337abf7b62f'),
        # CV state six callbacks.
        (0x1b16a0, 0x1b181c, '28c7c527e629a4ea6226b1870c4a4693705bbcd1ca737c17c35c0350c4c1bc5e'),
        # CV forwarding gate.
        (0x1b1cf0, 0x1b1d50, '5eac4c2c1a8d4b0d3d5406a72212dcc3c6c17c352d3d0463d4b5b49e0f20a194'),
        # CV event switch and next state.
        (0x1b3540, 0x1b371c, '672f4f062baa88cd7bee142f26dfc317681ceb5639d7ebc7d534c4a31d11b91b'),
        # CV jump table.
        (0x2c1fd4, 0x2c2014, 'af799c1f189a9d4cbc6c0edef50f0173f0179b41674e2a2f39b52fd6fb9b4818'),
        # Wireless CV state seven callbacks.
        (0x1b42e0, 0x1b445c, '46dbdded15e83b00c27d3e1f5927ab6d4d4e5e3503e95157f18aa79002ee60ba'),
        # Wireless CV forwarding gate.
        (0x1b4cc0, 0x1b4d20, '574e40f6a7c51af89247e12b53d2ba9d9f3453d34c2cf9bf8ebc3b70484fa56e'),
        # Wireless CV screening including early exits.
        (0x1b6fe0, 0x1b7558, 'c15051f1594d64fdd27cff4cc03475acbb2a2903890e21216b9f87d8a9065b0d'),
        # Wireless CV jump table.
        (0x2c26c4, 0x2c2704, '14cb3a24ae69ea57b256b75b74305e5d63afe421f5c139053ebdc6cc06b906ba'),
        # Wireless DX state eight callbacks.
        (0x1b9460, 0x1b95dc, '41dd895d46998ce788b91704c4b62423f7b38e30759b1a3b0b63ea3a26fafe0a'),
        # Wireless DX forwarding gate.
        (0x1b9b90, 0x1b9bf0, 'e3c408ce5456a62b84d37a642e05c958d303265f91d6141bc81a1469d188abf4'),
        # Wireless DX screening including early exits.
        (0x1bbc80, 0x1bc080, '9a6005cb107ce2c9c15b1da279fd7751c0485c6972c22f5a73bc5474a3582b2b'),
        # Wireless DX jump table.
        (0x2c3708, 0x2c3750, '8e24de7744e4c1085b31f1e2abd3ce8a0b227478dff4e58ab83c711b086eba9d'),
        # LPD uses descriptor eleven for the status query.
        (0x4e150, 0x4e2f0, 'b65f5399df06fb28dedcf841e53476af03cf168855579e31c653384c4e4b7826'),
        # External gauge teardown ignores the wrapper result.
        (0x55350, 0x55450, '681bcd6b991a622e29c341400727767d4dcd6baf20b7833f60d360d6a1bc715a'),
        # External gauge teardown wrapper.
        (0x21dbd0, 0x21dbec, 'def7be00cc577c905968182e35c271aa270e5f7af3d26cdfc258ae0c9893f953'),
        # Next platform key starts four bytes after trace resistance.
        (0xb2fac, 0xb2fdc, 'de59052d49f4a375ec22208bc17ef685fbd24d982a46cd1b096624dfb854cfdd'),
        # USB PD copy uses a different source at the same offset.
        (0xb79c8, 0xb7a00, '8a565f1337f9ee020f5942b92c90a25619619aa190b75d9f93539ac244579b74'),
        # USB PD source accessor.
        (0x205b70, 0x205c60, '8b57e6240d4fe1e46e6d16f54c5db1bc847228bfbd72efbd9c3d391a7db79c4b'),
        # PM-specific ADC selector, read and combined status.
        (0xaea00, 0xaec60, 'a6736e56d3350628927de2cebb9f5e3183f97be7930e76fedc740d9b7a9fe265'),
        # Parallel SMB query callback.
        (0x1f9f30, 0x1f9f90, '5415170a012973027081b0307e1fc78760033ab114a647898cf7c3a068ab440f'),
        # Saved four-byte platform field width.
        (0xb2be0, 0xb2bec, '484b373d3b51a7719591111b689c093ae01ba93336a21ce9817a508942a78b8b'),
        # Platform field width dispatch.
        (0xb1350, 0xb142c, 'c986235e38cce66167db2a44c1bbc2c92cd349fa2e41f5b87e960520e0f4fcd5'),
        # Four-byte platform reader and error mapping.
        (0xb1850, 0xb19bc, '06d0424f7168c95f26e597ce2989cf8411c2122b10e9908c602164d971549f0f'),
        # Four-byte property helper.
        (0x17cdc0, 0x17cdd4, 'd291fa305c120575b94d9b08b14dfdda092f1b3aa3d90430ef6151e248e4c07e'),
        # Repeat the state dispatch only while the transition flag survives with zero status.
        (0x24e750, 0x24e9b4, 'a135692bf468fb2ec191bbaf97318b6588bb6bd13cfb5d13aa56e41fccc562e9'),
        # CV parallel object lookup.
        (0x1b19bc, 0x1b19dc, '4e448f0c5d52ab101cff549cae37ff7f82001bd6a00123211d3cb3601f9e00f1'),
        # CV IRQ entry, main and exit, including the initial request byte.
        (0x1b2550, 0x1b29f0, '3d7a90d1c1dfde880753c912c34cd05ca433c5cf1bec1e4344f493d03df05a28'),
        # Relative adjustment helpers.
        (0x1d46c0, 0x1d4920, 'c9f154e40a4343f7b861f5cbe8612a14a536028f8a76f67b0e8cfb990cdae457'),
        # Wireless IRQ wrappers.
        (0x1b5b50, 0x1b5cf0, '3c9bd86cc3f58d873d8d3570305da21774e36b2ed5f874d8c7a51808742f7033'),
        # DX IRQ wrappers.
        (0x1ba710, 0x1ba8b0, '8dc9ddba7ded70adaaf9547d68125dae812e9f10b4c721a9bb96c202e958aae5'),
        # Wireless screening queries.
        (0x1b84f0, 0x1b86b4, '5d0325df6c59e7ff18f863b115ef0408dd4480ee9e8e0049f16f98061d9bcf4f'),
        # DX screening queries.
        (0x1bc7a0, 0x1bc8bc, '2c5a049aa474a159e29bf4e2b0c32e3e43a858ff5e15ebdbbaa880d57726a027'),
        # ADC name availability, method dispatch, result classification and output copy.
        (0xadf54, 0xae6cc, '5412ebb58d0d6128eff771337f5a6e849870ef6fe04079a65f3f9dade46fdfa7'),
        # VIN divider selector callback.
        (0xccab0, 0xcccbc, '19cdc418a54b29d29023105427226b39dc3e3a4de5d9cab323bc0f66a6f654b0'),
        # Alternative offset 100 callback.
        (0x1f6740, 0x1f674c, 'c9193eba3a77079ba56e7f24f351960f157b033d6eeb1fbdaa0078897027c8eb'),
        # Type five ADC query from device byte five.
        (0x1f7040, 0x1f7064, '7d96a2889f87bf41c7a0a54a409fadb5d83f4fd5247cabaf2f43af1152a60d5b'),
        # PM-specific ADC name construction, bounded search and return code.
        (0xaec60, 0xaf0ec, '63be24a83954f51b0baa15c0496076c55868bb99076f190bfdb0f1f9a988edd3'),
        # ADC name switch table.
        (0x282cc0, 0x282cf0, '1286825623adfbdb0e764ff89427b24a3452b28d6ff957b53a2f2891d9a3736e'),
        # Platform initialization caller.
        (0x2aab8, 0x2aad8, 'ccd5f433d63ba560f93dda7fa8bbea4ac1ce8f682bccb8e47e31a419cab991c9'),
        # First platform assignment.
        (0x2b500, 0x2b538, 'cf96c270fdb55574c5b7eb0834fde41c4eee7756bf54669f609c959c7af99e7d'),
        # External gauge callback pair.
        (0x2b7b8, 0x2b7f0, '08a03dc35afe0b7bb1eae468e8ff70342e495d12104ef079db84d3491cd7a29b'),
        # Fallback callback pair.
        (0x2ba48, 0x2ba68, '1dc2e1836823fa570464844ac2eb4623caa075b05f0c121e045db8cd7d2c31a1'),
        # Selected initializer and context error state.
        (0x2bc7c, 0x2bce8, '0a1f19b8b9457b440fa0e43d194b8dd130e78c2b8e0743729b372565324c9efe'),
        # PMIC miscellaneous object setup.
        (0xf2d10, 0xf308c, '758a50b4b430a3c3b621275fa48e40a29f973c2e5c4b503601c804bd1d5bb19c'),
        # PMIC model dispatch.
        (0x295328, 0x295410, '0cfab33bb06436345a2edac687fac8b83f703dd15618403ba07d4a9fc1043467'),
        # VIN divider mux selection.
        (0xf24e0, 0xf2578, 'be30457d54092b1bcfcadee9d798a940943051a4275053295b16611c0ff8f138'),
        # Masked read and conditional SPMI write.
        (0xa8450, 0xa8680, '51d897a31691a8beaaf8a6def13f3635b7d82787a10c2a6dc2a55c1cf9e51a6c'),
        # CV substate four resets step and interval, then returns zero on main.
        (0x1b34e0, 0x1b353c, '5683645637af594ab6108e9f806a5e41a98a8f414ac5a422531f9d608f261887'),
        # Wireless IRQ arbitration, retained request and toggle path.
        (0x1b86b4, 0x1b8a84, 'b7fa47bae68926e340b842df6aae6b0eba0383311323d660f8202aa1895a3fc9'),
        # DX IRQ arbitration and adjustment.
        (0x1bc8bc, 0x1bcb9c, '670b104380bcb52c52883afdac06b79cf30f0442c4e69ab7e085890cdf9009fc'),
        # Shared input current method at offset 100.
        (0x1ed940, 0x1ed9a8, '8b7a7a54ede644dd1693996569f0c4b9836a575a9d149a9aa254f20a61962801'),
        # Base ADC result and optional branch accumulation.
        (0x83310, 0x835a0, '26710630dc3fda949f8b24e6bda84b51a8eaf43c06908b5cc9e970bd2c32f3cb'),
        # External gauge periodic voltage and aggregate current log.
        (0x58c98, 0x58f48, '3d2feeae3dd217abbc904011b10e80f2f6fb4678e347e9e38e419c444826cefa'),
        # Next platform dispatcher after initialization uses the third slot.
        (0x2bff0, 0x2c038, '3aa316b34d3c0fbe8fd51d30cef96c4af95c3d787d9c72b30d778653f3839354'),
        # Optional current output callback and null-slot return.
        (0x1f9d80, 0x1f9dec, 'abba09dcfa52b4767484e9f6775b472c7875c5784284dd5f6de6bfc35345f5b2'),
        # Signed current conversion with truncation.
        (0x2515e0, 0x251624, 'ac0141db4e718911daa0531b6c642ea45787307f25e9a4cc7959d6d808a4f7bc'),
        # DX current adjustment and conditional slave flag replacement.
        (0x1bcba0, 0x1bd0f0, 'ba030cbeabf1578925f04129082ada87d15b8866a86ef7c0f1c4d4018c8e6836'),
        # Port type to periodic ADC group.
        (0x1cad70, 0x1caf34, 'abe16c436afa30dbd9eaf01316a837a053a5e7bc818a9d599cf3a2cdf2983677'),
        # Battery manager ADC initialization gate.
        (0x2b094, 0x2b0c4, '74ae9bc3a5e479ac2b934ac043dc640e273733b86c83c30e9ee701044e9726f4'),
        # ADC handle acquisition before per-name lookup.
        (0xaddf0, 0xadf54, '1f0ca1e820c63164fab312b45899b9481885616454ad38cfce6360706e4c695c'),
        # Physical channel lookup dispatch.
        (0x1a850, 0x1a89c, 'd2af5da42d6373a2337873f34bb14af6ac8978f5a9bf9f012ec09d5569067b15'),
        # Physical ADC BSP and device availability flag.
        (0x1c5a4, 0x1c680, '8590ff31641ce28cc42073fb0e33e040bd86b22d8530953281f1b84e59417f1c'),
        # Physical and averaged channel name lookup.
        (0x1c880, 0x1c910, 'edda4b996afde1e9aa66759f2d438a457d086b7fd46f0c1c1a80480c020911f5'),
        # ADC BSP property pointers.
        (0x256c48, 0x256c68, 'e325750ea395b6eb8cb02072442b57379479c97d60be35c3c439224af5530896'),
        # DX entry resets the preceding word and dispatches a nested transition.
        (0x1b9b14, 0x1b9b84, 'bf54d99882e460638cdad3971b97c423c8d020b7b309ec97c87a1f0d7089f607'),
        # DX entry helper.
        (0x1bc1e0, 0x1bc29c, 'ca58657cc63c6dbb608c2941ecf87bddbd6db10c789d18d1d4ec9975b8fca233'),
        # Alternate current path matches object IDs and scales output even on error.
        (0x82ff0, 0x83304, '085f698f1d480c04568eb520e9cf4fede2110423c515eab237b52617d372507e'),
        # QRD dual SMB setup with A and B selectors.
        (0x84750, 0x84a10, 'd38161431dbd35ff0c5a1fc8c75360a3c28cc372e367a97badd295a0fee0f252'),
        # SMB current callback selection.
        (0x1f0928, 0x1f094c, '1cc5bc69d9daae7e24e742b1bbdf111b8b86b8e4eab0824cb904466c942150ae'),
        # Type eight current queries.
        (0x1f2390, 0x1f28f4, 'c05fc556d702f9a1afaca9194b5ac87bc63826718c1437c95367ebd7f2ff8db4'),
        # Conditional offset 240 helper.
        (0x1eec30, 0x1eeca8, 'ba34466bfdda5ee1f2ed11f5952c0fb320fc86a10d5d01d958fc0a3f8f96c36e'),
        # Shared object configuration callback.
        (0x1f68e4, 0x1f68f0, 'cbfda44b19544c0e550ac33625e8a6ac655f1d7776f1ae44f6de4f77426fc447'),
        # Four masked operations on each configuration call.
        (0x1f8810, 0x1f88dc, '1f57b02a06a8b7b395c3d6771d2e31491251ad699aa4cbe1f7b5495e5a336c9c'),
        # Neighboring indexed table base is 0x6032b878.
        (0x27a44, 0x27a74, '44925b53e5fbdeb3b0b36d1ed297d6421cbe4fc23fe920db02285db1995e496d'),
        # Index limited to 15 before word lookup.
        (0x27860, 0x2789c, 'd0d13ea177ad0d9117299a50f46ad021ba4326f9bed2676cfeac37c8e9f3e017'),
        # Configuration dispatch for transport zero.
        (0x1ec950, 0x1eca04, '64865766423880a394e8ff1cec564751eaead7293ed313cdae76be64178e4a1a'),
        # Transport zero masked write helper.
        (0x1ecb90, 0x1ecbe0, '03c556cbd2a0c87622416d07ad956450183dc11251dd8b2cb7c395929e2ed4ac'),
        # Physical row to conversion arguments.
        (0x1cad8, 0x1cb4c, 'db113e67b90842a872d63b5cc56febdfbc2b102b1ba806ef423bc413c1fe27fe'),
        # Physical ADC scaling, rounding and conversion dispatch.
        (0x1e178, 0x1e2b4, 'c9e107c7ac4cc331f8b31dc368290ef107b5c86fefe00cd388903ebff7c6ac45'),
        # Signed rounding before division.
        (0x1df58, 0x1df7c, 'e4078ab3e08dd9d4e29252cf7b2a261f5a366ea92f36ae9e4c6122041f75ace6'),
        # Endpoint clamp and interpolation.
        (0x1dd90, 0x1de5c, '621face484dd317da3bb69bc97d3f9a327ed73bf47e2287cacfdaded3a6b12a9'),
        # Logical ADC table installation.
        (0x1a47c, 0x1a48c, '6141b0a81e787c6ea127c16eb9096af42066bfa26f07fd9052828e9fb422f69d'),
        # Logical ADC wrappers.
        (0x1a5e0, 0x1a68c, '337efcbd76253efdd49b682519b23d9e627ebf67d13e0823c5a3dce90484b5d0'),
        # Physical ADC table installation.
        (0x1a76c, 0x1a77c, '42113ef1580a4bd40c4a27bc0799a1d70dda90647c412744f2c7753be5c426af'),
        # Physical calibration and read wrappers.
        (0x1a8b4, 0x1a8e4, '0abb2c70123e22a5a6c1e83b6389653fce1754380650919e7cf5de8f54a56140'),
        # First matching device, bounds and queue lock.
        (0x1b570, 0x1b6c4, '68763d102509c44a864ed3c56ecb69f621e469f654d8e6995654a683936bf9b5'),
        # Open, sample, close and copy.
        (0x1b728, 0x1b82c, '554f3be3ad62eec6ce38394e6b6b55a87564a4031e89811260bbd5ade521b039'),
        # Physical result mapping.
        (0x1c490, 0x1c4a4, '30e9b67a82658b56d2a4a729effde2a18645b163b6de465e79c5c7adf7b1738b'),
        # Direct versus averaged reads.
        (0x1c950, 0x1cac0, '9b815548ee135507271895cdd498b58b16f17578c4934ef4ba514f129469d7f0'),
        # Descriptor calibration outputs.
        (0x1cb6c, 0x1cbb8, '827aff20be813381de87be41f75194cfe56af1ded125853035c936b2555915e3'),
        # Start, wait, invalid result handling and exit.
        (0x1f910, 0x1fbe4, 'bb162b1205b4864d5e2a4fa6974835341ba464477c7a76cfad5ac2076c34cd9f'),
        # Readiness check and write dispatch.
        (0x20344, 0x20410, 'e4671e9f3739e8cb3beb9caa34c5b14f2da69882b832d79e78b6313c6f51016d'),
        # No-op completion helper, configuration and code read.
        (0x2057c, 0x206d8, 'd1f6ae909e23a3c5ea5ef09313b72cd59dd7a09e1d3306f48b219a6a6d32c58e'),
        # PMIC write array.
        (0x1ea48, 0x1eae0, 'b15875c3977c51287b5afa593322e2f981fa30dacc1608ea5ac3a884906d60f6'),
        # ADC property query.
        (0x1abe0, 0x1ac34, 'c876097cbf1042bb0d65f2dd8a9ae05679cd4aaf5bdd0bf972c17bdef75d7cb1'),
        # Physical handle availability and channel counts.
        (0x1ae60, 0x1af3c, '70d4594eda5420874b760e9d55bc2384e02767cf9bc04888e00573dba9d5c3fd'),
        # Queued calibration dispatch.
        (0x1b100, 0x1b198, 'a06276677a9ed2489f02965443abbee734339a68b42240a10dc8bc68ce3f333d'),
        # Logical recalibration request.
        (0x1b9b0, 0x1baa4, '01b39bcdb5ab6f4426050e3bdfc5ecfae8e0bce8180d7ffda11e88bd19627e21'),
        # BSP property selection.
        (0x20754, 0x20790, 'fd4d26ef0b9e72a77b1f813e1a8701992895027f50c7182b47f2a9763b7a4399'),
        # Write helper return.
        (0x1ead0, 0x1eaf0, '872e86eeffe9c67154d9d0079a14fcb01bb9c2665807f84db6e3d5076db76079'),
        # Post-completion writes.
        (0x202d4, 0x20344, 'da5d2bab292789fb0dce7b38029cd5e0f7d3a9b9056d27c77c7310e2d8006f6b'),
        # Completion bit read.
        (0x20410, 0x2043c, '68107aaffe48048eed40c25d3a23ea6ad1a11fd821a8a70e9cdaba2a937040ef'),
        # Diagnostic register reads on error.
        (0x206d8, 0x20730, 'db5f3e096c3e8c610af82c00098ae1eb0974021db61b4cf69e311616639dd2f4'),
        # Queue allocation, worker registration and conversion lock.
        (0x1ac88, 0x1ade8, 'c5d5b1b184499622ed0afb01c716050dd8c33b606b82590517c74cf4d01badfa'),
        # Worker lock and read dispatch.
        (0x1b06c, 0x1b100, '369c5d2d42b9a39af09d945b2bc09e9d8035b1da97a9ef937e79352a5365ecf8'),
        # Unlock before notification, recycle under list lock.
        (0x1b198, 0x1b268, '6b87c65a5556d47979793a290fa17060fee39127d6e641be53bf5b3ac6c57faa'),
        # Async request lists and exhaustion.
        (0x1b8c0, 0x1b9b0, 'f68ed83e005f190aa62556161ad74c7b1ae834e90215fd7f8c2be77c6ea04b0d'),
        # Timeout message callback.
        (0x1fe30, 0x1fe4c, '92355ce94bf6605051fb937be5b56ec62dc3a0ba397e58f155021846de92e906'),
        # Other QRD transports and error handling.
        (0x1eca04, 0x1ecb90, '495d942523438e88614a7c2b2a4232945d141ba36ba64db454bc7682de14267f'),
        # Transport two byte merge.
        (0x1ecbe0, 0x1ecc78, 'a370a0bc50b30248f4b0e929dc1c513c9a4c28aada7b4cccfd5440d4c78825d0'),
        # Transport zero partial mask read and merge.
        (0xa8450, 0xa8510, '8d023e799e952f75aa2fbc39a847435bba7301062c492fee0b83cc9596b898a0'),
        # Gauge init slot indirect call.
        (0x2bc7c, 0x2bca0, '88fb4ed1cac2345930cee2c2e4a68b3de999ea606f5b91a6650a688e726ee1a9'),
        # Four outer attempts per diagnostic register.
        (0x2043c, 0x2047c, '095c2e5969d8b4f2c13e844c1576b967a90ce84de1a7679860187877975c5498'),
        # PMIC read dispatch and inner retry.
        (0x1eaec, 0x1ebf4, '2a10bf4fb6a53090fc10229a997cc58e6f1a975a1c040efc6eb103e0e4ecc262'),
        # Event 256 checks inline callback before signal paths.
        (0x6744, 0x680c, '9c58276869abccacc3c045f25bd076eb9de64e4536a38ef63905e6a9a0547ead'),
        # Inline callback and alternate signal branch.
        (0x1f3c, 0x1f64, '9680b32356b05c73c0acf64cae5a901522f3958b2ddc62a2a036af578c310cdb'),
        # PMIC retry delay argument.
        (0x1e8dc, 0x1e8e4, 'f221afcdabb8e586e766432c1d4a7d62f94f2d3ebab1090c69d0041a49e82dcf'),
        # Counter-based wait.
        (0x17e848, 0x17e8b4, '92cfcc9e82223f26dc40a1b106112e52ce041de9f797a01699d9d8b9c76e2137'),
        # QRD transport one masked merge and status replacement.
        (0xac920, 0xacb24, '7fd7dbbbfaabb43897a79e25af06a06ab566f5cf49a6bc321be39d26232c2078'),
        # Read with separate acquire and release.
        (0xacb30, 0xad098, '625eb276f2805aa9a16b20815339fa0613ed34c33708662b8179255427d0040a'),
        # Write with separate acquire and release.
        (0xad0a0, 0xad828, 'a5ec75baa9ec486b941811bc42e2b547c0aafcc1811f4f18fa3b28f6def4e40a'),
        # Operations 259, 260 and 263.
        (0x17e198, 0x17e228, '5e83f03f6c8401a26ab8ae2b4f2963f1e8c70af7ecd7033b0818bb80c6fb3b1f'),
        # Conditional free wrapper.
        (0xaaa30, 0xaaa60, 'ea7a16919e30a7e94dd8bd3d5afdb47d474ed7b48042baa7e379b22d0e9bd468'),
        # Strict heap bounds before allocator call.
        (0xaab40, 0xaab98, '0d96a54756552470ac0d63fbd1108e7986bf74fa63b26f28ba7de646b3e04dbf'),
        # Secondary release clears only a local copy.
        (0xab580, 0xab5a0, '134d8f5a919331eebf6b2a249da99406cc1ff15372ac279faa2fea623a323f2f'),
        # Transport cleanup and error exits.
        (0xac3b0, 0xac920, '5b62b9fe2871db494cb0a695d35ab1db99ae898f4e0918a9cc407e76ecff9ee5'),
        # Final object reset wrapper.
        (0xaaef0, 0xaaf04, '058b052888be1a9477730854ef09d5a147e2cdb8c99a7f9bcec4099e144f2096'),
        # Final reset stores.
        (0x80f0, 0x8130, 'b985744b6935ea83c2043b4f9b90517f574896ccf372d4743f0ebdb2db28fb77'),
        # Other AICL result consumers and the separate 20-sample completion loop.
        (0x1a4840, 0x1a4bd8, '09299b87169569ea8654faf10a92c7e5281c8ccf960f573264b5d63839451a6a'),
        (0x1b80f0, 0x1b84e8, '98da605f4700fded894b534c99d200b94b6a6a9831ef7f0d4beac0317d28cc33'),
        (0x1f6eb0, 0x1f6f20, 'c016886278251c201de143f1474eeeb5baa4929f3250d6ebabd508f2c0c734b2'),
        (0x1ed6c0, 0x1ed730, 'd7a502819adfc9de8c85ed3d1f7f038296ee5c9abafb8a199e2fe50639f9bdfe'),
        (0xc0fa0, 0xc0fb8, '25c1f7399cf9293842accb1df430acc853e8bbdfc61b77d19b77fe6e596d98be'),
        # Wireless sub startup, shared device selector, AICL trigger and result.
        (0x1b4490, 0x1b44c8, '2e9c3055199539dbaa102b9e91814e322e494dd9d55d5788eee71839f0f38caf'),
        (0x1b5420, 0x1b599c, '23dafa2ee9106abec178ec7ce9d0524325262627dae06319c7205bd24cad5269'),
        (0x1ef340, 0x1ef3b8, 'd9c9a484a8eeb6fb341a0480a8d45d21f8c2e28e200c5b106ed7313a90aa4dfc'),
        (0x1c1a10, 0x1c1a8c, '6efc820920236b864cf7ea7685c2877a417d3c7bc14bffd66dbb17b6f8b35a60'),
        (0x1ed650, 0x1ed6b8, '571d9c9f354139d1bfdc18df0b439e064bf81ebfb86d1876b611be5da4d247ad'),
        (0x1ed730, 0x1ed790, '5e46ca74c72928c9d785dac7e4aa1aedc07e1e5bc8ef0b4658b703ba885f05c1'),
        (0x1f6e80, 0x1f6ea4, 'a82818ef5674b619afa3eba9f4916e3936f1ec24e71e7b2b4da6b0d032ae8873'),
        (0x1f6f20, 0x1f6f40, '2e50afc4476836f273b08375c72c9c15da01e226f791b11feb4220cb775cdbf4'),
        (0x8e4b0, 0x8e5c8, '36ce9bbc92631bc11a3fb57738f48b589bbd02e45a5265feedc1370914e6d3c4'),
        # Peripheral startup error propagation above the 25-row iterator.
        (0x2b0fc, 0x2b118, '04c97d852f8cfbd2f41b9005753550f542a52405bc3f0cc1eae52c0567dc5bb8'),
        (0x2b2cc, 0x2b3e0, '0677ba98a299252abd2050b186185f9d9df9d12398cbbea70f777cbe04b3e206'),
        (0xc1120, 0xc1130, '0a85e26d49d6967dbac4262957dcb748794c06ecad5aec26ad4feb6354025215'),
        # Alternate request mask, status check and three-byte result read.
        (0xf2eb8, 0xf308c, 'a11e32c2447e6334610369c3af43203a3c79a2d828c6ec57f88c468652ff054e'),
        (0xe1f48, 0xe21d4, '7b21eec947955b987342d613918a0da6150f590be9526a4e3154b37b9c362e66'),
        (0xf12c0, 0xf1360, 'f42cc70ff8268b73936cfef73342e8caf58f09616690dadeda4762a2ec60665f'),
        (0xf13f0, 0xf14ac, 'a25cf7d15b8b3eb71cafe5ddc5f3ed7a0b08ba4851ee171f5ec16720c3bc8d1d'),
        (0xe03b0, 0xe0478, '142ecd1a664d17f8be52c45858fabf9932880cfbf1066ddc2cd35a00f8b5ab49'),
        (0xa7f30, 0xa8450, 'b4292a5599102eafeb376ccced53494433a317edf1cbcc3cfda853ac7d07d8f9'),
        (0x1f6fc0, 0x1f6fe0, '9e95d833b1d1809f7587faf98a29421844a34aa5476f6bb9ab47985cf4b67c0d'),
        (0x1a48b4, 0x1a4934, '737efac9aab5342f67957b3f8942e3a6a501af014f7bb655ef75b2d5ab9ac84b'),
        # Child version negotiation and error paths before the next attach.
        (0x10468, 0x10480, 'f79379f61488e2d1b4df5895de9fc7c0f4e50c36e5016cd21bfd2ee30090b935'),
        (0xf430, 0xf450, '38f59bf01787061a03746c538b0a036c82f23505669fb88530776f512c158156'),
        (0xf13c, 0xf17c, 'bbf753fb4e58ccf1c053f82c5a5fe042a1864e5b6e8a458b15bfea131a4b0371'),
        (0x19a7b0, 0x19a7cc, '34a56d11bd7d47f7acd6c6e7ea885828f9ac3295c15b5def11c049a488e76d68'),
        (0x19bfc8, 0x19c014, '7398348e37ecb6e1c2499e1ac12bd7825337d840278af88e8f5324f78b91246b'),
        (0x1c20e0, 0x1c20f4, '8786028305bf62d8bc59c726357dbe00c7798aada551f901e76e0d06a90cab41'),
        (0x33cc, 0x3464, '9d3b2ede7d234a6a878f61817c6bab79bb3c0e3e3e602c766b6b1b614d168f14'),
        (0xaae30, 0xaaeec, 'e48478db857f5bb4aa0ef7cb28417345bf6b648d1922d15f22f73bd1e00fc37f'),
        (0x67674, 0x67740, '535f1a67a2b25cc0ded8efe5ce51513da43e66bd06a6c540344f3fb46f105e0d'),
        (0x67b7c, 0x67ba0, '9613e71d7b0e69e9c439d889779a29e60d95f2b63ac58c7875c59cbc688520fd'),
        (0x6882c, 0x68848, 'eacfc8e074ee83718b5887d9ec3c558f1671471a435dcc3a59b81d528598d6b0'),
        (0x79af0, 0x79bbc, 'e67f3d1514e796f0d0e6abe7667694ebdd14800c745ccd75479c21230387b7b9'),
        (0x79eec, 0x79ef8, '66feee4e55b3631cff889927cfe5f4a201b7fe3c6347ceab1db2fd16cc79352a'),
        (0x7a1a8, 0x7a1bc, '6c5f5b9b9940ea7693c95092cea3f36f1f7040ed1a8f26dc86df2d52a846f9f4'),
        (0x66bf0, 0x66c20, 'a5ffa8adcce18905b841bdd028bf02d923e93787e6a4d2ca246b224098a28dc4'),
        (0x67140, 0x67164, 'dd59882c49da46710ad283a1b4755cd9944c3519217f32dceb6fabce1de41933'),
        (0x35e6c, 0x35ebc, 'c416b2f14249d062031006500a6104ab87d908fbcfb305c4409c487aff0727b8'),
        (0x55448, 0x55498, '2acc3ac23985587c7e24b0cf3a78b681cf7b113335cc9b5a9474baff633c9fae'),
        (0x3464, 0x34a0, '00166827e36ad1e7781f394544913b6131f9f29eab382a5dd46b1e02283f1d23'),
        (0x8b50, 0x8b70, '8ea8de2adc5b7c93922baaecf6f249829a8685d640fd7a9f168e776a48ed2612'),
        (0x17e8e0, 0x17e8fc, '4ccb5595ffaa59305984f4c7fab06367920a6d1853af2161548a17c7f41bb7f4'),
        (0xbb38, 0xbb50, '89459806c6ef88ac09ca3356f9db956236cf42474f67b27b65466e3b44d01354'),
        (0xbed8, 0xbf3c, '167890f6aefd2845aa8a7b02f7250c8b48f13c4bd70a46541a790690541e2113'),
        (0x48a0, 0x4974, '2414961633f9e4e1856e02e99f0a8e09cad7a60fc6608b34b90b31cf30ad772f'),
        (0xbae30, 0xbafa4, '6ff34f83a3435f6109a495d3d076cb516feb2132fea027557e6a1c87029c42fc'),
        (0xbd450, 0xbd610, 'c04fa00aa253b4c13366550b8d0733810c3e9845387bf1f61ffc902f6a51fcda'),
        (0xbd800, 0xbdb1c, 'd6ae5c6500f18dfec5bbe03b98b1f92591afa5cf66ce3f66b7057a137b4247aa'),
        (0xbe110, 0xbe20c, 'fdb461b0ec7c215a1a570ab6aca280e1390ac036e81ec1b8c583f9dec71e9e73'),
        (0xbf410, 0xbf538, '448d857b6cf09f56d9310ca3cb7bde738e10b36be3db6acc5a185d5b0efa82f5'),
        (0x1ef2c0, 0x1ef338, '5351ddf688ce72e223e0b5f2a52a8ca98803f6e26719aa6ec4e6bde83f614cf7'),
        (0x1a15e0, 0x1a16f8, 'ab40c93553e31edd24a5f99d0f2a9a678831dffe441cb929f47db805f43252af'),
        (0x1b18d8, 0x1b18ec, 'a621aae391061de2c1a94e40617b5e69b1df5790d9b6e5f7cb59bdf5556895a8'),
        # Device stride, model-specific base and single-bit result of the OR 0x50 reader.
        (0xe3270, 0xe332c, '302b8942e13183c029ae1fb6ac2118c9b6f7b5f16ea9845073f5aca35676c50e'),
        (0xe5390, 0xe53a0, '8c013a66460dd566d4f7832f197ad9fd4222275098f064d419dc5c911835d554'),
        (0xe5458, 0xe550c, '69f14ae895bcd14c0c56d6a624865c601dc55fc94e04776c7f04b60382ec090b'),
        # VCONN-specific interrupt, worker gate and hardware-failure mask.
        (0x16c060, 0x16c090, 'd27c7eafd24fabd6da9684d4eb915c82c6e6c1b349fa8b29bf9d99d79afc9521'),
        (0x16c13c, 0x16c170, '6e5c1d193e0593ed9a2019c4f0ff04d17677724daa73b0fc8875c9f5bd0f303f'),
        (0x16c1d8, 0x16c1f4, '94fe0eb5c1f897dd353c02fd0f198f2796f6a75d85d20dd55a1a06f463c873c0'),
        (0x2aea22, 0x2aea4f, '37413d141c5c5d6d1203ba25885bfcb9f64afc99d08ecf260615a851298a331b'),
        (0x15ed10, 0x15ed88, '1f8fe75aa4e4ed3dddbc80799032df94ed8bced9537d6162e07d010f8a1ce683'),
        (0x15ee40, 0x15ee6c, 'f366a1378f352e88a0a2a55cd838eb9841e35fc11e72db16694454289154a530'),
        (0x177288, 0x1772a0, 'b24e88cd13d34d99794f35562f88524de02cb595199781ae57f3b4589564fbbc'),
        (0x17735c, 0x177370, '01a96c162e66bf9c2458a695a75f3d56e440e4285b99aee808e79467eb834a17'),
        (0x1775c0, 0x1775dc, '6714308aba59e730dca03649606aced82a90300da2805dac3937c6df57f72f02'),
        # PMIC model selection and writes to 0x3062/0x3063.
        (0xfb130, 0xfb220, '11ad29471de4fcead011f0a2ac65057ef7c511511580591fa351e7d0a9029278'),
        (0xfbc20, 0xfbe00, 'cfe3b49f7a96d6285839e528ffed3fa09cbdb30851ff6179dd2e3aead50ecef8'),
        # QBG scale feeds two battery pack compensation setters.
        (0x9cf24, 0x9cf54, '428915023fd1ddfd6e124825bc31da03ea9c8cb38174494549b3abfeafbb1bbb'),
        (0x9d08c, 0x9d0cc, 'def9103ae1a64d21fd0efbe7c2ed3d62c918618ab9150cff89ec8e79ffce7dd5'),
        (0x9d200, 0x9d240, '1cf1e64b1252c185576abc2b4a514ccf1ec0deeb6862a624a0535768f1e0e680'),
        (0xd290c, 0xd2944, '9c7a377e9f7925e02780eaf3a055b548d2ae75ce6133ec8f85acb01ad6dd8482'),
        (0xd2a5c, 0xd2a94, '7085d34ed9692fdffe83abe78e4f6a8cd7b0183f0f209bfdc63e12eba6db3c9f'),
        (0x28f80b, 0x28f886, '14806370a914d0ba3770ce817edb220f374c6474e5d8c0a8ebef68ba11691e63'),
        # Submit the USB response through GLINK operation 260.
        (0xbdc00, 0xbdc1c, 'b51809a84934105c43140f1286865cf67aacd876984d028d3edf83f8636b8fd8'),
        (0x7e0c, 0x7e50, '622a932356c3d9949cfb1afd4eba8c13226718b76c9004994339252680ba97ae'),
        # QBG teardown clears the method pointer and active byte, leaving +12.
        (0xfc600, 0xfc714, 'dbbda1d8ad025cd81a4f95d90bcebacdac862b637b7c8608c0618d769bd04799'),
        # Bounded fill helper for the TCPCI shadow bytes.
        (0x19b080, 0x19b0b0, '5d669a275903370e1a94e2c63c7d2a4783f40abc7bc3da1cfed88840826234a9'),
        # Diagnostic handle, byte threshold, delayed signal and operation 265.
        (0x190828, 0x190868, 'af28e9cc55460b3c6b9fbfdb8077b1ba23dcd0ece3cea206b9708d4cc59d2b97'),
        (0x195628, 0x19563c, 'ad4fcb5492c5029b9fd4ed993edaa01e67a8a2888c93ee78eddbee7058c6c250'),
        (0x196140, 0x19621c, 'e2e2f9d82e594e9be6fdbc695ebbef881af9f15b32202995e70c98112d70e9af'),
        (0x9484, 0x94ac, '0ffdc5f2a15d046b539e77a8612dc17921d9cf344e8ee2d33a8e0b240456596f'),
        # Creation output, conditional record packing and TCPCI request buffer.
        (0xeed0, 0xef20, '6b32255c13d3f5364701e3bc7a58c26ac6af805c03ffac5ac371f6702a570e68'),
        (0xf160, 0xf1c4, 'b2fddbc50e1cf37648dd6bf1ba69acbdfd7636a572e8f6e572938adbe838be96'),
        (0x3310, 0x334c, 'de3031a1a14b4d6b0a076a8ff288e13a6cac7c34c240db41f25828818fca092f'),
        (0x9368, 0x93ec, 'e4e1e6111279379ff4740ab2e06ed987bcb97b2dbfb6e44948fc9433cef0f754'),
        (0x19608c, 0x196140, '39d81a19374ca562ad2ef19c9b7a974115d625e7ecf9b9ee7ebc19fd91feff07'),
        (0x172910, 0x17293c, '61a542199ea13d434e3089d31f2a9e4e09da87193f9659682d4dc7b259494c35'),
        (0xb89e0, 0xb8a08, '3518d1f9e70b5659dc500b0433c2fd92b9149e5e8e144f102eaa17fe49f81570'),
        (0x18685c, 0x18687c, 'c072dfc7f4ca6fb10610045dfbddb22f20500469e5d144c0554b268e7419982a'),
        # Wait callers including the tail wrapper, and the VBUS OCP write log.
        (0x24f28, 0x24f34, '9afe66951581baf5e15e430af7659576701bef613208e1448f0580cf4ed8ee6e'),
        (0x193364, 0x1933b0, '8e6873629d71e1e1b1f05faef68330ee485e6480c5c20d8029e5274525ca00a2'),
        (0x190e7c, 0x190e88, 'ec3569db392c04caf58b14434cd4df47ef7a913b7b2490fd3e03c8f8ba88bd64'),
        (0x190bfc, 0x190c24, 'f1b8fe200316a08dc50786136a0bc0deb89c5ba0803ed20d09f99fbf7515aaa9'),
        (0x239de0, 0x239e00, 'f23cc55e8c0fe80f71c3d044fae68fccbfbbca07bff081528bc952f59f0f3bb4'),
        (0x1b500, 0x1b52c, '012a58f46232e2e1fd90229c1a0fd461049130f8d381daf99157435670b53729'),
        (0x2b1d98, 0x2b1dfa, '276b5f147264a0ef6b5736b557878100524a928bfe488d0d2295768b8ff2a22c'),
        # Thread handle, create and separate wait path.
        (0xf430, 0xf450, '38f59bf01787061a03746c538b0a036c82f23505669fb88530776f512c158156'),
        (0xf13c, 0xf16c, '27d417ba73e92c764d1639735d21fffcf11f8ffd617de4cf479b6c4e82ccd67c'),
        (0xedd0, 0xedf8, '8b6a1241ab41cb235e9c7969862622c07879bc54e0953225ce81347b34cb19d4'),
        (0x8df8, 0x8e10, 'da9b519f6d919a251bb8a82ecaffc565e4ac661e174553b7651fc8edfad31525'),
        (0x8d98, 0x8db8, '38db3d5797721d90f19015edbd310c24ab9c72872f2aaab3cf14d4225f684f9b'),
        # RX reuse, USB reply fields, TCPCI thread lifecycle and VCONN recovery.
        (0x7be4, 0x7d18, '93875c181c9758713178dd4971362f6185768f7e2c4f902032a652d09a6a6470'),
        (0x1fac, 0x1fc4, 'f549b714892e70a0768d4a471873859c11e1be6890867846d841fef6c8b4e2b5'),
        (0x6664, 0x6684, 'e81260ca2a34a7a661d778c66e0b4f1564093dd49594eaf55e12aa4da61e446b'),
        (0xbae30, 0xbae60, '05ab63a5f4ebbe39479973b630cf6f380035c9911295006858925df10d9a5eb6'),
        (0xbd5d0, 0xbd610, 'c0442ed637456e183e2d4ca0678bb1c10e5735e6f5667ae87c353d64f3c69453'),
        (0xbf410, 0xbf538, '448d857b6cf09f56d9310ca3cb7bde738e10b36be3db6acc5a185d5b0efa82f5'),
        (0xbc184, 0xbc290, '8233374e5ff75b8285f77fab1ff6b20fac5a8bc09a4ca88b89b9705cd744b6e2'),
        (0xbc2ac, 0xbc3a0, 'a3ae723b15b4ea41343f1a692305005ec100ff9a101891de2d3cf765692518e8'),
        (0x1764b0, 0x1764f0, 'fd22efa3e8d614bc8c4fcb76d67d949fe6f4ab3073ef36e9585fb65aa5e00b11'),
        (0x176660, 0x176680, '853e7d8cd53b835feb7b750ea532d351679b1ed31375f0c4c64d6f7a6278e69c'),
        (0x176730, 0x17676c, '0e108c10e6a322053108b94b1c2800c08d84db4d46ef178ef849c0ee2a252dfb'),
        (0x176bc0, 0x176bd0, '841005de8adf459eff2d709f02a6971931a6f8fdcc22c5e40e13ec78b9b8d150'),
        (0x177540, 0x1775ec, '524662451197223dc5112f760e62e0ab42e0342ff549af4849346fd1851a45e5'),
        (0xaad14, 0xaad30, 'c21b8738503ec4f59f17f4958fbc4c883c53f5f79ade57675dbc3eb9bb3f3f50'),
        (0xaadf0, 0xaae04, 'e266a0e7549915fb335c53092c38baefc07b96912c06479d12e3b4d50283f504'),
        (0x8510, 0x8528, 'a3dc67064ddd63db61e5a30ccaef96fcd21e9d55825d3a3cf0899ed5708c20ec'),
        (0x8c70, 0x8ce0, 'dcd6bab560b8bd04ffda8264d059ca68b66d2eceb10a139d424afcb20c15bb05'),
        (0x15eea8, 0x15ef38, '65401f8743b1bb6fa676b33f1010e508576d954a20ee762b771992e36e8747f0'),
        (0x15efd4, 0x15eff8, '0315aa6bb4c4fd470e26858ea6abfda4c5ffa076a1a7773822345636402a0312'),
        (0x164698, 0x1646d0, 'aff08c508307f5fda0e1c8b869b372cd4dde4a739d75517d96b369a1a4bcf98c'),
        (0x164750, 0x16476c, '60ce1b58fc9be9be981cee0994716dd42e2a5a3d6e6bca00c5e1d04258526b29'),
        # Client RX lists, abort and disconnect events, TCPCI exit.
        (0xbd490, 0xbd51c, 'd084729769b43cabb45a9b6dc82082f912253d092353d69cf8f4a5b7476a6048'),
        (0xbd6b0, 0xbd6c4, 'db4d80a067e0a7496c797cf325585afafb2de767c2e92987814bbfab6aa73231'),
        (0xbd994, 0xbd9a8, 'f08216c08586ae9c520d774c15e729dcd9ad08ac244c3fc7fc64ad73e245e532'),
        (0x18765c, 0x1876f4, 'a27520acebfe0b4431ccc35573e61565ea4a24f993ee06fdd7b1a9be1e1cfc4e'),
        (0x187760, 0x1877b0, '1e7bc5f3ac0d678271ca011f0202c853af95438fd7cdec7609d937367b16fd93'),
        (0x1877e4, 0x187890, 'dc796f7360ff7355f736b2f7b72574af27e09be2069f26aa563e4943b5b72cb6'),
        (0x1879d0, 0x1879fc, '737a468e623149868a4b49a75298e0ff49f4b53b800d1a8828a1511faa7db93b'),
        (0x187b84, 0x187c20, '3c71e5073f706a8a3acf868b922d3f467a743370766ce443e68e9278532746d8'),
        (0x176a10, 0x176a1c, '8e895a8d44eec7344081b8a25743e34ddda8a477c7cfd49f7174855f35a7cf2d'),
        (0x176b1c, 0x176b28, '4a1cc2924e6ac9952f5f5f262e7230ce698a54803ca74682c840ab289fb81572'),
        (0x1770e4, 0x17711c, '26979c140df52391eafb8ea65d0e33e59b32a67617901e8168070768cce19f1b'),
        (0x1771a8, 0x1771c0, '24d79c6945d111d8e98f7b69a826c62f1b1c5429b64881d2958967ad1e61d90c'),
        # Request semaphore initialization and cleanup, USB property dispatch.
        (0x1228dc, 0x1228f0, '7550fb803d575e83d97050f53cb2ea2bb958319bf56909e3322b970edef517dc'),
        (0x122550, 0x122558, '0033e09c8fb961cc24e62fd90c87115d0f2523034b65e5f3f6c1cbb32af5f3df'),
        (0x123eac, 0x123ec4, 'f840afba763f990dcdd2e6e693245641259c437f80c1ee5db38d05ed0b64f70f'),
        (0xaaf80, 0xaafb4, '7b6dd09223eb9fd0df7521c5b1e85ec3490de89c8b61a5be252f9f632ea7942c'),
        (0xaafe0, 0xab044, 'b86e623101ba3a886ddc15386e1e08bd951f6005f42222bb045df73ae99ff7c6'),
        (0x10410, 0x10450, 'dec86fafd615daa545ecb3ab8797940b09821161a0820e9faa0cf67a67cc5798'),
        (0x7f40, 0x7f90, 'daa9f43b3d504e5ec19cdc0bd2fe1c2db4fe0a3f13d46cfc32c64886523a30c7'),
        (0xbaf80, 0xbafa4, '7df91270763762cee9cb1f1e7f4dcf510d85138d53a6b8ecd04352331710d636'),
        (0xbb040, 0xbb06c, 'df5bbd8e65d267fa6b8f6e13b4d16b1a053227c4e0bfd2638f7b74ba05b21f7c'),
        (0xbb16c, 0xbb190, 'dd5da82acf3011dbc0f94d17a2a76f4a1b8055309485534037bc524a97f9ccdc'),
        (0xbc2ac, 0xbc2e4, '5aef05b8faca6543efbf763a38581a67d7e98be81b1c5cb7df1179b124adf147'),
        (0x201aa0, 0x201abc, 'd4438cd99d0066def27dd194d9e5fa210867b1d91f164e339c74475f35bee328'),
        (0x483a8, 0x483b8, 'c28810d24f9bc048f6610452af91bbe68ff330dc2da0b3e2b4f1cd32516658d6'),
        (0x60a24, 0x60a34, 'c28810d24f9bc048f6610452af91bbe68ff330dc2da0b3e2b4f1cd32516658d6'),
        # Dynamic debug selector, shared address, byte return and two consumers.
        (0x102c80, 0x102dd4, 'b8ba2bb405358cf36807b9ea43b2f3ec0e11f67440e3395341aca000479dffda'),
        (0x202630, 0x2026ec, 'cbc3152fff83efb3751025212365b509230d73b82ac0b2b1bbb8111300467b46'),
        (0x483b8, 0x483e0, '0bc467942bd09a58da866891647d19d6a07a28537540b09e7515b141cefa1d5d'),
        (0x60a34, 0x60a5c, '8bc2b225770627b57b8c0121077516602952619cb3e6de5fa653644cf6189b86'),
        (0x296de6, 0x296e32, '61fda86a63793fdb4927cd22ac500e705e179927a6588ead59f6753248f891f0'),
        (0x2cdfa3, 0x2cdfdf, 'a42d3ee4c7622caaf59495a1f12186405145668252175cc29bcad9f45ec20a18'),
        # TCPCI wait, signal, dispatch and two stack-selected PMIC reads.
        (0x1591c8, 0x1591dc, '2267c6651f27ad1895d682df1dd872f9f1bcb26501f98f8ac25c70f6aa01ecca'),
        (0x7fd8, 0x8080, '1ec3f28a845262e4cdf6cc13509f7baab4e706304fbd45ac4d483c5d25b40b9d'),
        (0xa75e0, 0xa76e0, '9a15c3979cdd4275361b8c98fe1221ba1185f41c133504b6bac6983a380fd985'),
        (0xa7900, 0xa7948, '566cb8f4f08eb5ccbf7897bcac04ff1c679e4272ad35c39e38283efcb94fe851'),
        (0x24ded0, 0x24df50, '34c8a93113854d8062d2592adfcca0e8e0525aa0919876d5236a34d5f536df3c'),
        (0x17676c, 0x176794, 'a265527db10707a62de4e66c5b6d5c99995db12b71ce9bb766039f0671384774'),
        (0x17691c, 0x176934, '8f29cfdd996c92c4411dcdec40580ea963bd33a55a0ccd024ae930cbe9e389c1'),
        (0x1769f8, 0x176a44, 'c9523846cc9872a9e24358edbd931bf792a93ef7ca515eed70f5fdc8f9f94c92'),
        (0x1745a8, 0x1746b8, 'e5c4480ec58fee07ba09fb5d3a4460f866902c634068ee2d33836c1bfd1d10c9'),
        (0x35e8, 0x364c, 'fc184baf060ed9c596be28fbe41a1e64184a591df019aa0fdae9879095bb45e5'),
        (0xe7170, 0xe7310, 'f33b2f4c3f78e433a2b6d92201a5a00bb47ec208efa118f148a15287592d9363'),
        (0xe8a70, 0xe8c10, '860bfa4ba2b895c3bb5ef870ec15616c6307a6daaab066ae1a12cb7e2c020a56'),
        # Both request sources, quantizer, shared packet publication and notification.
        (0x1228a0, 0x1228f0, '478684a56b0fdccc9489d9d3f8d021705cc15ddc53b6f8db551a34e0d51d516d'),
        (0x1256b4, 0x125768, 'c3eff418fad956383770bdca1fcaf8eadcdfeca345e97df090817a722f8f19d6'),
        (0x142460, 0x14249c, '396f3d7ef15e20fe4b8c9bdafe7a95ba59c8cad60ff13c1983d24c49ad36d8a9'),
        (0x142568, 0x1425fc, 'ad9c3711fc18d44526ebe3584c1b7ab70454bbddb5e474c0c57477435fc64665'),
        (0x1426b0, 0x1426e0, 'd28099661142bbdeb79a814f3cbf240783ddc22915d08da5dcb65520c7614e9d'),
        (0x129630, 0x129680, 'bb59142e13f910e3fa7adbb43c4ff22b54ba177b8f9bfbac00cc23eca8db6807'),
        (0x128800, 0x128a20, '4a0661c9a17ea90faf3b2801694f615103b1722b6c705c818e1178dfda7557c4'),
        (0x24df50, 0x24df98, 'a7d4ebc6a1d3e18b71995fad9936f60119322f84735481b9488725cc206007c5'),
        # TCPCI writable map, per-byte copy and event dispatch.
        (0x1592b0, 0x1592d0, 'cff0b840098b49bef2b84f8c0850c7d20964d2f9ba4581552db1c09f6ae39492'),
        (0x1728e4, 0x172944, '5bf61e2f9f7d751f169e4898d1878da324be24dea6fd859e73586e2d9405c80c'),
        (0x172e48, 0x172e7c, 'b1076cee140ee316f2252c45cdea90bfac9723f13412cfa7ef67ad45c2cf1e8a'),
        (0x172ee8, 0x172f08, '12a67ae60d9adc472ac38fa860ac52b488548476972e3c18141a323aa61fea1c'),
        (0x1731b4, 0x17326c, 'edfbebb528757f2d419d6b3bcda3ccd3f79bf7d78300751692320f242b9b5f2a'),
        (0x173320, 0x173398, '7c62f52b9d086afa75134d36fa9ba2c3989eb203f2f1a2aa0be90e16f148ef58'),
        (0x173554, 0x173570, 'ba159ac0a71750b4b8ff1302ed719fbe39f24f262bbd61e94dee3f3a7dbdd0a6'),
        (0x1736dc, 0x173758, 'a9f7c024e49d578028717f3bc31b7938cfe79fed12c218ed03c7d669ca999820'),
        (0x176850, 0x176864, '9a3f18b083a140e40d177def8290687e6991d09eded5a562954c1fd2b63b294b'),
        (0x176a1c, 0x176a44, '1957ab042bd5d9895c3a467a883a644216c45a2ace72b8c76eca630670f7853e'),
        # GLINK link-state callback, channel open, RX buffers and listener removal.
        (0xbd630, 0xbd7f4, '6a64ba30879e2bc3ae6593cc5165faa96a1c734dc6260d5209c1b7f72cdb0fbe'),
        (0x187978, 0x187afc, '4abad2786b8c57532375c5dcedbb694882bb77e57dfb28aae5199b4a525d7848'),
        (0x187b18, 0x187c24, 'c325cfd04dce901c152a849895610a3df200b82f9f28a9e2a0fb5428fe3c3054'),
        (0x187c28, 0x187d64, 'e93160a438413853a7f74bb067c21c29c81a92410bdc03518266b136a4cbf212'),
        # TCPCI pending bit 11, local copy, method +80 and three masked write paths.
        (0x1740f8, 0x1741d8, 'e1ebee589fd5d14041270bed54908ef89b56931ab8c11d9fa8be8f7f19e770f9'),
        (0x1743c8, 0x174430, 'af8036751c1aa9e1133d14015987f20f34f4fe7115b1d3106f2f09870ceab9a6'),
        (0x175170, 0x175234, 'a76e698faf9511b1c0c872b9a8e58f848da662bbad6bb8056822a6542da4a744'),
        (0x175240, 0x1752d4, 'fb8b64919ba94887c4d5a25bbb337e04c33aa64dc8b82e8b2d6268bd277373bd'),
        (0x15cfd8, 0x15cff0, '9773eaf3345032520e9ec0f17ceeb978a6751661d15badc2dd494742af8364ea'),
        (0x15d3a0, 0x15d3e4, 'e4fb6c4f0aa6940eba9c93173fc1822f7e5d5560fbc98f86e7e70956a3994877'),
        (0x15d428, 0x15d450, '5887e3385424a74569683821b33b40639d02ba6aa359475035908320c6c72e54'),
        (0x15ea70, 0x15ebac, 'bb38291c2c235c9ccb4b3ec2a83507579d833963eb05b9f6cf36fe86ac06a408'),
        (0x172fb0, 0x173090, '5412419edb1653f26e730999971f0e4d55de9a97b6797ace82a762398603f0f8'),
        (0x1697b0, 0x169a9c, '2c303c1b3424d0db152fa3fd32205fdc7fd2ee4b2e4e69debc34425ea0f37f87'),
        (0xc3130, 0xc3270, 'e9085bfbad30c2f709e2148323ead0c5e811f5e3dfd47b15a2ec669c4d3e1907'),
        (0xe1e80, 0xe20ec, '710675cf87a0785f70999cd83640ab7650d6901f6bbb92f09be40eda95eef64e'),
        (0x294114, 0x2941fc, '0c6de54556d5bdc1999fb20f7d8da672b43786ee5a6caac6620ad5affa0d18c0'),
        (0xe1250, 0xe13d4, '55e709fa0db3cdeacef9001b9ca5f387f231725c050b6d9e1f3566adca9cb6d6'),
        (0xe1ae0, 0xe1c5c, '8f72da4f63e27cf5e720c32c68ac0773e4e8ee08c0116843afcd95e2a33ebef2'),
        (0xe1c60, 0xe1d98, '03a316088bf0d12536d919d5ff96bcf105a6f357148921f3377c5735f22d3749'),
        # Mode 1 teardown gate, indirect method +8 and selector-dependent binding.
        (0xa9c40, 0xa9d50, '4432fa8feb269ae711e3a0fc0bcda8219f6067624e03d9f1c3b1db406b6af5b5'),
        (0xc0b40, 0xc0d70, '5e496a21c5fe28d4dc5611b813187b895c7a54eebc0717cc722a884ed9281a13'),
        (0xdd9e0, 0xdda8c, '12927197d31f0644270673d022e9120017279e02dea2304180a33a2e6ce7d45b'),
        (0xddce8, 0xdddd0, '55e0e36d197c4a7b4b7f99859fb9b58c4f4f6ddca3ee24ee56bdb36c5740f585'),
        (0x293c18, 0x293d00, '2fe9186f588592d1b7d23f841a03d589ab350134c0bfb87f404761ac58126c4a'),
        # Shared +208 lock setup, release, teardown gate, delay and reset.
        (0x698bc, 0x698cc, 'c887ce7379c76d56af347e0c2e593fe43ca6da617c77a37f09d40c7c775a1209'),
        (0x69bb8, 0x69bc8, 'fc96c6fa16e31ed3c95cb1f0715cb340a038345701f82d74aa9295017d3818d6'),
        (0x6882c, 0x6883c, 'af0f333ea1b20f1cdf32f7ce168840fcdf992d7d0c9023aba5ebec734a7876b4'),
        (0x7a1a8, 0x7a1b8, '241807030ca2b568ddfe0150c1c76f9797fabf92b2de3e3782e92cb6d7a58a24'),
        (0x55470, 0x554b4, '160dd8da8d138c1c264f2f69bd1d25ceca5afab0ff56c0bc2da9012257004012'),
        (0x6a5f0, 0x6a610, '53126166e3e2a9f4815877314f9e4d3ab30e1c26caa878709118e6c17c53a071'),
        (0x6a6b0, 0x6a738, '2830438fceec8eae07cfe4b853da6d59109690a2ca1e914ba8ef59ed1ee23381'),
        (0x6a750, 0x6a7dc, 'd82b6282166b83304c727cd669d4558bc6ae6b48164c11bda438a4a1b048d665'),
        (0xa9b00, 0xa9b18, 'a558ce744936cd7c6007442543a10932e9ab8f979d0a55531d34431f4ba53911'),
        (0xaaf10, 0xaaf80, 'b7281249970fde131940744335afec3b042d42fae4a39b561d847e174fd166c6'),
        # Fourth saved pointer also feeds two later methods.
        (0x1bd4e8, 0x1bd510, '2e2d082e1738ae08afd05c29c175dfdb6feae413afcaa32da7363e25c5b3f169'),
        (0x1b962c, 0x1b9648, '1aba7030817909502170a733c35f479f3ea04a3782ec2757e362afdcb1bcf6d2'),
        (0x1c2b40, 0x1c2b54, '246d49706ffe1e202372884b6979aaed12aa9c535e9f7c8086242ff9a487a7d2'),
        (0x1c54d4, 0x1c54e8, 'e7c57491e7d4e6d9093b458ef9d74349c8d1f9713d3810507c5f67f434272f41'),
        (0x1c835c, 0x1c8370, '6a9c4e98b65e10b1d048e8b782ea0c41bbb8ac77b24e8ee90988e75474b81b09'),
        (0xbe00, 0xbed8, 'a460f8b965e4078fa3371cf30c75dc596026de9db1af971ffcb5229ec0edcae6'),
        (0xbf40, 0xbf48, '7f84f96ed662ed2f3470345b880c4a7811e517bca9a7ff540521c00da8d44c3e'),
        (0xbbb8, 0xbbe4, '163a0941b2775b74cebcbd18c1b1271bb80d393405f1589ee9e91ef904e34ef1'),
        (0x5150, 0x5160, '30e711896c4be98e37a37fd3d4a0307bac5a48d47c2878ee380e4a8c5013603e'),
        (0x16ac, 0x16f0, '945151cef2d024809ac6092461162f8ed5bde56b1b424d0d24f0f12ba856f89f'),
        (0xa7db0, 0xa7f30, '7c61245482a97454e0fea067332410d7ac7c988b2f1dae1232dd7c7ac89ac290'),
        (0xa8680, 0xa86ec, 'dbd708195954783e5c7e0c8a0e552fefaa93a6cf0c8d0873daa4c45bc6f09bc6'),
        (0xbc184, 0xbc3bc, 'b2587213db5883915d8b99fd31d5ccd1e2b78dda5f6dffae265917a9396ebe31'),
        (0xbc4fc, 0xbc5ac, '341e5def3d27abe567207dd9eb8f2249d9b726a0b6665684829a005e5ac4376d'),
        (0xbdb20, 0xbdc28, '0739b8ac814ae404ea61a6230617eff94fe0c1624421e820a245e3c092087d7d'),
        (0x7e0c, 0x7e78, 'fff30e6e1eaf8d49fb5824a9dade9478c04d91ea6f370100d3bf1c184879995a'),
        (0xc86c8, 0xca4c0, 'aaadd3590656930836c797f058a8cc98b463a6b4bf85068ac408acce27465dd8'),
        (0xba58, 0xbb08, '33470d932354878de94604ce13d3e20c7eb05a275dbf9b9169ddd0930db35111'),
        (0x1a810, 0x1a820, '85b258c055d8ce98d41a305b9871b913d72be80a681e0053c06cc000d05383b4'),
        (0x1aa38, 0x1aa4c, '9934bc92d1fcaea952e264abe79656b0dfe42e800c6edeac8cbe514654144f10'),
        # Nearby copy helpers use a separate scratch allocation.
        (0xfdea0, 0xfe308, '0e96791c9a3449b81adfb7749706d290148397ba58ac63ef694b20e3bb6011cd'),
        # Alternate ADC child attach, no-op removal and driver release.
        (0x1a918, 0x1aa20, '11df673939eda52731fbc0c6cf96fb39bcf1e8340d0a3df8ab0e88256dd91f0d'),
        (0x1d098, 0x1d0a0, '5e65920c6520068a83c5bfb33e42094471bfac2af7e930c3df0f1db6b840ccca'),
        (0x1d3b8, 0x1d3bc, '98b077c097e48d9e4c4a052de0d1cde3a3f9228b5bbb437301dc9e0702a1a6a2'),
        (0x218a8, 0x218d0, '867fa34a5a8f321a051222ec2785495d834cae02927dd4c25e955f0eb0843a96'),
        (0x20bac, 0x20c38, '81d5fe0769b01b282819076af116bc1a8df3eebd66ada7ae0bf44b6102934f5b'),
        # SPMI write wrapper, descriptor return and repeated-vote bypass.
        (0xa86f0, 0xa8750, '8f464cf013ca891c532f1ad6ffbe47883a632c36368f42700d27fb3556ffb25c'),
        (0xa8510, 0xa8680, 'c499c4b32d6fee676bbea0eaff429d58f227af485f6b346d2958b06b5e7d60d2'),
        (0x1ec5a8, 0x1ec68c, '2bdc19f967c3c948776a3f7333b077003041343aa52e8c6387ec01d3b3901dd2'),
        (0x8d47c, 0x8d5a8, '590c54846811d16aabdbd32acf8900721234a86f7eda43901fad14ae26f97338'),
        (0x8d018, 0x8d050, 'fb154a77979a6dbd077f7a2eab63773cdecbe5692f6d6c4de6befb9a9fbd6020'),
        # Wireless direct vote branch, framework retry and masked callback status.
        (0x53324, 0x53368, '09bde5b11123a2995fbec9caf5d735183dabbd3c3c2882a68d1912d12ee3e87c'),
        (0x5349c, 0x534b0, '290c86d2e13437919fc4e6127d03b9b54e21b54e9383da771c26556225d84064'),
        (0x8d0d0, 0x8d1d8, 'da2bd7743613a485e71dea311c8535ad43a128727025d247270b9c738f00626c'),
        (0x8d210, 0x8d24c, '6eedfa738ccaf26110e23f770613ab3dc6f0b5e1c97feb72fa2b2d373b100b22'),
        (0x8e284, 0x8e4ac, 'f335b12971c7f7229e6449f55761bf21f3c1514738e85bf71ebb37504270271b'),
        (0x5e590, 0x5e678, 'b001cc34651035e9f9faff1bff15db6b9124159bf82590539cc62c0aca6c9732'),
        # Shared object slot 64, descriptor selection and type zero transport.
        (0x1ed570, 0x1ed5d8, '9c2de4261c140ded00d24b70a3c91e092a09ae0bc6e0c40b5c0aa544f61939c6'),
        (0x1f6d90, 0x1f6e50, 'e24f20bd1742b49cbed0e8027d709705c6528cfb21e26a0295677888ffe88f6a'),
        (0x1ec690, 0x1ec6cc, 'de1a01714f7ed23f776cfef389e4acdabb2967f9979dfa45c01f141ee000083a'),
        # External gauge vote setup.
        (0x52a68, 0x52a78, 'c3263bb60671e69f5971546685e537a7efed5e201e1d5bffa54a4de2769136f5'),
        # Four entries and type one callback for index zero.
        (0x532c0, 0x53324, '2a400b0c2a6644a787ea886be566851d6aedbaafe3f20226817949bb13c73434'),
        # Alternate six-entry table.
        (0x304f0, 0x30554, 'f652726b9ba91797bf62761fb91ffcab9a576dddd41ae07c07ae3152c21fd46a'),
        # Copy 20-byte vote descriptors into 344-byte records.
        (0x8bdd0, 0x8c010, '7fd7633651ea64d7634ea21d7640d2d211a1cdb51ccadc0e46502dab7d594a63'),
        # Fallback value when the active mask is empty.
        (0x8cc10, 0x8cc44, '4297932f1c96d54e051ef157499a5c9f1d9880bc5c9155e574a352000e083e61'),
        # Publish candidate value and dispatch callback.
        (0x8d1d8, 0x8d210, '5c7d84ef37e3f21fa5c0f34f46c4593f1363f3285d55ec3001a6ef3b5dfcd04d'),
        # Vote callback variants.
        (0x8e100, 0x8e284, '81843936c8341687b2dc279b4df471333b8db2a37541249363e227406e2e3106'),
        # Register callback record at offset 292.
        (0x8e5d0, 0x8e728, '1729c894705573916288bf69e9d2d1b523b5cc294f8021f7084558e0290205d3'),
        # External index zero callback returns zero.
        (0x5e570, 0x5e588, 'a558ce744936cd7c6007442543a10932e9ab8f979d0a55531d34431f4ba53911'),
        # Alternate index zero callback invokes two helpers.
        (0x45ef0, 0x45f1c, '3b6debb142a099a454cec50342ac9528f6963056905d4463ea9ca4591ede657a'),
        # Internal ADC event and callback registration.
        (0x1ae24, 0x1ae60, 'e7e1583faacb7476bd17858b302a40d100affb4e429bd277bd65d38e99f65415'),
        # Event allocation and flag bits.
        (0x17e914, 0x17ea70, 'd1291768b44ca472cafa89724b91b0f70f27c29ccb4c04291461e1f528370cd5'),
        # Callback bit guard and function/context stores.
        (0x17eeb0, 0x17eed8, '4641227b8c0cc22f35d6200054deb2f78f04e88d6a33438b0a6d2c4c57bdd33d'),
        # ADC threshold event passed to physical method 64.
        (0x1bf50, 0x1bf80, 'afca9bff4eed38f10ac207debe4531eb93db1611a26f0da66c0a3d612a564dbd'),
        # ADC threshold notification outside the list lock.
        (0x1b280, 0x1b41c, 'bc08860b741a9308f3730c934cf96bc6f71b298cd330f475d471b75b79588691'),
        # Attach and open named SPMI provider.
        (0x1e734, 0x1e77c, 'c95084de0a5df1ee27527e872ff60252e235c835fd7ff49fc4668f9f02a77174'),
        # SPMI handle and method table installation.
        (0x207c0, 0x20884, '053638d442394fb33aa4ef00c23aed67bc6e4ccb3bde7130e2b392a5a32cd7e4'),
        # Read wrapper, device lock and zero selector.
        (0x20ac0, 0x20bac, '47857576b69e8922f4cd00c31999f50378549779ad65674a7e0a7abd28a89907'),
        # Read, channel lookup and transfer dispatch.
        (0x215d0, 0x21760, '9f0c9eb2e3cd987f1dd42391ebb8991ceda3da9f591c13e27684f12134bcd9a7'),
        # Retry decision and polling delay.
        (0x21120, 0x21128, '5f76de24669472eede3a67e824cdc4806d56fe5212b84461c76f8399ae7be78f'),
        # Error classification helpers.
        (0x2132c, 0x21334, '64047aa40cb207a900a9f4edd3aa2ff3e95b2d431c26f633b0d03f670491d4fa'),
        # Channel, transfer status polling and copy.
        (0x2205c, 0x2233c, 'e5bbf3fc03b55f8b12696818e95c064c6e9b35cae0c7b29a9a12d7a11cc931c2'),
        # Initially null QRD error handler.
        (0xab7f4, 0xab82c, '7f7fb9fff1a58cbba4a02d31025f6c182f728e301f6486dbcb2f2a7a2be68620'),
        # QRD error handler keyed by bus and address.
        (0xabc70, 0xabf78, 'fc6a54a19342f793085ed47e65298d01fd12b971b1e48de8d69152375e90957f'),
        # QRD error log and trap path.
        (0x85290, 0x853a0, 'e2664da00060324508c8039b66e56e7284e6dc163e0539989dac7bf3d6b6e656'),
        # Trap 39 wrapper.
        (0x1029c, 0x102c0, '7e62e800d98a0a317add69d5dc6b10b6bf0b9673a0912b68dd3e86a078ee8363'),
        # Vote value copy by selector.
        (0x1d22a0, 0x1d2410, '21d39f9f79918f0e6ae45c9c005786bbea312eb9c5b8b6744279d5a66ed77b73'),
        # Atomic OR and optional wake.
        (0x35e8, 0x3630, '934617aad1f26caa4573c216ec33988693e31a4be2a1969629ec60d50f1ee7cc'),
        # Vote signal helper.
        (0xa7640, 0xa7690, '03c64c791646cfc74af50868e479752b350762dce6663b396abf4a715aa2afd3'),
        # Event eight filter.
        (0x19d778, 0x19d7a8, 'bd651b9b12b2c6ba279caefb5d854da5af1b8c3b56395e8b7c11e931403b2b4d'),
        # Slot update, hook and downstream dispatch.
        (0x1c1580, 0x1c1968, 'c9967d8b7dd989925e40c7e7fd88129ee28ddc7faee21c05f08ba71ae39227da'),
        # Threshold aggregation, physical dispatch and status mapping.
        (0x1be94, 0x1bfb4, 'ce690a29950438f2b12ab4f4fa47981de29267f64879d3007c464f474ae7bde6'),
        # Type 9 output suppression and cached state getter.
        (0x1f2c20, 0x1f2d34, '284d223545079e0f15ee51e3172b8477dc9b1ee3ec3b1fcceed7dec71d217868'),
        # ADC attach and detach lifecycle.
        (0x1a490, 0x1a4fc, '44c99bc0a79adb41b61b1227ab756d6c97ad53d2138cea207814b5e4a9d30614'),
        # ADC method 56 threshold setter.
        (0x1a640, 0x1a65c, '1d549ff9d38f1efe9b9f49ced4aac4e52bbe01a75b595f4db2df9c91eacb27d9'),
        # Threshold listener state and three client slots.
        (0x1bbcc, 0x1be94, 'dd4cd15cdff8c72c10c2dd9a056fca1b7b4d2abeceace696411327184b8f792b'),
        # Client identifier allocation and table retirement.
        (0x1c040, 0x1c120, '6d9339e3e009ebd43a6d7e92904489a8a4a490b1b7a156e9f950ddc0620ca7c8'),
        # Reprogram eligible rows after retirement.
        (0x1c4ac, 0x1c570, '797cc9433f82ef3d558c8cac6854b1ba394aa81bcfd1f989c63ae8653c7c7a8d'),
        # Padding and independent prologue following the QRD trap call.
        (0x85398, 0x853b4, '31ee9ebb4869b1822ca5b44eb8f31003cdc4127fab3a1aa8ed525bab00364992'),
        # State six vote tree.
        (0x1b181c, 0x1b1850, '467d493f09b3187d6ea6de2783a2ef8cb92e895c633860a3f291f23fced42af6'),
        # State seven vote tree.
        (0x1b445c, 0x1b4490, '9aee7ccc95cfa40049a4aa8b670da48732b0b1515b0343469b760743e0689d84'),
        # State eight vote tree.
        (0x1b95dc, 0x1b9610, '259b6e6cc4be628dff6545b460764440ede3b255d88a103187956528d3b4b76a'),
        # State six node bindings.
        (0x1b3720, 0x1b387c, '78d08ffa15fda6c236aea3e63f860e3dae62e98a650f6a14ce6db8483baa85c0'),
        # State seven node bindings.
        (0x1b7560, 0x1b76bc, '0be2fb594b0d6f4c36c333a1392671ec675f97e72ca5609e67323b72134521cd'),
        # State eight node bindings.
        (0x1bc080, 0x1bc1dc, '0c98671cd4f9ebafcf0b5dd92b1fc7d90c93e181247d7740711022de36eda461'),
        # Parent, child, sibling and hook installation.
        (0x1c1470, 0x1c1578, '0937c4819265fa94f31e4502df073365e11d416ae7deac0d267c648370104ab6'),
        # Initialize vote nodes.
        (0x1c1fe0, 0x1c20d8, '0fccc832444aec234906e5c380b1ba76751e23cd7172bb1eb3cf67610998e645'),
        # State six low branch.
        (0x1b3d70, 0x1b3e70, 'ef0e78bb509861a0a816ad166b8bfd1b94b312de64e60494d3c65e84b724173c'),
        # State seven low branch.
        (0x1b8f10, 0x1b9018, '3f9a6a340a37683fd9c017874e1e7661e26f3c83b70b4fc5b1b2e82682aef289'),
        # State eight low branch.
        (0x1bd530, 0x1bd634, '1187cb7c377995350d8c6b9fddf76e585c024b2fe83413ba64717951ec20a4c1'),
        # State six primary object.
        (0x1b19bc, 0x1b19cc, '10f5bd07c3ad3caecae0efe1d0c76ad6fbb6f34ff2163df30fbacb1c270e8001'),
        # State seven primary object.
        (0x1b45d8, 0x1b4620, 'dcbd6f9a3e8b4c51a0026120a7102e13de05426239ee736baf9aaefeba4b3f4f'),
        # State eight primary object.
        (0x1b9748, 0x1b97ec, '97d16d625071ffd7806fc357937dc5f4cb22d3a8c747560df17736e473fe564d'),
        # Validated 360-byte object lookup.
        (0x82640, 0x82704, 'e59bc76eb48692fcafd02577eb48e57c0d99555401d403541eda9d9fa543d559'),
        # Optional method 112.
        (0x1f99c0, 0x1f9a28, '38e1f9e529538483310f0a87c451e8f58f5827fece9fcd970bdb7f213da65620'),
        # QRD constructor, register bases, methods and ready flag.
        (0x1f01e0, 0x1f0b68, 'f066ac52d565cfbe7825b0bfcbcee2ce19478b2fc2becab34149b62e3144baa9'),
        # QRD ready byte.
        (0x1f2dc0, 0x1f2e04, '5937dac2e5e6cfc46d7a231542be9fc1d839e075a22c96a2c274464c30109540'),
        # Mode two masked clear and cached byte.
        (0x1f1c60, 0x1f1e5c, '7ad2c096eb68132d30f48904635bcb301f3a78cba5d50c51cb9ccc89fc52df4d'),
        # Logical ADC device teardown dispatch.
        (0x1a53c, 0x1a550, 'bb9a5f8e585bb25c7c4ef7b4621fc5b7243ef8ec02477b7c6f084286c2830812'),
        # ADC device detach and resource release order.
        (0x1b41c, 0x1b570, '35d24b199577cb11f7f90da5e4d914adcd25380d18b4e4e3eda19233869a280a'),
        # Client reference decrement after listener retirement.
        (0x17e634, 0x17e6b4, '252fe4e004d4ae4ab868fd95ca7c3fb91050ddd5996029cbc92d696ffd91dd25'),
        # Unlink worker event under list lock.
        (0x17f468, 0x17f524, 'fa84ed2e6340d7c0757e9773814adb0bba3652fc289a715468515238819fd662'),
        # State six high vote branch.
        (0x1b3e70, 0x1b41f4, '73d4170b8117c9e2cd0b07c67747fcb3a5b51acf06b2c00134c997584f5b2d1d'),
        # State seven high vote and conditional reduction.
        (0x1b9018, 0x1b9460, '13309ea07f3a8763cfe7ca89d6da2f0853e7dd4cbc3589e57e84d44890e92448'),
        # State eight high vote branch.
        (0x1bd634, 0x1bd9b8, '61fd0682b8437ff83954ee9e62189c5f1e045e6d67193b4e89c878c51829621a'),
        # Node adjustment at offset 12.
        (0x1c1b20, 0x1c1b9c, '13fd62cf698c8a99ded4b5f377840523e37c37479cc02e74e66d32b314a33cb0'),
        # Optional methods 32 and 72.
        (0x1f9740, 0x1f9820, '80d3e752aacb83e49c009dcd64e13e47f4ddb661d0e1ee8b461e130e15d166d8'),
        # Optional cached and eligibility methods.
        (0x1f9ed0, 0x1f9f90, 'a4d7cb36ffa053c03a392d5255ceb301b9b3f3f572235b2208a9c62fa40ca645'),
        # Partner eligibility flags.
        (0x1f2d40, 0x1f2dc0, '87724b3eaa01ad71c4bc512ce31d64afe0c68e9d04b340ce55e4ae4d3083d8d4'),
        # QRD descriptor offsets 72 and 96.
        (0x1f1280, 0x1f13a4, 'd5257c89dc882877059454ce8c9ec7a3619e360e030391b9e67dd7795475ba0c'),
        # Signed division before byte narrowing.
        (0x3be0, 0x3c6c, 'ff7cb90413b9620100de51c8c409af1b803c813fbaf818cf6cffef268612a7df'),
        # Role two masked writes at base plus 49 and 52.
        (0x1f5290, 0x1f5350, '6dfa5b6070836621a769a2e9fe2f747ddea82f8f4c0f479c6b20160574b296a3'),
        # Getter for descriptor offset 96.
        (0x1f13b0, 0x1f1414, '1d4dbaa8830bac867038a7abe3c4aa6aacfd3d1fe7087f3782b0df75529e1c33'),
        # Event and synchronization object teardown dispatch.
        (0x17e7a8, 0x17e848, '81885872a68f364446ac5066dc490edaa4c2ea647fef71178244eb188feb1756'),
        (0x17e450, 0x17e634, 'cd4e604905b4805841ca1fc4bd4d7f22309af082627620c0d15aeee6a2f46bbb'),
        (0x1c570, 0x1c578, '5e65920c6520068a83c5bfb33e42094471bfac2af7e930c3df0f1db6b840ccca'),
        (0x2088c, 0x20944, '9e538d125100cb1ad4462e369cbbdabc59559ecb792f79c533c544901b48e558'),
        (0x209a0, 0x209b0, '1100bdb6c5059c1ba1943361c4df7085ad8a7d1e5dee816a47cefebe2fae4432'),
        (0x20dc8, 0x20ebc, 'c6cbb22e9fd6a5cafed637e5d939c22bd545792b6416790483728de43c73ad52'),
        (0x34e0, 0x35a4, '4b2e6ba52fa4a1527533e170a49198432f945cee1a6a6cb44fa741953cfc40ae'),
        (0x66e0, 0x6744, '39d09fe81533088d2feaeff76224a5654bbf4f802105935493be5b47f0cf5c85'),
        # Adjacent slot +28 dispatchers and peripheral iteration.
        (0xc4e90, 0xc4fdc, 'd29f791ee079d08815055bd1f3cf2efd13673bf4c1ece3af74d887b71838b30e'),
        (0xd3080, 0xd31d0, 'f9fcd8263eb76f53d336e34df886cfbb2efa368ed96ab0ef8ee074bad1dfba03'),
        (0xd3f20, 0xd4060, 'c42affb4951d622be8310019eca62897399f99d31b3213013f411797f1d83c90'),
        (0xd6bd0, 0xd6cfc, 'f1682cbab33c69eb7fa5438c9f637a44c54157e124d933202295ce3882c25596'),
        (0xdbcd8, 0xdbe00, '124a9a5df52a98a78406b36e018003da324bfc2f3e9aa08e508d8a7a7285ac23'),
        (0xdbe60, 0xdbf74, '9ec13a5a3b653b1bd664a59c1684f23d22d5e4330c432226367613fa23ee5a65'),
        (0xdbf94, 0xdc234, '4a887c6ecf8cc42061e8cf20c546c5b861f0c8ab5c3e909dd5ad7bbfda7d25bc'),
        # Nearby callr candidates use a callback at +0 and a linked list at +8.
        (0x213c0, 0x213ec, '5618813441c2e22c23686d226b99abf21093458a850b42c682ee81c1f7055198'),
        (0x197da4, 0x197dd0, 'ef95844202eca9743ea770bd262433adad7e8eda25081593c73794978b126b5c'),
        # Parent return on peripheral failure and DC set (53), distinct from get (52).
        (0xc1558, 0xc1568, '9a5f45f7dfe39ef8c6b503eadd5fcb80b13f0bb8469776f449c77985c79c6251'),
        (0xc1680, 0xc16a0, '2a3cb03a46a2544a97da8dcfe1d883667d27ab9b138937c9db6f63abd3d9eb59'),
        (0xc17a4, 0xc17ac, 'd76fb9461f31dd9bad89f77527293b6fb9813504874d87d84642bb04963a561f'),
        # Literal 768 length arguments, including buffer initialization.
        (0x81b1c, 0x81c00, '9bba176cde904757ebd28a18a70d69fdacbe5485a7e73207e8c58a636356afa3'),
        (0xb89e0, 0xb8a04, '6544f5ec48b611ebfded34a84ed17912317521f60c33320e1270012f49dda958'),
        (0x18685c, 0x18687c, 'c072dfc7f4ca6fb10610045dfbddb22f20500469e5d144c0554b268e7419982a'),
        (0x19b080, 0x19b0c8, 'e853446b56a7eacec2c15bfe9dac49996571c1c63640a85d7386c705e130acc9'),
        (0xb04c8, 0xb04e4, '3233cc83baaf67922aa0374214a92cbb1eb79cae3bee9b9ec7ed077f1f09dd65'),
        # PMIC ordinal selection, GLINK outstanding delivery error and second QDI gate.
        (0x1228a0, 0x1228dc, 'a914b99e657e7f9d7561b732eb07404bd01ff71c5a347d4146ff0358f6d0f2cb'),
        (0x1591dc, 0x1591f0, 'c86d577f3bf4681ffb831466d8b2c3a885fb9c168590d3235eb419120cd0a43b'),
        (0x159384, 0x159398, '4a2d1ad3b937e13134fa1e465d87eaf3530c933ffd257b4cb0be078f06d1a43a'),
        (0x159690, 0x1596f4, '6c151202b5c64769f685c69fac902c28d54edc221c2bd63f495f85acf8221967'),
        (0x159884, 0x1598a4, '96c04dba90d22a25e33e891065dca3284827a881f017e3a16298e7492af3e3c8'),
        (0x1599e4, 0x159a00, 'd0b67836bda0ed2e417058a0d786c81932cfdf4b791d0551c774644c17ea32f2'),
        (0x159e50, 0x15a1b0, 'ae00ab49078e8d5bd1d19836f328977b160c2ba9f513dcd3919c7a8436387e60'),
        (0xcdf8, 0xce04, '42aaa85e9a5328b66731beeca04040d2048549ae8bfbf01e640a9273c38897cb'),
        (0x16f0, 0x1738, '93ac9554503da30387ca24743fc8b79202c19664f81c9920c0ec105d34fe5dfc'),
        (0x121ac, 0x12214, '70256e66568260dfd7636f35f896173b6e6b1ae6e0b31c6e99115c9b8d564f03'),
        (0xd6bd0, 0xd6c08, '6c23d246bd1ead26901daa11a52e9f4584dc757c18c2696dbc3c5229c8410bdd'),
        # Base bus selector construction and repeated dispatch table reads.
        (0xdca90, 0xdcb24, 'd8eee68f2daffcb81dea7250be79f352302e20f28504168b5a0bbc7933c05fa2'),
        (0xd6cac, 0xd6d00, '0557087699bddc185ac2ad8a597b6d3d82d69965e49842a07a0d06d2b127d891'),
        (0xd7c2c, 0xd7c74, 'e53661d6aba57afde2c21783f02761705688fe7b4c73043430ab5354d67ee327'),
        # Independent VOOC register dump command and sequential reads, no generation tag.
        (0x1000f0, 0x1002d0, 'a4a6fbab3e0e95b7286e3e78f73a8c34ea326a77fc39eed682d16c2de8b8f9e1'),
        (0x100b90, 0x100fdc, 'ca093a9d4fc0234cc217f9eefe797c6eb14f0bb826d37ccd976375d1c0406baa'),
        (0xd7b60, 0xd7c90, 'e6c0c8c2efb05ef69587686901b8a61baca0fddbfdac47c76dfd39fc3e2ea967'),
        (0x296cd8, 0x296d18, '40bf3cc633ad466f0be8eff0e6a8e0f5484cf93783d155f0b0f4f85a3e59dfe9'),
        (0x72570, 0x725ac, '40d578958f8140fb74684555faf33bb4c024dcedb8ac660c06413a26e466c170'),
        # PMIC endpoint setup and other masks sharing register 0x2991.
        (0x2b2a8, 0x2b2bc, '3f8a1efff38ced9475788bd1546b36c2c2d4bafa8ff75e4a1e89b052a99b4cf3'),
        (0xba790, 0xba800, '7c4f8539777d007743b66fb7e75d1ffc8da4dfd0fe024bb37675eb61860a0380'),
        (0xbd970, 0xbd9e0, '57c6411811e3bb070be75b0c7d3a68d08cdb5bf11f2543237083c4c6af3cf825'),
        (0x187c28, 0x187d00, '1ee6df8f4f1dbb31ec7f7fe7b7048438179c538d30ab61ab4e78d7f0f5843b38'),
        (0xffba0, 0xffbbc, '1b5c44576891cec191dda0a1d973ecb8fbd109f7187e20807554a8e2267f780b'),
        (0xffc30, 0xffc4c, 'b1c01716e779ff3d05e11029c8dd9c6db31ff83d52f00b84edea42b8c349fd8c'),
        (0xffcc0, 0xffcdc, '1f50f23ef7d01d8c9388a94525360cf5b53b0ffc4f955da033d0fa388449c64f'),
        (0xffd50, 0xffd6c, 'e7048fd9dc7e89defcdecff4991c0465240918845df89841ffb963ab1b938ed1'),
        (0x100004, 0x100024, 'a5b0176640679930fa0df3fb317bb0bc7a8f389415c063fe945282948edc5f32'),
        # GLINK RX registration, PMIC VOOC model dispatch and two masked updates.
        (0xba410, 0xba540, '5a8c235c60380d326f674042383924854022f31fe0c411c82f8f7bfbe206b005'),
        (0xba570, 0xba598, 'd5203d99b15fbcebf090b70eac4379ee3c246afb58910a92e1f88ce453792f41'),
        (0xbaac0, 0xbabc4, '64e3a109ffa10d804498a271d054e6148567617dc28cd1edea2ff6568b072c6f'),
        (0xbd460, 0xbd590, '03c1f30a603b33a04700df40deb80dbd907978945c6a57219dbbd439b07138ea'),
        (0xbd5d0, 0xbd5f8, 'bf190d796fc15fddfb9e3d1a00098f0421ea5f4b9e351cbd81c8be22c60f2ace'),
        (0xbf410, 0xbf514, '315a25543ca593ab94ea2448aedc4f8a30c7554a94b2f79bb3a38e5dd4840ba9'),
        (0xdbcc8, 0xdbd08, '6542d5307991c85a1df9e9c60dd7a69de489a10ed704f17ca9579ad2a88defe3'),
        (0xdbe0c, 0xdbe60, 'e5ce6f246e8dae858411d721ae3122e7942f1d914a22e6e11fd68ac6dd2ff329'),
        (0xdbf74, 0xdbfa4, '598c9292c3630ad10ce5e9d81fc07c7359a596dbfb9570ec01ebdde947e09a32'),
        (0xdc20c, 0xdc2e0, 'a6154ab085fb879ff6e1bcd35de6cde6219ba308d053110fa2e785ffe300bb8e'),
        (0x1014e0, 0x101514, 'e36f720e4129c26e01a0b9120eb0d24bace9d13434825d88d7afea9642e00181'),
        (0x1015b4, 0x1015d4, '8661097b0d351f9fc50da63df166ab2570b827b779b09120f0a2b04189dead25'),
        (0x101678, 0x101750, '522ac9977a326c234874ad6b428dea78032f16715395e774a37270db6398224d'),
        (0x1017f4, 0x101850, 'ad84d06df707588a817c764eff589c1a97ed2752ca45694f0b88a8795ff6b518'),
        (0x1018f0, 0x101928, '6e1edd368ed0853a29d040af1b460f93426195c4631616f5e44b47fc39f70f1c'),
        (0xffd90, 0xffe3c, '2c10ea0bcfc3696ae7b6258d7693b8c84a193437f4b469216550347ca49db1e9'),
        (0xa8450, 0xa850c, 'f740858d69a3f3409f41435420ac784ce536a8723e6dbb06f851bb0a263f2e85'),
        # Conditional reply packing, ten-bit reversal and per-device dispatch at slot +28.
        (0x65714, 0x657d0, '618f5ff4c63ed6805cf384ba0d316352b526c9aecccdf10b163f0b0545fe2a51'),
        (0x72100, 0x72110, '961e7c84f973487b453673a1ad35e2b46ea8a1e4d7fcd375f4a2081f43dad81e'),
        (0x72244, 0x72250, 'f9c3d14a45067b0b9f68ed0e268afb51d4f04998ab1212547138a74425f3c438'),
        (0x71220, 0x71274, '335285b4a9bc810b6cc096f60ab5562d779d06a21f5abc09810e15185c6270da'),
        (0x72310, 0x72780, '7f4dc4edb5f1b9b04b886273b7b977415406e9dfe8c1dff4c28cd9b1d30e381f'),
        (0xd6bd0, 0xd6dc4, 'ee707f5bc833edacc1da41c004baf3a2f1806be3ae4bda99062cbbc6b42ad8e7'),
        # Second owner 32778 queue, current selection, countdown and masked reply fields.
        (0xb8d34, 0xb8dbc, '3952048cfc77cc04706b2fbfcaa58482617dc3822d3f5e06a6aa4dedd979598d'),
        (0xb91b4, 0xb91bc, 'c2f661ad2da2c7f78f9791c00057d1b20c6034c7562b13cfab80794b0ef81adc'),
        (0xba400, 0xba410, '3f1fce430f599e69c8214dba774e4b742e15b5f5bb88c51fb1639800ccd21eea'),
        (0x753d0, 0x75b20, '1f2ef6931ea538211caba313bc628e2b0ef01138c84bce678df38e0b372477ce'),
        (0x7125c, 0x71264, '4364e095d509041e2807dfa640c4d29bf578b79e8abfbf440200a1b90eb4586b'),
        (0x71310, 0x7163c, '3e13b533d41742a07e9eabbf8bb9750d3990cef97def890b5de47ce1a4811e04'),
        (0x6a890, 0x6aa90, 'c0f1a0cb7e8d1e58583dcaa3c65a32f8a96f48c3763302939d31b424f4792cab'),
        # Property mirror, VOOC SOC fallback, cached error and sample conversion.
        (0x1ff878, 0x1ff890, '2918ce85389c39222e047214cb515eeb763244bfda2a0f9e748261958674dcbd'),
        (0x752a0, 0x752d4, '82649151e242b81f8a883a1de8445a4a9a9ecb7e8e991fc9c0c9a6d630208671'),
        (0x2154b0, 0x2157b8, '4f69e1e66ee16b9198d1bff2c2aa81e6f1751798d287a53caac433a435d1787c'),
        (0x20cb40, 0x20cb80, 'f213e31994b9a8c09026138b1e54bb48f258ca60eedc38068114c2a32a334f8a'),
        (0x27170d, 0x27172e, '13b3d54c894398ba53aff0b78e82917e5ce4d95d681f6dfd0f89e51b9742c8c5'),
        (0x2d0bf4, 0x2d0c30, '0b926646e4e7bc282c3bf46cbad0eeb316f831b7a098e258e3b4ef2ce0e114ee'),
        # Owner 32778, opcode 49 setter, default route, cache and split consumer.
        (0xbaf48, 0xbb194, '04afcacb6e3fe4ec126c9aa476dfe9dc48eb2d21dd136be2c3ce6ff08c74f294'),
        (0x200b98, 0x200bbc, '05edfc01da5445d7f83c9466332d835ced603e6a3247e2fc370fdd76e527bd20'),
        (0xcab60, 0xcad70, 'bac33ddc18b78779affd747af8295e3fe6bc8ce9e4b49e7f858c8e1e31cf2d6c'),
        (0xee6b0, 0xee7c4, '0cab870e9acf0fdf51e58c903a40855d2c361d0a6ca917a76516574fc7d33d09'),
        (0xea170, 0xea1ec, '938f7ae902210fea471a04011d37a30da2e344e09067f4d7dc06b5f9f063accc'),
        (0xebbe0, 0xebc5c, '165b9488c886559a20e3f2139c93db595d9b23c58d1baed00b4227659b7184ed'),
        (0x3bb8, 0x3bc4, 'a7e56f07f6a85ab5bc6a89ac73791e00aa26d8d36c7961ef67783ae5679db5cd'),
        (0xc704, 0xc70c, '2c0db181ed14d1dea94efee58ee7b45a78e8f40e159b3d390ba837b34df43728'),
        (0xcad70, 0xcaf80, '54b24abc843a5c6a2ab897ede22f5512f90fd6d0be709c248f6c03995cffed81'),
        (0xeb090, 0xeb13c, 'c3b83eb8d0c1f73b7c228f54c8731785e89ef462a91b573f46eefd48d8a8e3ff'),
        (0xec240, 0xec2ec, 'af2a3a569049adbb02262d0e1abb957f1344f15bf5f07c4f21dcce8a110519b9'),
        (0x1ff540, 0x1ff778, '73bb5f99f51d96af6215f0b52385c5f802ef2bc8ae7ee34053946f2cdef9a948'),
        (0xbbeb0, 0xbbf60, '46e3bcf5e0f784dcf2d79474fd091d325a9d9d49ada783046e56de9b1f35fede'),
        (0x2b030, 0x2b11c, '5cb44a51fda597b5f263e19d444fdf8f310fdd4905e2446a6d8b7b066017f9d8'),
        (0xc178c, 0xc17ac, '02e272287d50c9325d1cc1803413ce7f003d8259575e7e6f5f10d2b2740c98c0'),
        (0x24e9f0, 0x24ea08, 'b34416096f818879d1dfb747077e0c882ad5766710bf98a8d542b15cb38fd5f0'),
        (0x1f04f0, 0x1f05f4, 'e808dff977c8d89c526e6980a9a8f135af5dcb9d46d58d6ad29ab21a51ea4030'),
        (0x1f0700, 0x1f0a48, 'dfa316b935fcec387cf027da4936a0e2680565111f7d4e395d8084a2dd107a0e'),
        (0x1f1798, 0x1f18a4, 'aeb94a9b6929e6685c8fae6a4430c486a653da0134ae2979bd95e9bd1dd85869'),
        (0x1f19e0, 0x1f1b04, '3df7f25da19c99d9a016b68bceaede1ab74972337d1eeee46def841026d26d77'),
        (0x1c5624, 0x1c5650, 'e050cb0c872027405ad2eba21a68444fa2ded2a5df0d50aa826da8fb4f95d21d'),
        (0x83894, 0x838ac, 'f41ade94198b10eaa463e6c7728cf09ffba8ecf36389259139e9fec2cfa0437d'),
        (0x83bf0, 0x83c08, 'd281d0ad43d382b6c8cf517de4ae5c94c797852a7a32b2e24a93b52f6dd3b6f3'),
        (0x1f4990, 0x1f4aa4, '56b8755d090e82a85561efb3857d8f7cb1005bfc45ebbdd923175f0338d5af74'),
        (0x1fa650, 0x1fa6a8, '805a9a6d267ab15409281c6536ca465cc3efa1a105f6edb7eda001a31bba765c'),
        (0x1c7390, 0x1c73c8, 'c6e94c10d6b10d68874dd557138cbd83737046cba606e41d7d01c5f59fe9e8c9'),
        (0x82640, 0x82704, 'e59bc76eb48692fcafd02577eb48e57c0d99555401d403541eda9d9fa543d559'),
        (0x1c5d10, 0x1c5d94, '5e971cebd98c732e93c4704bbf167ff95921888f0ae3b0502c6edfeb2381b2e6'),
        (0x1c5e84, 0x1c5efc, 'f44643a60411ae4e51a22125f8409de518426d3de603a44032240c4249edb6c9'),
        (0xbbe50, 0xbbeb0, 'ddea5137b5f956b06e72981c5cbc4d4b540cfc7a16f71db6e5545884c503ac02'),
        (0xa2000, 0xa20a0, '725413111b3f4f701da308315c5def01d12e849c4b685431c8fda0f67885ea0e'),
        (0x44254, 0x44280, '7e7b14760628c2255177619e4e4b97e11e05793c45e75f5e33f32f799a16b3f9'),
        (0x5d1f4, 0x5d220, '1b848a10c62cd69df4f190265537bc953733b1b20216d8364f428f63ef072272'),
        (0x1f78b8, 0x1f7950, '66c2f5301cd0e00b3ab1122b9b5f8939d12fc3a8afe990ff0ee9320b0dfb8c46'),
        (0x2009d8, 0x200aac, 'd5ce28541e87264b7dfba608ef066e4be12bd9245328ce2d9322efdf980f414e'),
        (0xbbfb4, 0xbc090, 'c0b162ad8ade8f8a41d98e2433d1d55aa5f68088dc4c8d9f1478d77fa88e32d2'),
        (0xbcd38, 0xbcd40, 'f8145671adf79dac77025bde79d2dec317120de2f9ac67218423e57862bbf51e'),
        (0xbd450, 0xbd460, '5f4d193004cf59a183f6d021e8707f6d453a5a82033de0526b798df13e7ade06'),
        (0x1ff7f0, 0x1ff878, '242616fa63b5c69ecb6e58dca77b2ada182721dc6513e0a0b4bfc47994ec365c'),
        (0x200dc8, 0x200de8, 'bf20f061d0b9227a550e99ecf1bb2f37da65555adfb7ddab26ea2bc3b6b65aaa'),
        (0x200f0c, 0x200f3c, 'f006dfe2ded35679474615073be33a92bfe8e1e4d351926e35199563ccd863df'),
        (0x76390, 0x76498, 'c4a46538ff917d8dbdcf86a9ab3e6e83724180eced306af0eb1ee3a8ed6996d9'),
        (0x69f24, 0x69f30, 'dc82bc7407fd7bd2bb29c7cfb66e77e8fbf5e7781f75ca5da48f29e7444b16ee'),
        (0x74d88, 0x751ec, '5b8ca8229e75bc44e2914ba79a153d25df554066341e280e0306214c50241461'),
        (0x751f0, 0x752a0, '4c76cce9e9afe4733bf207979f5693db203dab69358aefe2289161cbe327cdc4'),
        (0xbb06c, 0xbb080, '56c624d28a2ae1d7ee30e705dd3ca429066102903a5a86614fac9e4d3665c65f'),
        (0xbc4d0, 0xbc4fc, '51e844082f37c61e19c9046b9372a9c491038d4fdbf3eb262862e92d0134e324'),
        (0x204200, 0x2042b8, 'c8f67bdebc2b3fe1f8776580cad2bf1abff7efa50409de22b8e3485cfc9298e4'),
        (0x2cccc8, 0x2ccccc, '24bf43235a6c766589b252203aba4fc608d4712851f78a7fa7c100879aa959ee'),
        (0x2d600, 0x2d640, '051e5d8e37efb5293fb116ee1a8de8bfc8a2b09947e2d19d83ac72b973a94950'),
        (0x2b658, 0x2b664, '097a7295c21fa7bce3ecde8d5eb5daf182ed33505dddf98065f9b05378b03446'),
        (0x2b8e8, 0x2b8f8, '730961694c8b5e6400fd80ee3ec6810175078a7a272881106f02a94d91e788f4'),
        (0x2bb68, 0x2bb74, '097a7295c21fa7bce3ecde8d5eb5daf182ed33505dddf98065f9b05378b03446'),
        (0x5fb90, 0x5fbc0, 'e82764738412433e09262bf5295df011f31e2cfe0ff29097ba0c961fb21d8ac3'),
        # DC property 8, platform selection, context reset and opcode 52 reply.
        (0x2b5f8, 0x2b618, '19af898cf9e4e7343b87c0c33501ab3d012964b2d35cb46819b2424664ffa306'),
        (0x2b890, 0x2b8ac, '3c4b406f46420c3712d88c7ec0e29d24dc172e1660b60a97297e3f41c39eb46b'),
        (0x2bb28, 0x2bb44, '43cb688ac3f5d24ab489d73371b6cf2b9304c8f41de09e34a68f8f79f515a958'),
        (0x2d400, 0x2d4f8, 'e4b71a9d3e18097abab09601bc3a7f69489a531a7e5c280d234e7de90a8c8b8d'),
        (0x3039c, 0x30400, 'cc2a4248f8fcc9d15cab164baaf08a766e489200df335a488bbde9aa164d7ce3'),
        (0x53288, 0x532bc, '326dcf4ab8951d67c627bcba79dc505bc961b3fdfd73484232a5df9fde2a728e'),
        (0xaaa90, 0xaaabc, '1de9edd16eb418a972f08094c08cbc83042dbd78cd399da4ee2d87dc0d91f699'),
        (0x49010, 0x4939c, 'cab0eb0de8a03f0c0ac32280179d15e719c9504dfd2b7a436700e78ea60cea26'),
        (0xbaf80, 0xbb06c, '4f9ddf11f78818da945014690c15ce5c443e099b58362c7f916f00c966f5cf8e'),
        (0xbc3bc, 0xbc4cc, 'b544501d10c004a3b9d6546c21b51945e9054e6a9b6e7224b79fb8ce8b5eeb32'),
        (0x204060, 0x2041f8, 'fd0525a37bea9573a5f306e30da914617a2495b9ea698d8d6008ee484538855f'),
        # Wireless transmit state writers to the DC property cache gate at +2684.
        (0x3d420, 0x3d434, 'dff26727c160977148cb1ee58c25b95d60320fbc1667d7fa64305ffef624d3fc'),
        (0x3ed00, 0x3ed40, 'b20d274e40204ecb81cebdd38bd0978a5266bb24d64c28e5fc8e5524f1f6f5b4'),
        (0x43950, 0x439c8, 'b56b8b1dbb5e5cee7a59a4d55aa17e6a95e7bd189e2625d9443358e7a93f09cd'),
        (0x59950, 0x59964, 'a34409b8b03602958743d43875e4d65690e7712666addbc8954fdf0a75665cd9'),
        (0x59f28, 0x5a000, '92f34bed133f3a48fb4d7a550526f47c2935a1ef33f0d340b335b2c6401f6399'),
        # Table boundary operands and USB record address construction.
        (0xc00b0, 0xc0130, 'b8bcc43d8479be9a4913d5ed6cfef71eb467f616406c3e7c3604cce58c991192'),
        (0xdcf00, 0xdcf30, '0cf9126cb18b239e64997564e2b7ef36e6dd0ce0e22019ed45ced99cffd8ebb5'),
        (0xe9adc, 0xe9afc, 'a8fef132bea52d4bbf710c0f4364f7990e256080bab0d18328924b51ff82c04f'),
        # ADC initialization reference, early failures and publication.
        (0x1ab44, 0x1abe0, 'd0d06ad4b72734bb929d28028b1b9db304de13dd6b6664544e33242a26d8efaa'),
        (0x1ade8, 0x1ae24, '3b2252dc48203bba6306057f50375eee817d71e2c9db60f5acbedb5ca7e4c90f'),
        (0x1af3c, 0x1b06c, '3298388f7b7277b6476a83d61937afb51f46b62ae714b11b1a1bcd343a80b216'),
        # First attach, rollback, last-device removal and recursive lock paths.
        (0xb610, 0xb69c, '3f1936e608c47e0c52fda2282fa4396a5bf16009cd59494c900030c80b32700d'),
        (0xb83c, 0xb8f4, 'c54fc21da3dec3df9699bf50b0830d7974282c2c110302b9819a705aaa64ef60'),
        (0xb924, 0xb9f8, '331ef801f95afcbcc751cc6b0650f133a92fc7212da6c4a9162e6bf70ae801d2'),
        (0xbaa0, 0xbad4, 'a8bb58d463956175506aadf38e36385bd724f76aa19917cbbde9a0d3935ee778'),
        (0x3878, 0x38d0, 'efb582ad71a419c68d565f1178e57941a1e218141fc227d31fbdc2a8899fbc33'),
        (0x47e0, 0x47e8, '93cf05ed0e5bb2e9b25799fcc2ea7aca41f1bf6cc034d60c2f2a9ecbe4b551a0'),
        (0x2d20, 0x2d90, '10d87a8660832512c7f41565693a7d91936d5ffcbd80f9bc0bc138c55e6b59a6'),
        (0x2e20, 0x2e70, '04de744fe787a3ec82a0402d3d88076e161a57ec053181a4ec6237984f9e2cb6'),
        # USB teardown and configuration context defaults.
        (0xe9dd0, 0xe9ee4, '664e5b23fa4ce82a7dcd6a63afbbdd0b42b822a8701ac2bf02f8b63a567be83b'),
        (0x2eae0, 0x2eb2c, '42e4a46cf6c263d179347bb9e3e61d7a6a739aab18057b4f77fb8c08b6229e72'),
        (0x2fcf0, 0x3039c, 'fc7263b8763e68a47728654f1add00acf1895081db0a53050c53d218fecb1856'),
        (0x52a30, 0x52a50, '0bb0d974b84c35a672b3314933c45d6120f819fbd85b4549e7c7b2888d919253'),
        (0x52ed0, 0x53288, '239b2cad230e59cd91d132fee2450d06989d73e5ab7ea9836fba307aa0808773'),
        # ADC dispatch, event cleanup, synchronization child and NPA rollback.
        (0x1a3e8, 0x1a47c, '78b60acfcd1ec6ccc10a8d24493011863f42a19abddd19da6a3960a824361aaa'),
        (0x1ab30, 0x1ab44, '5fdc75797a537ae41b5701eb6a656bb1df9206494c8f9339b930bc8123c3abb7'),
        (0x1a4fc, 0x1a550, '583cb1aa722b1d18892ccc1db0cb85dded36325c371893f6301c9edc719a3d0d'),
        (0x17ee10, 0x17eeb0, 'aa486cd6e3a50cf693dde7ee249bc4d67ba72c6553f621c95d7d846beabedf21'),
        (0xc70c, 0xc860, '8245133cf387f588832075d95e79798867b45a10897bf40995afbd920e60f9a9'),
        (0xee38, 0xee40, 'ce88cedecaff437b4b8cefa7e751a62b576f1ffe2497d855b639b418a6434f26'),
        (0x80f0, 0x8130, 'b985744b6935ea83c2043b4f9b90517f574896ccf372d4743f0ebdb2db28fb77'),
        (0x103c8, 0x10410, '471aeb02b09e054c3f5418bb6729d5964f9d8291646ec7efdefba6cb4c7d89ef'),
        (0x18d780, 0x18d804, 'd5c92a08d9662327d18fd21b9ad8f2438b5e204d5e0efbbd98b2baca1a801608'),
        (0x190374, 0x1904c4, 'bb70e003450d69ab2fac60d66240baeb715818bff9de74f15d9744d24602e764'),
        (0x1f130, 0x1f1d4, 'ffbbb5b1ec55717a0b2d4e701021a5cdf5a66370542704919278280ef40d4d06'),
        # Thread cleanup and IRQ wrapper dispatch.
        (0x3080, 0x30d0, '1b31bc5543770fffd0e5432eae140152f7aa9bbfed3fa0522a75cc6b46891114'),
        (0x48ec, 0x4970, '676fec15c3277a54b928f8e532ea444673184c8d1fb585b77a6befed06b8b134'),
        (0x8df8, 0x8e10, 'da9b519f6d919a251bb8a82ecaffc565e4ac661e174553b7651fc8edfad31525'),
        (0xc938, 0xc944, '194af7d046e4e071765bb18eaffda6a4cb169c6260daf3937a4bef0f403ab81b'),
        (0x10358, 0x10394, '14ca9605572fe9c73dfd9e0dadefb591a4edf2b9372c88c511e3a42916467b3c'),
        # Runtime PMIC records, revision selection and DCDC slot +76.
        (0x293490, 0x293588, '35d3f1925d647d5d859bdb774779a73d335e2676ceb61e90949f8fc3f2f52fd7'),
        (0xc0fa0, 0xc1000, '916be2700614b7608c67b76b8ca1f1a3acf0463f7629097b41c3bf51c585ae16'),
        (0xc1108, 0xc1248, '8c036d1319db8c76aa69486e641cb89bf090be8ce9fcce623f0f0ba3b0c420f4'),
        (0xc13a8, 0xc13fc, '5261728ec4310b508a7be23b38214aae1c214f64ee75724b1d61553ad6d524b9'),
        (0xc178c, 0xc17ac, '02e272287d50c9325d1cc1803413ce7f003d8259575e7e6f5f10d2b2740c98c0'),
        (0xc0460, 0xc0568, '4d24b5f2c80c47be22b3dd949c487ee380d76ef35fca46d24731f8d49744fa27'),
        (0x4a6e0, 0x4a988, '043d4bf512a0f0a38ce08155242888d523431cd44d40da60e05f826f16343348'),
        (0xc2f20, 0xc305c, '463ada0a5a034198f72578360c66f466a4cb154c68f7a30b6e1269a95775099f'),
        # Device 7 configuration consumers and eight-register dump.
        (0x4931c, 0x49360, 'f0b967a0d3569ab9cb56de03caece477a07ba33e482c406e011f838463b4bc2e'),
        (0x6017c, 0x601c0, '3fd3d35f5988aadf1a548b59e0e0c95d8a27ecdac3a1c156e28733770b73e2b9'),
        (0xc9818, 0xc98e8, 'a0f71642f431a9c4ca3b7e391f94021d88ba8c343df90cd5e5a3579d88c4f66b'),
        (0x19dbc0, 0x19dcd8, 'b7deb430ddac6093431d067c18004198ddae71cb706d45ec46ebc73f8804b20a'),
        # ADC exit and IRQ registration helpers.
        (0x8510, 0x8534, 'ac3b3811ada648a3c15b9565d8f943aeb75292cf6812ae942838d941d95f2bf4'),
        (0x8c70, 0x8ce0, 'dcd6bab560b8bd04ffda8264d059ca68b66d2eceb10a139d424afcb20c15bb05'),
        (0xed60, 0xedbc, '85f642f9df212297c83676217f7b406143a84d46ae80ee18d364aa641ff3d57b'),
        (0xfa14, 0xfa2c, '65ed3a7859324e214bd2120c36c8f884b499b7d834c81ad8050c48ff4b0ef954'),
        (0xfd88, 0xfda8, '4e3a68f5ebb4bcdbab1ba47f1a065f58530e66627ed70526030bc1dc47b378bc'),
        (0x2116c, 0x21294, 'dc278081d1eed2c1916e52fbec527c36d1b4bac54f15054563cc97e772a21504'),
        (0x21530, 0x215d0, 'bce928fe7c7adfefa4d5cb049818a2bfbbe504f1f7b5d9163b3f42a15d4dc7ca'),
        (0x239a1c, 0x239a34, '642fd8eda11908f035d7706f249c55316f472d6e83d8dcb194f717521f701cdc'),
        (0x239ca0, 0x239e18, '1955936551f93f7319702e5261156e19c6064c516512d3dc3045e38bf16f2a9c'),
        (0x20a20, 0x20a40, '3c5e06f2369daf9cdbe6f9e1bd06cf078bdf8ce1a4e69fc4b58b83537c40c4a5'),
        # USB current setting candidates, scan errors and direct dumps.
        (0xdca1c, 0xdca60, '9c6ff1e7080a6ebe64011d54eac4ad3b12757756ad75f0dba1c29df92166804f'),
        (0xe9ba8, 0xe9dc4, 'b86854045250b46cbd986d11eb2ec177272ff91450c3f794df46c750bd4e929f'),
        (0x214a8, 0x214c0, 'd3d5d647efcf5e6db000022df6d900a303a853b40b53ad8c3b0069c7a7b3a62e'),
        (0xe5eb0, 0xe5fa8, 'fea1e385c0fee2ee12660d0f2aa8e1765abf8a1be6cde43ad1eee8c71354b753'),
        (0xe7750, 0xe7848, 'be0838877d068eb54e05dadfee2aa4064fee923bc7487b3d2ebf3368027d49a2'),
        (0x294bd0, 0x294cb8, '4be5e72ba3956206b01fd4830bcc5d21b33dc4bc6f93d61e4ed0f2cc9d0b0143'),
        (0xdc80c, 0xdc8a0, '7df08ffd9a865ac020813e3ee26162be2191513e8888649d758325ac65f33dba'),
        (0x44190, 0x44218, 'fdeb7d751459c2378d018cef0d85cb4d7dde316718c8eb6850465b6622491848'),
        (0x5d130, 0x5d1b8, '4885ca2777bab801096b952903552620e3f859bce733f8d74f1e205fd00fd324'),
        # Worker queue, callback return and separate stop path.
        (0x17f080, 0x17f468, 'ed08b18af74ae972bba5828ba9db3c58380b05161c5878a571ede1ab7b6a04a8'),
        (0x17f524, 0x17f670, '4cfe1649e727b13dfe076f31a2c56eaaf15d1e9447b160ea049585479b18d40d'),
        (0x8d98, 0x8db8, '38db3d5797721d90f19015edbd310c24ab9c72872f2aaab3cf14d4225f684f9b'),
        (0x8df8, 0x8e10, 'da9b519f6d919a251bb8a82ecaffc565e4ac661e174553b7651fc8edfad31525'),
        (0x1b268, 0x1b280, 'fb695ed664bee63e6da6eb3142ed76a6525f0fa29e196ebaa5064ad3210684d4'),
        # QBG selectors, dispatch and status consumers.
        (0xee140, 0xee6b0, '7aaedd9adeff5fb62b722184b8102e9a2f3fab8286c07c7787b96f385be2210f'),
        (0x294ea4, 0x294f8c, '32361f906c3dd239cedf675d1f749d9f146f7a9757d0df0d31dbd4663c29229a'),
        (0xfc2a0, 0xfc600, 'cd4d9227d34f990788922b9b9f8e46f903cb8a6730edc48041425577d5ded4d8'),
        (0xca7c0, 0xca9c8, 'dfe4fa0d3a94ff65d565d1c49e5fdbe098b55128fbd7e2fb41fc1b6cb42885f2'),
        (0xa2b30, 0xa2bb0, '0124f9d125e2937bc747f53c990d3c66a30472e3d57036818130d4fe50442394'),
        (0x39978, 0x39994, '49e4665e2f75825b38a74c2d9220ce3f553b48c18e16639c34677a7495e7362d'),
        (0x50cb8, 0x50cd0, '88b1492a54f2031a60a7622cf96e7e801b5c443768de9df9c01b2e0750659434'),
        (0x1ffd98, 0x1ffdb4, 'bb3977d7eeabd96b7e25103c38e96e396d87ce27410029246450084ef08e7e49'),
        # ChargerThread creation, signal consumption and state 6 entry.
        (0x1d25d8, 0x1d2624, '58bbe696a02869be41720c7a1b74825104f062cb663a65703791f0184ead2bef'),
        (0x1d27c0, 0x1d28c0, 'e84b0195297c7214667652faf651d89256a282bf307a876b2c86b07182d813ec'),
        (0xaabd0, 0xaad60, 'b84804af61ced5a08310299a1a0f1bc233e8f73a86b7c6cd9d110652e28cf061'),
        (0xaadf0, 0xaae00, '225755efd3d57f83dd2fc5db75a4039526d1bd2e6d0e7f8eb94480e69214a30f'),
        (0xa75e0, 0xa76e0, '9a15c3979cdd4275361b8c98fe1221ba1185f41c133504b6bac6983a380fd985'),
        (0x3634, 0x364c, '45c17dd3f51cfef0768e7dacc54266400afd6bccdbf84c1fcb8b55e68c6e8749'),
        (0x1b1bd4, 0x1b1cf0, '21d91440b63fff3e0bff1f6e67926bcce1e70157448a642163436e1d523f67ce'),
        (0x1c2100, 0x1c2168, '0d28c1d9cfee1a522319293d90dfb36f2d99b28fffb136309dd2e961ed50952e'),
        (0x1b2090, 0x1b2184, '746890d9f0bde00be93db6febfbff26c4e5704523bbcbe9ed3efe4ef45e8ba90'),
        # SPMI unregister error exits and tail-call frame restore.
        (0x21ba0, 0x21bd8, '1ef8a364acdb94141d871f5116016214fe07472968abf4331a12755038783422'),
        (0x4870, 0x4880, 'a3e56a02299a959d327875c29db3206c652bbdc339942db7b069bd454dedfad6'),
        # Node 9 gate, reset, forced dispatch and enable changes.
        (0x1b1be8, 0x1b1bf4, 'e8d77993da9ee2712af504e9953f5a2ac7d98beee497317eda37863692e996dc'),
        (0x1b1fa8, 0x1b1fb4, '0fe6dc11905c95a3f8e3928fa8a000988de89c38d4bba47d0db00c9bc5840fc4'),
        (0x1b2184, 0x1b2290, '4f208e568cf0a285b918737c11aefe368e4e9b17388b5a8d510486bc9b081f4b'),
        (0x1b38b0, 0x1b39e8, 'c9d17d47b3d7b38178b5d651e64420468dce55c9d27107d71037654d9dd5170c'),
        (0x1c1970, 0x1c1a0c, 'c817225ebdb8815aaec693e65bfd08b6e5a53e0c1c99e5e821e224c55fa4c484'),
        (0x1c1cb0, 0x1c1d7c, '4ec95a8ea6d5cb1c999050326a50eae7599e57f49f5b031f1a073dcded1c4a04'),
        (0x1c1e10, 0x1c1f38, '886de1d25b5b28f85eb8186785e3a5afe5c0e39f58a27025ddf5b72ce3ef6e7f'),
        # Direct QBG scale callers initialize their own output byte before the read.
        (0xec550, 0xec668, '3504f50c29ee65d48685b41c2c32385039a2fb86770ff16ef979c298b0b6d5fe'),
        (0xece10, 0xecf1c, 'deaef731242559cd01804661d2cc7dbc55fd598bea7b5aa9ec8dd6dfd27cb2dd'),
        (0xf9230, 0xf935c, '78a33b29f4fe92a6a8d3173ac5ebab5f46adaa07dc01a48f1fed2533825fc20f'),
        (0xfa8c4, 0xfae88, '3853467fd455b40bd0fd774ead6a99ccc3f7fea60c32a44e4eb213ba4e289239'),
        (0xfb700, 0xfb814, '3bafb24b4c7603569dbc45306ba84fcdfe267e4ddd45bed4b3cb52805f4b783c'),
        # ADC lock creation, storage and destruction.
        (0xbb08, 0xbb38, '3a73d480c98a310881209921bbb2a1552f0fc2152493ba44ea2d5e4f064f91bf'),
        (0xc70c, 0xc860, '8245133cf387f588832075d95e79798867b45a10897bf40995afbd920e60f9a9'),
        (0xee38, 0xee40, 'ce88cedecaff437b4b8cefa7e751a62b576f1ffe2497d855b639b418a6434f26'),
        (0x80f0, 0x8130, 'b985744b6935ea83c2043b4f9b90517f574896ccf372d4743f0ebdb2db28fb77'),
        (0x1ac34, 0x1ac88, 'b775d699f5f35b9cceb9557a79ac6d72cf25dad7746b77f34889cdded38c8a98'),
        # SPMI registration, channel enable and interrupt scan.
        (0x2133c, 0x21438, '28a43f3e6d0fd7013869eba319d2b4a9ca3f356c9a396720a1a0dfea33cc7d03'),
        (0x21510, 0x21530, '6df427d79cae058f14b37b4f1a38926e71b5f3bb36993cf100253c4828e2c595'),
        (0x218d4, 0x21ba0, '76f72dc11499dd79b9778c29b6fe8149cf1d314a28f08133d43f03f7b29b5644'),
        (0x224c8, 0x225f8, '97d3c96def2e28357933efed79e04717c085023f58535e3b5e1a22cffbe8509d'),
        # QRD method 236 writes bit 3 before delegating to the shared mode routine.
        (0x1f4110, 0x1f43d8, '236de13d8f097c6f0002e1ac9cf69040a27ab446ca04e54ebf1432fdf5998171'),
        # Locked detach and physical ADC methods.
        (0xb780, 0xb83c, 'b457a09bc3f8e38f6bb51f20acac18eca70257c85c95d5e7b951943016a5140f'),
        (0x1a700, 0x1a810, 'd7e6a742b357c9870955214e478b855008cae81f176bb6d6c76169e3c171b474'),
        (0x1c910, 0x1c91c, '9c2cd4c5ec6b2ca945a011bb04b1d1f254a8cfeb747881219add3d2c7c09e6b7'),
        # SPMI initialization, channel chains and secondary mapping.
        (0x21438, 0x21510, '635e4245c9ff9fee41bf0d5f7b9c9bf6df3cbb7273c317ab5f2ced5a0638a0a4'),
        (0x21cbc, 0x22008, '9d08f1a8bc665aef2f1d2e82e2783354a65816f8350290786f2cf1f1554cb18e'),
        (0x225f8, 0x225fc, '98b077c097e48d9e4c4a052de0d1cde3a3f9228b5bbb437301dc9e0702a1a6a2'),
        # Role 2 lookup, null branches and optional method 308.
        (0x4ada0, 0x4aeb0, 'e847fd8de3e79ca35eab528a3f30246febc53251c1af9d7154bfbffca3b80835'),
        (0x4b720, 0x4b804, 'd4eae8e1eccce9a805dcf6108d26fce61c90d8732ffe21c51bb6874ec728f979'),
        (0x4bd20, 0x4c1b8, 'b125c0a1c5d45b7ddb6823b7f4300cce830b0fd15d584ba5903494777851fb3a'),
        (0x1fabb0, 0x1fac20, 'ef3babf83d1b565eb4d3ecdaad8d4bfbd35be0ec81f713d780e91bfb8212a095'),
        # Platform codes and context byte 24 select SMB setup.
        (0x836b0, 0x837b0, '0d963e2e40f1cb9a55c5e5138aabf0a59b0ef9b34eff24dbd9b54b8f51a97843'),
        # Fetch platform and parameter objects.
        (0x83b90, 0x83bc8, '2004b9b427cec3e9dc07472decec30d3468da0eb995ca5aef1a94898698b0ff0'),
        # Parameter byte 50 selects SMB150x or the earlier constructor.
        (0x83d10, 0x83ea4, '09d73f4fc10e70f569f322502e258a9fe1b56458a8fbd82f750d058dfbaf8ece'),
        # Second earlier constructor call.
        (0x83fc0, 0x83fe4, '7b6486948d81f25397f327f4eb8f4797252d6c4a08f87666ef0d002f6ece2911'),
        # Pair check and third earlier constructor call.
        (0x840f0, 0x84180, '8fe7825c2a37e57be6887902a4b5b3c3d9843801683f57415c65f02cc10d0b71'),
        # Earlier path bypasses SMB150x.
        (0x84278, 0x84288, '975e4b1b10cf39da7a69cb214361764bdaaa96cf624108fe863180b3bd81bfd6'),
        # Query master readiness before callback registration.
        (0x84570, 0x845ac, '0eb461148d8b08b70e49c2dff98c84c25ed9a77d67112d561975e770460109cb'),
        # Readiness dispatch through slot 172.
        (0x1f9f90, 0x1f9fe8, '9ca88c042cde065879559f4b522e05a31de67bbbd0e163ffdcee165ff1791c4b'),
        # Publish SMB readiness before final configuration.
        (0x1fbb6c, 0x1fbcf4, '9f18803722a3d008f1e488bfa83957267a5ef0703eed5d9581e20f27cfa1e692'),
        # Read object byte 22.
        (0x1fce70, 0x1fceb4, '5937dac2e5e6cfc46d7a231542be9fc1d839e075a22c96a2c274464c30109540'),
        # Auxiliary query passes selector zero.
        (0x1fc0d0, 0x1fc148, '56797fad7414ce712b76daf3e9bee948ee4c790a3dbf052b3c66f325183926c3'),
        # Auxiliary path branches on 0x3010 bit one and can write registers.
        (0x250fe0, 0x2513a4, 'b0de21d92a43a6d55c582fa6b5e07600fd7b4fb8dc6723d0ae8932681195b93c'),
        # Masked write to 0x3034 uses bit six.
        (0x1fd5d0, 0x1fd634, '2876e875e5b1fde9999520ae214491d945a970672fd92bbf3e41fb9688ee541a'),
        # Update through USB slot 92.
        (0x1ed860, 0x1ed8cc, '9c625847adf11161a44d9268af2ef25471cd6f6cbd43e031ba7ec270a7086ac2'),
        # Setter shares the 0x2962 descriptor.
        (0x1f6fe0, 0x1f7004, '1b66177e01fa3770188bb29d81b051a79675c52ca2cc78438693b5d251718da2'),
        # Encode through descriptor slot 16 before forwarding write status.
        (0x1ed130, 0x1ed278, '2b276ad8081b047193b804342a7e499569d469aa9df4e801b5b7c7d7aa0d2eee'),
        # Clamp and quantize across the three AICL ranges.
        (0x1f8fc0, 0x1f915c, '332acd484cd3f5d45881a15333ce5c0f7bcbaf0e2868e5ef018e68c2db16909b'),
        # Selectors 16 and 32 request voltage minus 600.
        (0x1d8434, 0x1d8514, 'cbb1312bfa5c485d78d2cafa13eb17ee6dddc0e2ebbdd198bf8543e9ed0c351e'),
        # Second update path with the same selectors.
        (0x1d9984, 0x1d9a64, 'b3469f9ad7300f2029643f53e6d9e52e1f9823be67f97278ae91f65971cdd1f9'),
        # Fixed 4100 request.
        (0x19ec84, 0x19ec94, '49d27c8fb877518b9a755dc1dcd0515eed25900b18f0cddf966f3ba2753d91a6'),
        # Fixed 4100 request.
        (0x1a1a1c, 0x1a1a30, 'c25e2ad9770402c98f7599caae8e255fca239a6a0de40976525fcb8904f343ba'),
        # Fixed 4100 request.
        (0x1b1f6c, 0x1b1f80, 'f48048dab2e2a1223fb3cb1aab7397b42ddd6684ae1486ca276c7e701727deb9'),
        # Existing gauge object suppresses another allocation.
        (0x20ef80, 0x20f154, '02c0a865490e08054188c2a30912823d18983fee9c32192e14776a1a227eb2a4'),
        # Failure returns zero before setting readiness.
        (0x20f250, 0x20f33c, '8ab6fdd138e09bb5579226fff8c1464b83dc4dfe87ca882a5d33a5323843c28a'),
        # Not-ready exit precedes object cleanup and readiness clear.
        (0x212da0, 0x212fa0, '8438be9cba4b586b4c3d7bfaaa1cd813cec8dad282e3b867a7644b6555a5b2f9'),
        # Convert event index one into bit mask two.
        (0x1cb1e0, 0x1cb238, '31abdb18b3b11ee4e08518aa5860b3616516b0dd5dcac8f2321dd419cdfb7279'),
        # Fault byte at 0x2910, UV writes and collapse threshold dispatch.
        (0x1d9150, 0x1d94cc, 'c7d5a932f8bcc89a221718d3ee7a26b5936c62e1865710ebc015468587c274da'),
        # Second fault handler checks the same masks.
        (0x1da890, 0x1dac0c, 'aaffbd7e25e9524c75e35a5bd684ae77e613c0965a75eb32c981ef54a0d78096'),
        # Read dispatch includes an I2C branch.
        (0x1ebfe0, 0x1ec0f8, '028a0ac2480911c91d25d17ddd96e14de4673413e9bed97e8af00ad4da511aa7'),
        # Write dispatch includes an I2C branch.
        (0x1ec490, 0x1ec5a8, '50f0d454a0c03f018ce2fecdabae0097c483c501d2b48db0002016c90e3bfa71'),
        # Threshold helper forwards through slot 96.
        (0x1ed8d0, 0x1ed938, '8b7f2cc4968f7e00cdfc10b2dd577c1b4fe364d605099edabe69bb6dbccb8adc'),
        # QBG USB fault handler sets collapse then signals the common helper.
        (0x52880, 0x52954, '288502bb7ae68ec1834ee6008c7f302caf9b74671be79774d7c792327b1ffe11'),
        # External gauge collapse handler uses the same setter.
        (0x80bb0, 0x80c84, '75af36cbbd2786285c84f2f522902d5a6e6db6694f871a88bc067d53b4bf2f3f'),
        # USB property clears before the ICL operation, except for -1 and zero.
        (0x201b78, 0x201bd0, '53aec4023b1e6f4518159d55dbbf3ed1ba2eaa6829a0b71fad3d46da78cab8b7'),
        # PD setter caps the unsigned argument and clears before the ICL operation.
        (0x205660, 0x2056e4, '8cb2e22267de2213416627d1d4a19d7919c436dfb15eab31d6ba4a9742ea027f'),
        # Second preliminary read gates identification and returns its failure.
        (0x20da40, 0x20db84, '26cabed59d1f0a1144f668c463732124c3f1361820e975c6eb458dcd8feab372'),
        # Retry exhaustion continues with the current word.
        (0x20dcd0, 0x20ddd4, 'e4dec360eb3f07c31d98fe54633566d576603292334c117105a0b69c1583623e'),
        # Return the saved preliminary read status.
        (0x20e1d4, 0x20e1e8, 'f25a04887fa15e891e4a5e204f8dc7bf29797c2e8639fe18be281e07b8c1b739'),
        # Caller accumulates status before common initialization.
        (0x20f1f0, 0x20f250, '221163ff0c55c1abf1a5d336e94ce0d3244c1ebfab0d27526f3a3d4aa8f2d7ac'),
        # Caller returns the accumulated status.
        (0x20f780, 0x20f794, '9d3251165197a2779771ef9cf9c7588ba9921f4feb643239ac79f6a9fc32a6f1'),
        # Gauge word zero, accepted IDs and retry threshold.
        (0x20db84, 0x20dcd0, "641eb09a76dcfb29ffe2d86c26cad5f567d2978e522b75d4f69b07e6d242f025"),
        # Re-read word zero into the same slot and copy to object +36.
        (0x20ddd4, 0x20de44, "20069baef63b427645f94dd3ef3f83dde9ba3954ef0bacb8a4035fa45c139537"),
        # Unsupported USB models return 513, successful rows mark initialized.
        (0xe9cf4, 0xe9dcc, "7b009750dd0135504ef2d7e0ed75ebe069bbb8d48a8efe5106e39db8874e5990"),
        # ID 0x421 selects type one.
        (0x20de44, 0x20df04, "c9b849a0dfa7fdbc1b5aff573f1f331b6e580c44a3dc606cdcaa1c3d80788c91"),
        # Pass the PMIC array to hardware detection.
        (0xc1120, 0xc1130, "0a85e26d49d6967dbac4262957dcb748794c06ecad5aec26ad4feb6354025215"),
        # Dispatch populated entries by device index.
        (0xc1508, 0xc1558, "1742ccc4c2bc1cac20f27108fe922b8bf301ebaee25de163aadedd8fe4a62090"),
        # Load the peripheral table base.
        (0xdbcb0, 0xdbcd8, "7e4829f2ba5ffd28487a675cfac1c5690c6042e76ba518dc1a25de2f20e84301"),
        # Test descriptor model against each 24-byte entry.
        (0xdbe00, 0xdbe60, "af0e6b8e67f02ee08551f6c7acd721c2d17231bd68529a510a82ca6b4d581be3"),
        # Call the initializer with index and descriptor.
        (0xdbf74, 0xdbf94, "63a1bce43dc0657b896b9d19f40c64fb4755483949289556ff4e3f1683fb87df"),
        # Match model in eleven bytes.
        (0xdc240, 0xdc2e0, "2f8df4817f181b068665f85feac2aeb853ee6191f4d14a1ef7aa7cc4cd19ad88"),
        # Advance by slave count or one.
        (0xdc408, 0xdc4b8, "1ac01153aa8eb0c81239448746e647cdbfac92896ed6026f67ea4650cb9a15cd"),
        # Request seven PMIC identification bytes at 0x100.
        (0xdc7d4, 0xdc80c, "84020ca20f80af99758a492e560defcdced52594fb6d93a02af87646b6cb3d65"),
        # Decode model and fill up to two slave IDs from the scan index.
        (0xdc8a0, 0xdcb10, "7678c65ea915b6ce2dbd51411137723ad5d9528693945409046d370e75379829"),
        # Project IDs 22825 and 22877 share one branch.
        (0x206304, 0x2063d8, "df019217467345cdcd37461c1ded7d788cbe1dda0fe632747a6a8e05ac684500"),
        # Shared project helper call.
        (0x2069fc, 0x206a08, "aafd1a9629e87939a0504352ff744b0acffa811a957d697a100a61cc4c9791fb"),
        # Project flags and three-entry configuration pointer.
        (0x2082d0, 0x208320, "67a84ddefbbfa52e04da36c9e7dc2fcbfae4d07f3f85af75107e048b15147039"),
        # Dispatch gauge type, then apply the signed ID overrides.
        (0x20df04, 0x20e090, "6aed62feeb70f2b2cb377b841fe024d062e141ba04ba84ae82477e91f138cc21"),
        # Types 0/3/4 use 0x14 at +52, others start with 0x10.
        (0x20e1f0, 0x20e4d8, "fe07ed288f6c3d38307006773fc0ec9c2083b7d1ab6ef48d170a2bfd0be8d355"),
        # Index SDAM slots by device number, stride eight.
        (0xff2c0, 0xff3b4, "e2a84277e9b9041a99f4483a963e3909bad756467b4bdad7d310ad1fd4685788"),
        # Copy descriptor byte six into slot byte one before write and read.
        (0xff594, 0xff628, "955d49030333806bdd3fb587081dcb01eb5f8e457aa6ff9ee54e55ca71f321ba"),
        # ICL configuration request for device seven.
        (0x47860, 0x478a8, "c243b1e781c72e8a048e5e35fe86ce8e11a6e928d563567fdeab8ab561505203"),
        # GetUsbICLCfg indirect reader at +88.
        (0xc96e0, 0xc9818, "196eb54ff8b873dce474103b8a22516c5ad7e590cf3a5b71eaaf967e717dc223"),
        # USB operation table selection and address bytes.
        (0xe9ae0, 0xe9cf4, "28067c176631092ed5500a1d25bdb139792d0ff8207cd8df33b266bf4321ab99"),
        # Read 0x1370 with mask 127 and multiply by 50 on success.
        (0xe6b50, 0xe6c00, "dbc5a9c6fe91ee705869ac77df8ae305036ac3bba5c6aa3c5c4e5e25d3c41868"),
        # Read 0x2952 with mask 255 and multiply by 50 on success.
        (0xe86f0, 0xe87a0, "02ca6ecf79087f5524c290d75885b4027ab8eafd80f895e58c15ed83b9dadb5b"),
        # USB property uses the collapse getter.
        (0x4800c, 0x48034, "4d12abf0b479746d04fc011f84b1898162d0a3b7267e6e1287e74922e610ed3e"),
        # Setter and getter share a cached collapse byte.
        (0x7f3e8, 0x7f554, "96c333b30e86fa4aae41543c263f5542773036059d43f9e72e1cd1c4acdd330f"),
        # Response owner, type and copied request opcode.
        (0xbb1f4, 0xbb224, '907a14025e026887269dc0231d76433b82f2d35e1bbe6de3e74c5107efe860d6'),
        # Initialize per-device SDAM record at stride eight.
        (0xff3a4, 0xff3b4, '83513c409d48af87689e35cd80631532b3d69dc78a64f03c29eb673c215e5f03'),
        # Select operations from the PMIC model byte.
        (0xff470, 0xff4d8, '56004fd0908af175933c6539d9a2570c375f206a1051af3419ede29d175157a5'),
        # Read argument 0x86bf with mask 255. Map codes 1/2/other to 20/25/10.
        (0xff1c0, 0xff2b8, 'c4bfeac334b24b0d6230755509c2680b4a43e855286fbb4722ddf1fd13ce6b9a'),
        # Two-byte gauge reader and reset guard.
        (0x20ca50, 0x20cb0c, '2f916fca4e243aacd52e5838a6759f0aec0743819fb0010dfafd2657432009da'),
        # Opcode 0x10003 routes payload +12 and requested length to the BCC packer.
        (0xbb278, 0xbb2b4, 'bb6d8f1dd1a7b8319deeb128566860c7e33c8786b38cd2715a34566d9c597e49'),
        # Status selects requested length or zero at +524 before the 528-byte send.
        (0xbb310, 0xbb370, '1a2f785868d897ce66ae4e4df26ba6a600b6fd6dda20211f78b11b9b975f440a'),
        # Zero the local current, test configuration byte zero and accumulate gauge status.
        (0x205080, 0x205198, 'f6eede0bea4fbf8477b105af9115eeffc6602378877ebe42a1b4fcd8ce924f0e'),
        # Negate the current into payload +32.
        (0x2052e0, 0x2052f0, '104796551d67dbdf7f649cea79c5810e9a6f40eb52d6bb5ea95331af3f544c78'),
        # A separate gauge classifier populates +68.
        (0x205340, 0x20534c, '2971cb42dfe55ee6c924da3cd6862fab82266abb8fe1a6eb2e07563e76204dad'),
        # Return accumulated signed halfword status.
        (0x205444, 0x20544c, '478734d33876ca282679b41cdafd16ebb2a2e4b65bead4b462844ee026a03941'),
        # Cached project record or 100-byte request with item 135.
        (0x205a30, 0x205b70, '8212fef396560af3b837189bbb40985f827744d10668854c687f6e6ed56c44d4'),
        # Read project byte 75, with a separate missing-record branch.
        (0x205f60, 0x2060e0, '8f2ee9c0672b91d4f4adc4d09a5c2dca02e1d8b81b9b5c70706d42c1642b1ff0'),
        # Project initializer saves type and defaults the gauge gate to one.
        (0x2060f0, 0x206144, '7fafcca988753cb87c11f9140398bea571a5affec36647c1af89d6d58f559047'),
        # Type 2 selects a different configuration in this project branch.
        (0x20763c, 0x2076c0, '63cb752f800d7c06fe75053a8fa06d097236f7c79959fd1a97c38b50d41dfd80'),
        # Runtime classifier checks fields 186 then 185.
        (0x2132a0, 0x213328, '4a953ec9553312dae2e6fd9d1ee83deb36521d808f9789a7e623aa95d53947d2'),
        # Read selected register, scale signed sample or saved value by 1000, return status.
        (0x214880, 0x214ad8, 'e5d99302858f0f705d94cdab1244085e41205c6cd7d382c9d7f92d6e6ab443d6'),
        # QBG init requests device zero and checks status.
        (0x969f0, 0x96a20, 'e1dd5fe048d8b90d1c5779b1df37eaf3956798b95f7c0ac7798b7a64ba169db1'),
        # Scale byte participates in IBAT calculation and comparison with 10.
        (0x96b30, 0x96b68, '69473827bdcfe608d50449f3edd5f2b121d5ab72f23bed2c7b9306f356c91c8f'),
        # Device and pointer checks precede the indirect SDAM reader at +68.
        (0xd4b50, 0xd4ca4, '15c383ddd6e8402063b1e2c7df78a26cb352e601485e7bca59b88c35214ad3b2'),
        # Register 133 low seven bits times 50.
        (0x15eab4, 0x15ead8, 'f6d9c76816e4519b246b131d805608cf5260cdd1e034f358dfa6b5505caab222'),
        # Propagate OTG setter status.
        (0x15eb88, 0x15ebac, 'c3d7a79056b20127729f51938491ec93fe7ab31ff308d35d226e56abef8cba93'),
        # OTG helper calls the DCDC setter and examines status.
        (0x1697ec, 0x169818, '052d616b019752236cc8e54fb4c4cbbbd095ddd0be2da0dc72f90c1c81137ad5'),
        # Indirect DCDC operation at +80.
        (0xc321c, 0xc325c, 'd00169360ca756978738b6ab46088a9a3b7d5a4d168e575bfaa5d9fc731ba1a1'),
    ):
        require(hashlib.sha256(segment[start:end]).hexdigest() == expected, f'ADSP flow {start:x}')
    # All offsets relative to this pinned segment. Neither configuration
    # strings nor a register write identify the active gauge or a trip event.
    for offset, label in (
            (0x25f37e, b'Info: %s: battmngr_plat_scpqchg_qbg_r1_stateperiodic_action:: usb vin_adc'),
            (0x26a4af, b'Info: %s: battmngr_plat_scpqchg2s_extfg_r1_stateperiodic_action:: vin_adc'),
            (0x27e231, b'Info: %s: BattMngrTech_QBG_R1_Init:: R-sense ibat tenfold scaling'),
            (0x28719c, b'PmSchgDcdc_SetOtgCurrentLimit'),
            (0x2d0b6f, b'bq27541_get_average_current'),
            (0x2698de, b'battmngr_plat_irq_scpqchg_qbg_r1_usbin_fault'),
            (0x27794d, b'battmngr_plat_irq_scpqchg2s_extfg_r1_collapse'),
            (0x2783c2, b'smb150x_irq_setup'),
            (0x2784bf, b'mtp_irq_init'),
            (0x283d07, b'ovp-fet-cfg'),
            (0x283d32, b'trace-resis-setting'),
            (0x2c8798, b'usb_set_qc_voltage'),
            (0x2cbdae, b'smb139x_init'),
            (0x2d02a1, b'ERROR: %s: FG I2C Init Failed'),
            (0x2d01b5, b'ERROR: %s: FG BQ27541 Is Not Initialized.'),
            (0x2cc907, b'smb150x_init'),
            (0x2cca41, b'Info: %s: get_vin_req: SMB role %d, vin_req = %d, irev_latched = %d, uv_latch = %d, ov_latch = %d, ocp_latched = %d'),
            (0x2c8886, b'Info: %s: usb_handle_usbin_fault: UV Interrupt fired'),
            (0x2c88de, b'Info: %s: usb_handle_usbin_fault: USBIN OV interrupt fired'),
            (0x2c891a, b'Info: %s: usb_handle_usbin_fault: USBIN Collapse interrupt fired at AICL threshold=%d mV'),
            (0x2cdcbe, b'usb_set_power_supply_properties'),
            (0x2ceab7, b'oplus_pd_set_icl'),
            (0x2d00e3, b'ERROR: %s: unkown device type,already retry'),
            (0x290832, b'pmqbg_sdam_get_rsns_scale'),
            (0x2a9e70, b'Info: %s: PmicTccPlatform_Schg_PDPhy_R1_HandleVbusOCPControl::CurrentLimit = %d * 50mA = %d'),
            (0x2b1d98, b'Info: %s: PmicTccRegister_Write::(0x%02X)USBPD_TCPCI_VD_REGISTER_OFFSET_VBUS_OCP_CONTROL'),
            (0x2cf34e, b'get_batt_gauge_type'),
            (0x2cfc19, b'bq27541_i2c_read_byte')):
        require(segment.startswith(label, offset), 'ADSP gauge and protection labels')
    lower = segment.lower()
    for data, name in ((lower, 'adsp.b17'), (tables.lower(), 'adsp.b18')):
        check_input_markers(data, name)
        require(not any(term in data for term in (b'rsense', b'shunt', b'sense_resist', b'sense resist', b'r_sns')),
                'review remote shunt labels in ' + name)
    return dict(adsp_platform=adsp_platform(platform),
                aicl_descriptor=[0x2962, 63], smb_ocp_candidate=[75, 0x3010, 2],
                project_candidates=[22825, 22877], gauge_registers=[12, 16, 20],
                sdam_address_offset=6, icl_config_reads=[[0x1370, 127], [0x2952, 255]],
                rsns_models=[74, 76], rsns_read_argument=0x86bf, rsns_tenths=[10, 20, 25],
                project_gauge_offset=75, bcc_current_multiplier=-1000, bcc_gauge_offset=68,
                rsns_slot=68, ocp_target='otg', hardware_feedback_verified=False,
                file='image/adsp.b17', sha256=digest, usb_iin_adc_log_unit='mA',
                battery_status_log_unit='uA', bcc_unit_verified=False, shunt_verified=False,
                independent_protection_verified=False, sample_source_verified=False)


def scan_blocks(image, *, monitor_blocks=(), charger_range=()):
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
        if start//4096 not in charger_range:
            require(not any(symbol in text for symbol in (
                b'oplus_mms_put', b'oplus_mms_get_by_name', b'oplus_mms_wait_topic',
                b'oplus_mms_subscribe', b'oplus_chg_wls_rx_register_msg_callback')),
                'review cross-module MMS or RX registration')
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


def check_debug_load_order(image):
    """Only the pinned vendor_dlkm EROFS layout. List order is not probe order."""
    directory = 0x2d98000
    for index, nid, offset, name, size, extent in (
            (20, 0x16c25b, 0x715, b'modules.dep', 0x3fb07, 0xaf0),
            (21, 0x16c262, 0x720, b'modules.load', 0x14a5, 0xaf4)):
        entry = directory + 12*index
        inode = nid*32
        require(struct.unpack_from('<QHB', image, entry) == (nid, offset, 1)
                and struct.unpack_from('<H', image, entry+20)[0] == offset+len(name)
                and image.startswith(name, directory+offset)
                and struct.unpack_from('<I', image, inode+8)[0] == size
                and struct.unpack_from('<I', image, inode+60)[0] == extent,
                'debug module directory or layout changed')

    # The first three dependency blocks expand beyond inflate()'s 64 KiB cap.
    chunks = []
    for block, expected in enumerate((81922, 77845, 82077, 19027), 0xaf1):
        raw = bytes(image[block*4096:(block+1)*4096]).lstrip(b'\0')
        out = ctypes.create_string_buffer(expected)
        require(decoder()(raw, out, len(raw), expected) == expected, 'debug module dependency block')
        chunks.append(out.raw)
    deps = b''.join(chunks)
    load = inflate(bytes(image[0xaf5000:0xaf6000]))
    require(hashlib.sha256(deps).hexdigest() ==
            'c6b7a51b51efe88bfb06d9d1ba6c7b6bb9431c03fadc587255af59f8d2beb05d'
            and hashlib.sha256(load).hexdigest() ==
            '2f5fb61c3a8de0d64dafe1cf28fb082ecbe595354e6525d65765ee9eb51ac8eb',
            'review debug module dependencies')
    prefix = b'/vendor_dlkm/lib/modules/'
    client, provider = b'pmic-glink-debug', b'pmic_glink'
    lines = load.splitlines()
    table = {key: value.split() for key, _, value in
             (line.partition(b':') for line in deps.splitlines())}
    upstream = table.get(prefix + provider + b'.ko', [])
    require(lines[141:143] == [client, provider] and len(upstream) == 22
            and table.get(prefix + client + b'.ko') == [prefix + provider + b'.ko'] + upstream,
            'debug transport dependency mismatch')


def module_matches(stream, manifest, base, staged):
    system, digest_system = partition_image(stream, manifest, base, b'system_dlkm', 6615040)
    image, digest_vendor = partition_image(stream, manifest, base, b'vendor_dlkm', 48820224)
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
    # The IDR lookup and remove paths both unlock before their last client access.
    ufcs = (staged/'ufcs_class.ko').read_bytes()[0x3580:]
    for start, end, digest in (
            (0xb0, 0x130, 'e6d4689efea1b999ba3e721f01c083cf625f3fc2a54dad4778f5d5aef406dd79'),
            (0x2518, 0x2584, '91b9b9168141e13a6ab2fdff8a333f69cbbeb65b66f26f6ed0fa800340cabd62'),
    ):
        require(hashlib.sha256(ufcs[start:end]).hexdigest() == digest, 'UFCS receive and flags')
    provider = (staged/'pmic_glink.ko').read_bytes()[0x1358:]
    require(struct.unpack_from('<I', provider, 0x3118-0x1358+0x138+36)[0] == 0,
            'RPMsg driver probe type')
    for start, end, digest in (
            (0xaf8, 0xb50, 'b6191304944e015c3ad24504a620a145174dbd74e87078e22890ba6c3f0de780'),
            (0xbcc, 0xbf8, '5e966c45fc180c80e2c18cf039984e2197e7369f4abc2c5607cd8348d8da3955'),
            (0x1010, 0x106c, '234fcfb8e108c41242eb89370fbcf2772e67a02d73acefee1f1cdbd8ba62d47d'),
            (0x1100, 0x1134, 'e0fe39847b8a306e616ec6aa63575501362fdad5048dc4af5eca658a0c4384f2'),
            (0xcd0, 0xd78, '6e875f92e3adc2ae4be8a2fe6074d091c16e9e20ac5afdf51acb9ca58ca9913b'),
            (0xa1c, 0xa48, '9404d616d944ac2b8ce549f98480bbdb7c49c24ff90a8b4c0b1474083f86c32c'),
            (0x11d0, 0x121c, 'f89e70412e6e37046164429e95ed2d6f1ea0444bd660b859cd119550d8998043'),
            (0x638, 0x680, '355a1f269cb881e6f0ac673cafbcf28ba306fe3e6119559edb90f768f3264caf'),
            (0xcc0, 0xce0, '98e04c7df030c899d72063ca3b4d4eb029d9d2b6b08c2e9c0289059034b53bb1'),
            (0x1028, 0x103c, '61fad84f2af303e42b1876bdb11b0f639754d5bee8d067e3e7f3784af92459ef'),
            (0x9f4, 0xa30, '8230032ff22edd1cbdfb39cc4b5d0c5c5f717dd570ab06bf851e790272e9d071'),
            (0x414, 0x4c8, '350e3db4f5513d853ffe91802b1de88841554386b8ffcfa62abb07269826c950'),
            (0xb14, 0xbd8, 'a5ee7f6e5cced372dc09ba3bd0b2b94acd5d2ce4293ebaf7be69b76dcb4a912e'),
            (0x1208, 0x1218, '8b52348d9fb5c49eef85d5ec4ed43f78df4012b532d3c1d1bf956bd74357e748'),
    ):
        require(hashlib.sha256(provider[start:end]).hexdigest() == digest, 'GLINK RX lifetime')
    # Pinned .text and work-relative accesses to the wireless child at +0x1908.
    text = (staged/'oplus_chg_v2.ko').read_bytes()[0x47958:]
    strings = 0x2bfaa8 - 0x47958
    for off, label in ((0xebaff, b'track_reg'), (0x9a19e, b'error'), (0xbec82, b'err_cp_ibus_ocp'),
                       (0x78acf, b'oplus,use_ufcs_phy'), (0xba973, b'oplus,use_slave_cp')):
        require(text.startswith(label + b'\0', strings+off), 'SC8547D reporting labels')
    # These checks concern literal presence only. A remote PHY may use
    # different hardware from the locally supported I2C implementations.
    trees = [(staged / f'base{i}.dtb').read_bytes() for i in range(6)]
    trees.extend((staged / f'board{i}.dtbo').read_bytes() for i in range(24))
    require(all(sum(label in tree for tree in trees) == count
            for label, count in ((b'oplus,sc8547d', 0), (b'oplus,use_ufcs_phy', 0),
                                 (b'oplus,use_slave_cp', 0), (b'oplus,adsp-voocphy', 24),
                                 (b'oplus,virtual_vphy', 24))), 'review SC8547D board routing')
    # The final five status entries are (mask, name, priority), not
    # ADC conversion factors. Match the register order used by the loop.
    for offset, expected in ((0x8f836, b'$$err_reason@@'), (0xb15b9, b'$$'),
                             (0x27956, b'IIC_VOTER')):
        require(text.startswith(expected+b'\0', strings+offset), 'CP report and vote strings')
    cp_rows = tuple(struct.unpack_from('<I32sI', text, 0x2a4750-0x47958+0x11a50+40*i)
                    for i in range(5))
    require(tuple((mask, label.rstrip(b'\0'), priority) for mask, label, priority in cp_rows) == (
            (128, b'ERR_CP_VOUT_OVP', 9), (64, b'ERR_CP_VBAT_OVP', 6),
            (32, b'ERR_CP_IBAT_OCP', 14), (16, b'ERR_CP_VBUS_OVP', 7),
            (8, b'ERR_CP_IBUS_OCP', 8)), 'SC8547D final status rows')
    # Both exit workers read the same four addresses. Only D indexes cst4.
    require(text[0x3c9f14-0x47958:0x3c9f18-0x47958] == bytes((6, 9, 14, 15)),
            'SC8547D exit register list')
    for begin, end, expected in (
            (0x21f778, 0x21f820, '34723d27dc1b57200987561012c90d2eab61390b38a05a70f04dd6ab2bfb187b'),
            (0x6438, 0x64c8, 'bb3581f3c0420551668b27b94254690aa3ca32a52f09d4f2c75801bdfa093d6a'),
            (0x1a1000, 0x1a1048, '7023c0452f9e53fe329905e88ae56c5da77aae11043f8796c1d20301f649220f'),
            (0x1a55b8, 0x1a5868, '334bf0af01fe61e790c5e0daf88aa9b1f996a71249c9dfb86c7d41d4764084b9'),
            (0x21f8c8, 0x21f8e0, '9b1f25732e9347d285a4cec9a1970faafbb3fc82ab637eb2f2cc10fa8b398e66'),
            (0x21ef08, 0x21ef84, '02e9ac20639c43cd5bb02c789bf4ad94aa36fb664abdb6ab39c37246802585a1'),
            (0x22097c, 0x22099c, 'fd514b26135f44dad2c0ce1a9f7d221e3f8bb46701ff4557168ac4ec3808a5d9'),
            (0x567c, 0x56c0, 'b28f59a02968d6b13143c7421a4e138458b9b5ef35816fc7b452d059d48ec14e'),
            (0x6c68, 0x6e30, '5cdbdd860f3d9220c32a8ddfc21f187f4ef26fe6446d18a1e9a7a6a87836009c'),
            (0x1a5868, 0x1a5924, '92826a31f99367ba02c41e22f6b07e478391176ef23da07867c204c5d88ed223'),
            (0x20e308, 0x20e35c, 'ba8b78469958c34d3fb502db153aa770a38e392fbb67909b2ed47923d44ee613'),
            (0x20fa94, 0x20fc30, 'f315f6835e29cda6ad57c1c46576a499e185a0a1a09fd54333c17d17a7a12467'),
            (0x21d930, 0x21d954, 'efa37ab066d04c765c1b5af11cc5dc0074cd0e46a411015908424001d8cb2472'),
            (0x21dc00, 0x21dc1c, 'f03d5852a01f49e94da9b141e0e74b8131e79af56de227dfe9d4abceac8c1a17'),
            (0x21fad4, 0x21fae8, 'ba45adac02192f3e2f30eb57775f85c27118f5f40529fac648493daa6200029a'),
            (0x222c04, 0x222c18, '77161119821d619eaad1371701fbff3f7ba86280483223b2fb5f71d0660b5bb7'),
            (0x20e35c, 0x20e48c, '79d61535c92ef309df003fd26c3bb4b4f3aa887ab700df34bcc1d9431d6b9e32'),
            (0x66a0, 0x66d0, '68703d5ed53e0721410df18195c1078fb235f23f427e07e8c2cfa9e97d1b983a'),
            (0x21da88, 0x21dae0, 'c97f39b88d5437275c41178f7e5ec3ecf5265ffd7e4bdd929ce3b22a653f0cd8'),
            (0x21dbd8, 0x21dc70, '86297f9ec4341666ac26f059e7f241de9b9c9406446ddefe789177bf82edf4a7'),
            (0x21eff0, 0x21f0d8, 'f82a0177f8bde420184edb9764ec027ba0da45bbd359de00eabece806fe7d673'),
            (0x21f530, 0x21f5d8, '19f3ff2cd51ef85ed636f48022f03d97aff233d49d16139d556c0d17628e91b2'),
            (0x21da44, 0x21da60, 'c242d2b1798bd868fd3616673a44bb30d6a7f39874c0e4446cbbf844f9d1be24'),
            (0x222730, 0x222744, '45f7c5ae74f733652d7c0897fa7c6a3566fcc1b55e30445c1dc3186860c2c474'),
            (0x227df4, 0x227e28, 'a42ba8593fd22ac1e00d2ca3b1c0250376b0ee3b8e900f6c78ac9fcae908c19a'),
            (0x220ac0, 0x220e80, '32b74143ba0c6b0cb03f602672da7e7381535e676c8e1f947827dd656bfe1169'),
            (0xe00e4, 0xe0108, 'bce11e5a005aec6f3f1d5333323fca579bf18e63f7cf79bd3e95f00dd0fae7b8'),
            (0x224f70, 0x224fd0, '8627df6bf46068518be7acca5fcd308c71584cb6ace230ee0b6041b5ea54b111'),
            (0x306b0, 0x306f0, '8eb59262f93d9bf92faa338f22082cab9bc7690dc4239dadaf61e5df2c714b47'),
            (0x5b4c8, 0x5b4f8, '5d0accca873172e0f33c2d6dc4518cd043e93ce4d87b098e8251e7751482addd'),
            (0x6ad0, 0x6c60, 'a6149c4238d443cb3b608cc25006c074b89fbe4e319ee72cedce8a28a86b6cd8'),
            (0x221274, 0x221344, '0129babb7f2c544750f08ba2d7fef8f10a5665e1f0f3494a82408d13aee90268'),
            (0x224390, 0x22443c, 'ec86af0d572ff60dbd00eb95c696bd139c11956533666c4964be3bf17cf0730b'),
            (0x224490, 0x2244a0, '7af288a12c2f4df6ab9f0f103514e5a162f159674c994b9f3e55a3ee15887aa6'),
            (0x224c50, 0x224c78, '38472855c49fa2343138c6205fba7569f34efb677ae89644e9f70d3d20f843a8'),
            (0x224f50, 0x224f80, 'eaf4f95be114603eb7bc094e934982d2fa94086b56a8ef83ac798db0ed3fad2a'),
            (0x225b9c, 0x225bf0, '0acdf99ce5def8f9b74104bb42a32ec91ad745da990279cb19be3bf5e05a1d3b'),
            (0x225db4, 0x225e94, '0dbad0da1dfab1e02e168f5f096db43b7871aa1924ba7ea636c89bd3810ebda1'),
            (0x226104, 0x226110, 'c141dd2385851f1548e507c84f32165b3846037b53948bd621b0d8775affb4a7'),
            (0x149974, 0x149a78, '1f39765d19a99163675123888d6e01b7e00da11bfe23cc60a79beb1c70a68e5a'),
            (0x21c54c, 0x21c560, 'dd9e6ed673e76002395c102cfa145626098774e454ea0c811347a843fdad14d3'),
            (0x228c7c, 0x228c90, 'dd0845d79579e9f2557758ec45fff1be3e1059078e9fb66cbd156567792d5c7d'),
            (0x21ec98, 0x21ed64, '5a96fbc4c3b03db82579b5a3eb407554f34df35c0531fb7b47c0ec4394d847cd'),
            (0x146b14, 0x146ba0, 'b4219e9ad32618c7bb5e969436f85abc38cd549f9f1c44573f6b15428d21c6ac'),
            (0x149800, 0x149860, 'fb58fc6ed1b2ea65becb7ee360fa7b6ec6d926dd64e8faf229ae54ba0f95c0f9'),
            (0x149a78, 0x149abc, '8d8f2a0d2b0b740eb721c7c958c13dfa72b12391c7ab28138d7ff1bc94826abe'),
            (0x32d48, 0x32da0, '7275a13d0428c7fcdd2a56a64d33a9a68e29195df020b02b3a95e2b276c7c000'),
            (0x67000, 0x67050, 'eae6938054834bb15c3d10e253b070ed73dc50e5d5ee306f001c8d3fb7c81791'),
            (0x21d930, 0x21d950, '291a8c7b95576d725f5902570485ee2fa6d6bf84f50e0034bb3f60b60e55cbb8'),
            (0x21fb04, 0x21fb0c, '11a1e94f0c5444b9a46dfab422d7cfe873833c36e3f6bdd6c3d724f6497939ff'),
            (0x222c2c, 0x222c34, 'd40b45c57ef0ef787db87c6ff70e57407737f672e5df70ad67af2340e2f18c3f'),
            (0x222f4c, 0x222f54, 'eecc11c3450e3b7ce7c59fd5680046008cb3de58d5e1c028030230824c0694ac'),
            (0x212eac, 0x212ec0, '94dc37b7c214c0dee5b04ac4192e5d291734d445c6ecf370ca3795adaeeabf9d'),
            (0x21d8f0, 0x21d8fc, 'df2ca83fa45fb84d6012c9edaf1aa13ff0c85d37e81343ab51e85d361fdce9d5'),
            (0x21419c, 0x2142f0, '2cfafcecef047834eabfd3b8a6c34203a6f2f186c8fcf315d73032feab122cfd'),
            (0x21ec38, 0x21ed2c, '86d1b2a6b93fecdd9fcdd1689a0b8f510bec96da6c309728cc5bdf918bcad978'),
    ):
        require(hashlib.sha256(text[begin:end]).hexdigest() == expected,
                'SC8547 exit work registration or result handling')
    # The gauge tuple count drives threshold selection, not a shunt scale.
    require(hashlib.sha256(text[0x1769b0:0x176a74]).hexdigest() ==
            '5768fce62de1bbf000bec5a3aae551acdc02dee77c9a37801a557add84a1131f', 'gauge ratio selector')
    for prefix, suffix, count in (('base', 'dtb', 6), ('board', 'dtbo', 24)):
        for index in range(count):
            tree = (staged / f'{prefix}{index}.{suffix}').read_bytes()
            require(not any(name in tree for name in (b'deep_spec,curr_limit_ratio',
                    b'deep_spec,curr_max_ma', b'deep_spec,curr_limit_ma')),
                    'review gauge ratio table or output override')
    for begin, end, digest in (
            (0xe2fd0, 0xe3144, 'cafd8d5c7c81803d0fe223a1b5c0a564000bd01e237e9ecb20caa3f3138611e3'),
            (0x12e398, 0x12e404, '6d24110176f79de788a266a47ab996ac4ab6f678d8939b85381c7e094c903a71'),
            (0x23218c, 0x232200, '3730f4d61cfd215cbe44fbf8e426d583dcad31738866ecbec728cc59cb8db771'),
            (0xe3490, 0xe3578, 'e571381969fbc86c88ef0c3f6f234b247be5b7c5690273bfbfce281193430da7'),
            (0x231f34, 0x232000, '75dd090f401bbd352056a4ee7b68e3b182ff6ea7d831fd573debc7c8c40b4e62'),
            (0x23286c, 0x2328a0, 'ed356217587385ebf2d1e85c686e551a3bcfe22e5c874e67d119196ea536d2e4'),
            (0x232c58, 0x232c70, 'afadf078d31eaade86920ec1411c553c5a8bedf25be7566fd72f23efad4e3622'),
            (0x232d84, 0x232db4, 'd0e7fdc9761174cce83aea9ac7920e9f9435d69a59e43c1d26b58c2cfa8a7e7f'),
            (0x2328a0, 0x2328ac, '395671e07ace7415a4bd1ec8df2a10f872a07aba876d32513ef65401a0466a07'),
            (0x232c70, 0x232cc0, '29fb1aecc02b6ca59113c01b8cfe37b0cdbcac5274383a8e5025b8ae5cd6fb04'),
            (0x232db4, 0x232dc8, '2a9e78535ec8924ce57c140847f856938ac98ccad5a36d8d93e3361d36f4c084'),
            (0xe1384, 0xe14e8, 'ce055bf26f036b9d513cc04ffe7aac6eae9053389bd6f380898c7b1a8a80bf1f'),
            (0x79d40, 0x79d5c, '61a887bb85fd657a6a5c6d9c520dda9ef044849302df7c14785bef7e9bdb9f32'),
            (0x87660, 0x876b4, 'f37fe3599930984f3c98d97e625fc7da1ed33ad4f410b4e3dc6af304e50c6ce9'),
            (0x7b6a8, 0x7b6d0, 'cfe72257e135c5b5c530d908f2e04a59db35ad0105ad0ad2dd4fd9e660b887bd'),
            (0x90be0, 0x90ce8, '5ed8c20b749b376254b4fbf53a45ed9d9c7b3281b00eb2732eb61e8d8c8e6d75'),
    ):
        require(hashlib.sha256(text[begin:end]).hexdigest() == digest,
                'wireless child lifetime or work dispatch changed')
    matches = {}
    for name, (start, stop, tail) in ranges.items():
        digest = hashlib.sha256()
        for block in range(start, stop):
            digest.update(inflate(bytes(image[block*4096:(block+1)*4096])))
        digest.update(image[stop*4096:stop*4096+tail])
        require(digest.digest() == hashlib.sha256((staged/name).read_bytes()).digest(),
                'different DLKM driver ' + name)
        matches[Path(name).name] = digest.hexdigest()
    check_debug_load_order(image)
    # Aliases and a name in module metadata cannot establish a live binding.
    debug_aliases = inflate(bytes(image[0xaec*4096:0xaed*4096])).splitlines()
    require(all(b'alias of:N*T*Cqcom,' + bus + b'-glink-debug pmic_glink_debug' in debug_aliases
                for bus in (b'pmic', b'spmi', b'i2c')), 'debug transport aliases')
    # Pinned pmic_glink_debug ELF through the end of its section table.
    # The last 929 bytes are in the uncompressed tail, before block padding.
    transport = (b''.join(inflate(bytes(image[i*4096:(i+1)*4096])) for i in (0x1847, 0x1848))
                 + bytes(image[0x1849*4096:0x1849*4096+0x3a1]))
    require(len(transport) == 0x6498 and b'name=pmic_glink_debug\0' in transport
            and hashlib.sha256(transport).hexdigest() ==
            '5c596a0dbaac314db9997ebbd5e751a231571c14fbdcc0b6ec943af0c988a698',
            'review opcode 55 host transport')
    # Probe stores the managed allocation in the descriptor. Remove passes
    # its first word to unregister, distinct from the private pointer.
    for pc, word in ((0x5c, 0xaa0003f5), (0x16c, 0xa90223f5), (0x178, 0xf90002a0),
                     (0x584, 0xf9400260), (0x588, 0x94000000)):
        require(struct.unpack_from('<I', transport, 0x1278+pc)[0] == word,
                'debug private object and client pointer')
    # Array allocation failures branch to -ENOMEM after registration.
    require(hashlib.sha256(transport[0x1278+0x3a8:0x1278+0x3e4]).hexdigest() ==
            '26c0acfaeaba91f3eaf0bd3b32f1c98b2af27abee11705c83ffe3a7ba55b7025',
            'RX allocation failure epilogue')
    require(hashlib.sha256(transport[0x1278+0x190:0x1278+0x1c8]).hexdigest() ==
            '77b066564116b9e928293088df58964859df86c57429d2cfcc5a959317e59654'
            and struct.unpack_from('<I', transport, 0x1278+0x3a8)[0] == 0x12800160,
            'review RX post-registration probe failures')
    for pc, word in ((0x5c0, 0x7100dd1f), (0x5c8, 0xf104705f), (0x804, 0xd29001fb),
                     (0x80c, 0x528006fc), (0x854, 0x94000000), (0x864, 0x94000000)):
        require(struct.unpack_from('<I', transport, 0x1278+pc)[0] == word,
                'opcode 55 callback, request or completion changed')
    debug = b''.join(inflate(bytes(image[i*4096:(i+1)*4096])) for i in range(0x29c5, 0x29c8))
    require(hashlib.sha256(debug).hexdigest() ==
            'dcd741d76b4248c10392b30eb3abe6a4ac44b170bb906c95c7b7619231f0f9cc' and
            b'depends=pmic_glink\0' in debug and b'pmic_glink_write\0' in debug,
            'review QTI battery debug transport')
    monitor = pmic_monitor(image)
    scans = dict(system_dlkm=scan_blocks(system), vendor_dlkm=scan_blocks(
        image, monitor_blocks=(0xaee, 0x10e1), charger_range=range(*ranges['oplus_chg_v2.ko'][:2])))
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


def check_listener_options(lines):
    # The default is zero in init. Even a new worker-count directive
    # requires rechecking the branch configuration of this pinned build.
    require(not any(row[0].startswith(b'parallel_ueventd_main_loop') for row in lines),
            'review ueventd listener configuration')


def check_uevent_fragment(block):
    """Pinned system fragment only. Imports and runtime effects remain unresolved."""
    body, sep, _ = block.partition(b'\0')
    require(len(block) == 4096 and sep and
            hashlib.sha256(body).hexdigest() == 'ded1baf9ccb9b4e4dbf41f0ec86237edce4a8a67fae49c2917c32243d06c46ca',
            'system uevent rule fragment')
    lines = [line.split() for line in body.splitlines() if line.strip()]
    check_listener_options(lines)
    require([line[1:] for line in lines if line[0] == b'import'] ==
            [[b'/vendor/etc/ueventd.rc'], [b'/odm/etc/ueventd.rc']], 'uevent imports')
    rules = [line for line in lines if line[0].startswith(b'/sys/')]
    require(len(rules) == 8 and all(len(line) == 5 and line[0].startswith(b'/sys/devices/')
                                    for line in rules) and
            [b'/sys/devices/virtual/usb_composite/*', b'enable', b'0664', b'root', b'system'] in rules,
            'system sysfs rules changed')


def check_debug_startup(vendor, odm):
    """Pinned EROFS fragments. Neither property selection nor probe is observed."""
    meta = vendor[0]
    root, = struct.unpack_from('<H', meta, 1038)
    # bin spans a full directory block and an inline tail at 0x3030.
    require(child(meta, root, 'bin') * 32 == 0x3000
            and struct.unpack_from('<HHHHI', meta, 0x3000) == (4, 2, 0o40751, 3, 6684)
            and struct.unpack_from('<QHBB8xH', meta, 0x3534) == (0x5a40c, 0x96c, 1, 0, 0x97e)
            and meta[0x399c:0x39ae] == b'vendor_modprobe.sh', 'vendor module loader directory')
    tail = vendor[0xa00000]
    require(struct.unpack_from('<HHHHI', tail, 0x148180) == (4, 14, 0o100755, 1, 2273),
            'vendor module loader inode')
    script = tail[0x1481e0:0x1481e0+2273]
    require(hashlib.sha256(script).hexdigest() ==
            '0d773f29a657de1dfabbbc8139cb04468656e6a5755f6e68d08d9815ba74b141'
            and b'-a ${module} > /dev/null ) &' in script
            and b'wait\n\n\tsetprop vendor.all.modules.ready 1' in script,
            'review parallel vendor module loading')
    rc = inflate(vendor[0x8600000][0x19f000:0x1a0000])
    require(hashlib.sha256(rc).hexdigest() ==
            '351ac6b982c0c73c5a6b481070cdb2aef2df29f1935db67899bb8eabe41fcb6b'
            and b'service vendor.modprobe /vendor/bin/vendor_modprobe.sh' in rc
            and b'property:ro.vendor.qti.load_dlkm.service=native' in rc,
            'review early-init module loader selection')
    require(b'on early-init && property:ro.vendor.qti.load_dlkm.service=""\n'
            b'    exec_start gki.modprobe\n    start vendor.modprobe\n' in rc,
            'review quoted empty loader condition and service order')
    root_odm, = struct.unpack_from('<H', odm[0], 1038)
    inode = child(odm[0], child(odm[0], root_odm, 'etc'), 'build.prop')
    page = odm[0x200000]
    props_odm = page[0x13f030:0x13f030+1956]
    require(inode * 32 == 0x33f000
            and struct.unpack_from('<HHHHI', page, 0x13f000) == (4, 2, 0o100600, 1, 1956)
            and hashlib.sha256(props_odm).hexdigest() ==
            "66760dc76dc9782df7d770f1ce21630c071a26c04547fcc142dbb4a56357176a"
            and b'ro.vendor.qti.load_dlkm.service=' not in props_odm, 'ODM loader property')
    props = inflate(meta[4096:8192]) + inflate(meta[8192:12288])
    require(child(meta, root, 'build.prop') * 32 == 0x3ac0
            and hashlib.sha256(props).hexdigest() ==
            'ae8fbe78363f2a7334e1c3764d88009e4dba494753bc88c62bbc8f3b17604443'
            and b'ro.vendor.qti.load_dlkm.service=' not in props, 'vendor loader property')


def check_uevent_imports(vendor, odm):
    """Resolve both imported paths using the compact EROFS layout in this OTA."""
    for chunks, expected in ((vendor, 0x115f9a0), (odm, 0x341000)):
        root, = struct.unpack_from('<H', chunks[0], 1038)
        nid = child(chunks[0], child(chunks[0], root, 'etc'), 'ueventd.rc')
        require(nid*32 == expected, 'ueventd inode')
    inode = vendor[0x1000000][0x15f9a0:0x15fa00]
    require(struct.unpack_from('<HHHHI', inode) == (6, 2, 0o100644, 1, 34112)
            and inode[48:] == bytes.fromhex('0000000001000000001002204b110000022001164c110000'
                                             '012003204d110000032001204d110000400500004d110000'),
            'vendor ueventd mapping')
    parts = [inflate(vendor[0x1000000][i*4096:(i+1)*4096]) for i in (0x14c, 0x14d)]
    require(list(map(len, parts)) == [13825, 20287], 'vendor ueventd fragments')
    inline = odm[0x200000][0x141000:0x141000+48+969]
    require(struct.unpack_from('<HHHHI', inline) == (4, 2, 0o100644, 1, 969), 'ODM ueventd mapping')
    for body, digest, count in (
            (b''.join(parts), '9e8a17a6aae3cf05406f6e863f84cd4ebbe70cd93af099a30dbf85db228563bc', 170),
            (inline[48:], '407343c2d2c9f54f6cd8a95ab1b1973e75f6d5b627936cb68886e84f4b6b3338', 1)):
        require(hashlib.sha256(body).hexdigest() == digest, 'ueventd contents')
        lines = [line.split() for line in body.splitlines() if line.strip()]
        check_listener_options(lines)
        rules = [line for line in lines if line[0].startswith(b'/sys/')]
        require(len(rules) == count and not any(line[0] == b'import' for line in lines)
                and all(b'unbind' not in row and row[1] != b'*' for row in rules), 'review sysfs targets')
        if count == 170:
            require([row[1:] for row in rules if row[0] == b'/sys/bus/platform/devices/a600000.ssusb']
                    == [[b'dynamic_disable', b'0220', b'root', b'usb'], [b'mode', b'0660', b'system', b'usb']],
                    'USB controller permissions')


def read_odm(stream, staged):
    magic, version, size, signatures = struct.unpack('>4sQQI', stream.read(24))
    require(magic == b'CrAU' and version == 2 and 0 < size <= 64 << 20, 'payload header')
    manifest = stream.read(size)
    require(selected(manifest, {3: 0}).get(3, 4096) == 4096, 'block size')
    base = 24+size+signatures
    # The similarly named engineering partition is not a raw CDT image.
    engineering, digest_cdt = partition_image(stream, manifest, base, b'engineering_cdt', 1048576)
    require(digest_cdt == '743826076f5acb4217daf0a59236906255864eb5472ed3807f9fbf7463735daf'
            and engineering.startswith(b'nversionrelease\0') and b'CDT\0' not in engineering,
            'engineering CDT partition changed')
    check_platform_publisher(partition_image(stream, manifest, base, b'xbl', 1118208)[0])
    check_xbl_sense(partition_image(stream, manifest, base, b'xbl_config', 237568)[0])
    project_guid = check_abl_arguments(partition_image(stream, manifest, base, b'abl', 278528)[0])
    check_uefi_services(partition_image(stream, manifest, base, b'uefi', 3158016)[0], project_guid)
    modem, digest = partition_image(stream, manifest, base, b'modem', 316043264)
    remote = dict(remote_current(modem), partition_sha256=digest)
    del modem
    chunks = read_chunks(stream, manifest, base, b'odm', {0, 0x200000, 0x16600000, 0x16800000, 0x5a600000, 0x5a800000})
    vendor = read_chunks(stream, manifest, base, b'vendor', {0, 0xa00000, 0x1000000, 0x8600000, 0x8800000})
    check_debug_startup(vendor, chunks)
    check_uevent_imports(vendor, chunks)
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
    system_rules = read_chunks(stream, manifest, base, b'system', {0x18a00000})
    check_uevent_fragment(system_rules[0x18a00000][0x1a3000:0x1a4000])
    service['merged_policy']['selection'] = init_selection(read_chunks(
        stream, manifest, base, b'system', {0, 0x13e00000, 0x15c00000, 0x15200000, 0x15400000}))
    service['merged_policy']['selection']['loader']['fatal'] = fatal_dispatch(read_chunks(
        stream, manifest, base, b'system', {0, 0x31e00000, 0x28e00000, 0x29c00000, 0x2a800000,
                                           0x2e200000, 0x34600000, 0x2dc00000, 0x2e400000,
                                           0x2f200000, 0x2f600000, 0x2f800000, 0x2fa00000,
                                           0x32000000, 0x33400000, 0x33e00000, 0x35000000,
                                           0x2f000000, 0x31600000, 0x32200000, 0x32c00000,
                                           0x34800000, 0x35200000, 0x35400000, 0x17e00000, 0x18200000,
                                           *range(0xae00000, 0xb800000, 0x200000)}))
    return found, module_matches(stream, manifest, base, staged), service, remote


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
            data, modules, service, remote = read_odm(stream, staged)
    for offset, label in INPUTS.items():
        require(label.encode() in data[offset].split(b'\0'), 'ODM input reference')
    require(OLC.encode() in data[0x13b000].split(b'\0') and
            b'vendor.oplus.hardware.charger-V10-ndk.so' in data[0x132000].split(b'\0'),
            'ODM charger references')
    require(b'service oplus_charger_hal_service /odm/bin/hw/vendor.oplus.hardware.charger-V10-service'
            in data[0x166b5000].splitlines(), 'ODM service declaration')
    # These ownership directives affect device-tree properties only.
    for suffix in (b'vbat', b'vph'):
        require(b'    chown system system /proc/device-tree/soc/qcom,pmic_glink/qcom,battery_charger/'
                + b'qcom,pmic_ftm_' + suffix in data[0x166b5000].splitlines(), 'PMIC factory property owner')
    return dict(remote_current=remote, zip_sha256=digest.hexdigest(), vendor_dlkm=modules, service=service, partition='odm', init_path='/odm/etc/init/'+INIT_FILE,
                fragment_sha256={hex(k): v for k, v in BLOCKS.items()},
                olc=owner_rule(data[0x166b5000].decode()), input_path_literals=list(INPUTS.values()),
                input_provider_verified=False, complete_policy=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ota', type=Path)
    parser.add_argument('staged', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect_ota(args.ota, args.staged), indent=2, sort_keys=True))
