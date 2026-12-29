"""Read-only inspection of the reset reason path in the pinned waffle OTA."""
import struct

from builtin.check import digest
from device import require
from target.handoff import address, first_volume, word
from target.project_reason import check_protocol, project_image

RESET = "316a210439b7252fb4744fd939d1b9fa47b0a02f7382457280b68360c2741dca"
PMIC = "22c5283f28834f799f468ae3e98a1b162d54c9500cc30bd221b2ced88227e280"


def module(volume, start, size, name, expected):
    end = start + size
    require(volume[start-4:start] == struct.pack("<I", 0x10000004 + size)
            and volume.startswith((name + "\0").encode("utf-16le"), end+4),
            "unexpected firmware section")
    image = volume[start:end]
    require(digest(image) == expected, "different " + name)
    return image


def sequence(project_sample, later_sample, clear_ok):
    """Synthetic calls with no intervening project updates. None means read failure."""
    for sample in (project_sample, later_sample):
        require(sample is None or (type(sample) is int and 0 <= sample < 256), "invalid sample")
    require(type(clear_ok) is bool, "invalid clear status")
    # No assertion about the actual PMIC state following a failed operation.
    return dict(project_reason=None if project_sample is None else project_sample >> 1,
                abl_direct_reason=None if later_sample is None else later_sample >> 1,
                expected_after_clear=(later_sample & 1) if clear_ok and later_sample is not None else None,
                upper_bits_cleared_assumed=clear_ok)


def check_blocks(image, blocks):
    for start, ops in blocks.items():
        require(all(word(image, start+4*i) == op for i, op in enumerate(ops)),
                "different reset path at " + hex(start))


def contract(reset, pmic, project, abl):
    check_protocol(project, abl)
    # ResetRuntimeDxe installs the same protocol used by both readers.
    guid = address(reset, 0x160c, 0x1614, 1)
    project_guid = address(project, 0x15e8, 0x15f0, 0)
    table = address(reset, 0x1610, 0x1618, 2)
    require(reset[guid:guid+16] == project[project_guid:project_guid+16]
            and struct.unpack_from("<3Q", reset, table) == (0x10002, 0x1678, 0x1688),
            "different reset interface")
    # In the variadic protocol list, GUID at SP+24 pairs with table at SP+32.
    lookup = address(reset, 0x2a20, 0x2a2c, 0)
    provider = address(pmic, 0x189c, 0x18a4, 9)
    methods = address(pmic, 0x188c, 0x1894, 10)
    require(lookup == address(reset, 0x2c40, 0x2c48, 0)
            and reset[lookup:lookup+16] == pmic[provider:provider+16]
            and struct.unpack_from("<2Q", pmic, methods+32) == (0x23f8, 0x2444),
            "different power-on protocol")
    mapping = address(pmic, 0x240c, 0x2410, 8)
    require(mapping == address(pmic, 0x2454, 0x2458, 8) and word(pmic, mapping+12) == 4
            and address(pmic, 0x1554c, 0x15554, 8) == address(pmic, 0x155b0, 0x155b8, 8),
            "different read and clear selectors")
    check_blocks(reset, {
        # Protocol registration, read and clear wrappers.
        0x1628: (0xf940a508, 0xd63f0100),
        0x1678: (0xaa0103e0, 0xaa0203e1, 0xaa0303e2, 0x140004dc, 0x1400052b),
        # Only a successful read stores the shifted byte in the caller output.
        0x2a1c: (0xaa0003f5,),
        0x2a40: (0x390033ff, 0xf940a108, 0xd63f0100),
        0x2a74: (0xf9401108, 0x910033e2, 0x2a1f03e0, 0x52800061, 0xd63f0100, 0xb40001a0),
        0x2abc: (0x394033e8, 0x53017d09, 0xb90002a9, 0xb4fffef4),
        # Clear requests zero under mask 0xfe.
        0x2b40: (0x2a1f03e0, 0x9400003a, 0xaa0003f3, 0xb40000a0),
        0x2c3c: (0x2a0003f3,),
        0x2c8c: (0xf9401508, 0x2a1f03e0, 0x52800061, 0x52801fc3, 0x531f7a62, 0xd63f0100, 0xb40000e0),
    })
    check_blocks(pmic, {
        # Service registration and paired lookup paths.
        0x173c: (0xf940a508,),
        0x1898: (0xa90227ea,),
        0x18ac: (0xa90127ea,),
        0x18c4: (0xd63f0100,),
        0x2404: (0x71000c3f, 0x54000108),
        0x2414: (0xb861d901, 0x14000005),
        0x242c: (0x94004c38, 0xb2410fe8, 0x7100001f, 0x9a8803e0),
        0x244c: (0x71000c3f, 0x540000a8),
        0x245c: (0xb861d901, 0x14000002),
        0x2468: (0x94004c43, 0xb2410fe8, 0x7100001f, 0x9a8803e0),
        # Shared secondary lookup and one-byte read / masked update.
        0x15538: (0x2a0103f4, 0xd10013a1, 0x2a0803e0, 0x97fffc4e, 0x350000e0),
        0x15558: (0xaa1303e2, 0x78745901, 0x97ffe869),
        0x15598: (0x2a0103f5, 0x910073a1, 0x2a0303f4, 0x2a0203f3, 0x97fffc35, 0x35000100),
        0x155bc: (0x2a1403e2, 0x2a1303e3, 0x78755901, 0x97ffe8b7),
    })
    check_blocks(abl, {
        # The ABL tests revision, not read status, before requesting clear.
        0xecec: (0x910103e1, 0xaa1f03e2, 0xaa1f03e3, 0xf9400408, 0xd63f0100),
        0xed00: (0xf94027e0, 0x52800049, 0x72a00029, 0xf9400008, 0xeb09011f),
        0xed14: (0x54000063, 0xf9400808, 0xd63f0100, 0x94002d93, 0x12001c08, 0xb90043e8),
    })

def review(raw, abl):
    volume = first_volume(raw)
    reset = module(volume, 0xd8b64, 0x9000, "ResetRuntimeDxe", RESET)
    pmic = module(volume, 0x1e90c0, 0x43000, "PmicDxe", PMIC)
    contract(reset, pmic, project_image(raw), abl)
    return dict(reset_sha256=RESET, pmic_sha256=PMIC, revision=0x10002,
                read_shift=1, clear_mask=0xfe, read_success_required_for_clear=False,
                synthetic=dict(same=sequence(5, 5, True), changed=sequence(5, 2, True),
                               read_error=sequence(5, None, True), clear_error=sequence(5, 5, False)),
                hardware_readback_verified=False, live_project_reason_verified=False,
                independent_recovery_verified=False)
