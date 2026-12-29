"""Offline mode selection in the pinned waffle ABL. No firmware execution."""
from device import require
from slot_tables import ordered_targets


def project_reason(lookup_status, output):
    """Model only the output byte. No output means the zeroed byte was untouched."""
    require(type(lookup_status) is int and 0 <= lookup_status < 1 << 64, "bad lookup status")
    require(output is None or (type(output) is int and 0 <= output <= 255), "bad reason byte")
    if lookup_status:
        require(output is None, "callback unreachable")
    return output if output is not None else 0


def flag_writes(reason, recovery_match=False, fastboot_match=False, fastboot_check=False):
    """Assume RecoveryInit reaches the comparisons. Record writes, not final flags."""
    require(type(reason) is int and 0 <= reason <= 255, "bad reason byte")
    require(all(type(v) is bool for v in (recovery_match, fastboot_match, fastboot_check))
            and not (recovery_match and fastboot_match), "invalid command comparison")
    return dict(fastboot=reason == 2,
                recovery=reason in (1, 34) or recovery_match or (fastboot_check and fastboot_match))


def review(pe):
    from target.handoff import address, word
    blocks = {
        # Cached Project Protocol lookup, zero-initialized byte and callback at +56.
        0x1a0fc: (0xf942d528, 0xb4000148, 0xaa1f03f3),
        0x1a148: (0xf940a108, 0x91124000, 0xd63f0100, 0xf9400274, 0xaa0003f3),
        0x1a374: (0x9400006b, 0x9400007a, 0xb50000a8, 0x94000074, 0xf9401d08, 0xd63f0100, 0x394013e0),
        0x1a530: (0x390013ff, 0x17fffeea),
        0x1a550: (0xb0000528, 0x910013e0, 0xf942d508, 0xd65f03c0, 0xaa0003e8, 0x2a1f03e0, 0xd65f03c0),
        # The second source overwrites the stack word supplied to ResetReason.
        0xecec: (0x910103e1,),
        0xecf8: (0xf9400408, 0xd63f0100),
        0xed20: (0x94002d93, 0x12001c08, 0xb90043e8),
        0xed74: (0xb94043e9, 0x51000528, 0x7100311f, 0x54001008),
        0xef80: (0x7100f93f, 0x540006e0),
        # Mode bytes labeled by the Fastboot and Recovery log. KeyPress is literal zero.
        0xe5c0: (0xf0000498, 0xf0000499),
        0xe924: (0x2a1f03e2, 0x97ffcaf5),
        0xe978: (0x39400102, 0x39401103),
        0xeda0: (0x52800028, 0x52800175, 0x392a7328, 0x140000ae),
        0xefd4: (0x52800028, 0x52800175, 0x392a6308, 0x14000021),
        0xea48: (0x396a6308, 0x37002028),
        0xea88: (0x39012be9,),
        # RecoveryInit output pointer, prefix comparisons, conditional boot-fastboot.
        0xf06c: (0x940029fd,),
        0x19874: (0xaa0003f3,),
        0x19938: (0x940001c1, 0xaa0003f6),
        0x19954: (0xaa1503e0, 0x94000195, 0xb5000100, 0x52800028, 0x39000268),
        0x1997c: (0x97ffbd9c, 0x72001c1f, 0x540001e0),
        0x19990: (0x97ffa239, 0xaa0003f6),
        0x199ac: (0xaa1503e0, 0x9400017f, 0xb5000060, 0x52800028, 0x39000268),
        0x19fac: (0xaa1603e2, 0x17ffa163),
        0x1a044: (0x17ffa08c,),
        # Later SAU override and second Project Protocol read.
        0xf0c0: (0x396a7329, 0xb94043e8, 0x34000109, 0x7100891f, 0x540000c0),
        0xf0e8: (0x7100891f, 0x540002c1),
        0xf134: (0x52800028, 0x52800120, 0x392a7328),
        0xf19c: (0x94002c74, 0x12001c08, 0x52800100, 0xb90043e8),
    }
    for start, ops in blocks.items():
        require(all(word(pe, start+4*i) == op for i, op in enumerate(ops)),
                "different boot reason path at " + hex(start))
    for pc, reg, text in ((0xe918, 1, b"KeyPress:%u, BootReason:%u\n"),
                          (0xe96c, 1, b"Fastboot=%d, Recovery:%d\n"),
                          (0xed68, 1, b"Get Oplus Boot Reason %d\n"),
                          (0x1a1e0, 1, b"Failed to Locate Project Protocol\n"),
                          (0x1994c, 1, b"boot-recovery"), (0x1a03c, 0, b"boot-recovery"),
                          (0x19988, 0, b"boot-fastboot"), (0x199a4, 1, b"boot-fastboot"),
                          (0xf128, 1, b"sau mode to recovery mode\n")):
        require(pe.startswith(text + b"\0", address(pe, pc, pc+4, reg)), "unexpected reason label")
    flags = address(pe, 0xe964, 0xe968, 8)
    require(flags == 0xa1a98 and flags+4 == address(pe, 0xf064, 0xf068, 0)
            == address(pe, 0xea60, 0xea64, 8), "different recovery flag")
    entries = ordered_targets(pe, 0xed9c, 0xed7c, 0xed80, 0xed84, 13)
    require(entries == [0xeda0, 0xefd4, 0xefe4, 0xeff8, 0xf000, 0xf014, 0xef88,
                        0xef88, 0xef88, 0xf064, 0xf060, 0xf430, 0xf438], "different reason dispatch")
    return entries


def evidence(pe):
    entries = review(pe)
    return dict(dispatch_rvas=[hex(target) for target in entries],
                lookup_error=project_reason(1, None), untouched_output=project_reason(0, None),
                flag_writes=dict(reason_1=flag_writes(1), reason_2=flag_writes(2),
                                 reason_34=flag_writes(34),
                                 recovery_match=flag_writes(0, recovery_match=True),
                                 fastboot_match_enabled=flag_writes(0, fastboot_match=True, fastboot_check=True),
                                 fastboot_match_disabled=flag_writes(0, fastboot_match=True),
                                 both_requests=flag_writes(2, recovery_match=True)),
                keypress_log_argument=0, physical_key_mapping_verified=False,
                actual_reason_byte_verified=False, final_mode_verified=False,
                independent_recovery_verified=False)
