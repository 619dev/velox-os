"""Fastboot transport lifetime in the pinned waffle ABL. No device access."""
from device import require
from target.handoff import address, word


def release_case(tx_status, rx_status):
    """Assume bit 63 clear means the release completed, helpers return normally."""
    calls = []
    released = []
    for name, status in (("tx", tx_status), ("rx", rx_status)):
        require(type(status) is int and 0 <= status < 1 << 64, "invalid USB service status")
        calls.append(name)
        if status >> 63:
            require(name != "tx" or rx_status is None, "RX service not reached")
            break
        released.append(name)
    # CmdBoot calls the next helper without testing the cleanup result.
    return dict(release_calls=calls, assumed_released=released,
                cleanup_error=bool(status >> 63), boot_linux_call=True)


def after_return(exit_byte):
    """Only the synchronous command dispatch with a normal event return."""
    require(type(exit_byte) is int and 0 <= exit_byte <= 255, "invalid exit byte")
    return "poll_event" if exit_byte == 0 else "exit_path"


def link_event(connected, status, exit_byte):
    """Model a reported link event, not physical USB enumeration."""
    require(type(connected) is bool, "invalid link event")
    if connected:
        require(type(status) is int and 0 <= status < 1 << 64, "invalid transfer status")
        # The event loop accepts one specific error as well as non-errors.
        if status >> 63 and status != 0x8000000000000015:
            return "event_error_exit"
    else:
        require(status is None, "no transfer on disconnect")
    return after_return(exit_byte)


def audit(pe):
    # Relate the allocation destinations to the same protocol and pointer
    # fields used by the sender, receive path and cleanup routine.
    base = address(pe, 0x28aac, 0x28ab0, 20)
    require(base == 0xd0978 == address(pe, 0x28a88, 0x28a8c, 0)
            == address(pe, 0x28c9c, 0x28ca0, 8)
            and address(pe, 0x2933c, 0x29340, 1) == base+8
            and address(pe, 0x293d4, 0x293d8, 1) == base+16, "different USB buffer layout")
    blocks = {
        # Allocate RX, then TX using protocol +32. Transfer via +16.
        0x292b4: (0xf0000533, 0xf944be68, 0xf9401114),
        0x29344: (0xd63f0280, 0xb7f80160, 0xf944be68, 0xf9401113),
        0x293dc: (0xd63f0260, 0x9400008a, 0xb7f80613),
        0x29608: (0xaa0003f3, 0x17ff6134),
        0x200cc: (0x94002264, 0xf9400008, 0xf9400914),
        0x200e8: (0x9400225d, 0xf9400802, 0x52801020, 0xaa1303e1, 0xd63f0280),
        0x28ca4: (0x52800020, 0x52803fe1, 0xa9400909, 0xf9400928, 0xd63f0100),
        # Reply, cleanup, helper, BootLinux, branch to CmdBoot epilogue.
        0x25c7c: (0x94000a00, 0x94000b87, 0x97ff9044, 0x910003e0, 0x97ff840e, 0x17fffff1),
        # Protocol +40 releases TX first. Both error branches skip the
        # remaining normal work. x19 holds the status on the return path.
        0x28ac0: (0xf9400288, 0xf9400a80, 0xf9401508, 0xd63f0100, 0xb7f801a0,
                  0xa9400288, 0xf9401508, 0xd63f0100, 0xaa0003f3, 0xb7f80320),
        0x28b04: (0x940002c1,), 0x28b0c: (0x54000400,), 0x28b44: (0x14000011,),
        0x28b50: (0x540001e0,), 0x28b88: (0x940002a4,),
        0x28b94: (0x94000299, 0x540000c1, 0xaa1303e0, 0xf9400bfe,
                  0xa9424ff4, 0x9100c3ff, 0xd65f03c0),
        # Link event (1), subtypes connected (0) and disconnected (1).
        # Connected submits an RX transfer via the existing protocol +16.
        0x28be0: (0xf944be68, 0xf9400d08, 0xd63f0100, 0xb9400fe8, 0x7100091f,
                  0x540000e0, 0x7100051f, 0x54001681, 0xb94013e8, 0x34000288,
                  0xaa1f03f3, 0x1400002d),
        0x28cb8: (0xb94013e8, 0xaa0003f3, 0x7100051f, 0x54001061),
        0x28d0c: (0x1400006a,), 0x28eb4: (0x97ff6192, 0x14000006),
        0x29430: (0xd2800133, 0xf2f00013, 0x94000dd8, 0x97ff887a, 0x91003273,
                  0x97fffddc, 0xb6f80060, 0xeb13001f, 0x540004e1),
        0x29530: (0x97ffe3ee, 0xb4000240),
        # Synchronous dispatch and return through the USB event handler.
        0x21f7c: (0x1400004d,), 0x22404: (0xd63f0100, 0x14000015),
        0x2245c: (0x900003c9, 0xf9402fe8, 0x940017d6, 0x54000241, 0xa9484ff4,
                  0xa94757f6, 0xf94033fe, 0x910243ff, 0xd65f03c0),
        0x28c44: (0x540013c1,),
        0x28ebc: (0x90000548, 0xf944c101, 0xaa1303e0, 0x97ffe3cb, 0xaa1f03f3,
                  0xd0000389, 0xf9401fe8, 0x940001c8, 0x540001c1, 0xaa1303e0,
                  0xa9454ff4, 0xa94457fe, 0x910183ff, 0xd65f03c0),
        0x29454: (0x97ffe418, 0x72001c1f, 0x54ffff40),
        0x224c0: (0xb00004e9, 0x940017e7, 0x39573120),
        0x224e0: (0x1400184c,), 0x28610: (0x910083ff, 0xd65f03c0),
    }
    for start, ops in blocks.items():
        require(all(word(pe, start+4*i) == op for i, op in enumerate(ops)),
                "different USB lifecycle at " + hex(start))
    for pc, text in ((0x293b0, b"Error Allocate RX buffer"), (0x294e0, b"Error Allocate TX buffer"),
                     (0x28b3c, b"Fastboot USB: Unable to free Tx Buffer"),
                     (0x28b80, b"Fastboot USB: Unable to free Rx Buffer"),
                     (0x28c8c, b"Fastboot Device connected"),
                     (0x28d00, b"Fastboot Device disconnected"),
                     (0x29524, b"Error, failed to handle USB event"),
                     (0x29498, b"Continue detected, Exiting App")):
        require(pe.startswith(text, address(pe, pc, pc+4, 1)), "different Fastboot operation")
    return dict(before_boot_linux={"success": release_case(0, 0),
                                    "tx_error": release_case(1 << 63, None),
                                    "rx_error": release_case(0, 1 << 63)},
                synchronous_return={"zero_flag": after_return(0), "nonzero_flag": after_return(1)},
                link_events_zero_flag=dict(disconnect=link_event(False, None, 0),
                                           connect=link_event(True, 0, 0),
                                           connect_special=link_event(True, 0x8000000000000015, 0),
                                           connect_error=link_event(True, 1 << 63, 0)),
                actual_exit_flag_verified=False, usb_reinitialized_verified=False,
                next_command_verified=False, independent_recovery_verified=False)
