"""Validate the virtual user-message ring after reset, without a first console."""
import struct

from pmsg_receipt import expected
from ram.verify import require
from target.cmdline import verify_guest
from target.quiet import evidence
from target.reentry import pair


def receipt(zone, label):
    require(len(zone) == 0x200000, "invalid pmsg input")
    message = expected(label).encode("ascii")
    # Fresh QEMU memory with exactly one write, never a wrapped or shared log.
    require(struct.unpack_from("<4sII", zone) == (b"DBGC", len(message), len(message))
            and zone[12:12+len(message)] == message, "missing or conflicting pmsg receipt")
    return len(message)


def replay(window, tagged, identity, size):
    first, label = tagged("pmsg-reset", request="match", receipt="match")
    second, following = tagged("pmsg-next")
    require(label != following and first.endswith(" panic=1"), "invalid pmsg reset trial")
    zone, after, events = pair(window, first.removesuffix(" panic=1") + " panic=0", second,
                               identity=identity, size=size, pmsg=True)
    length = receipt(zone, label)
    verify_guest(after, following)
    evidence(after, "board", following)
    return dict(events=events, first_console=False, receipt_bytes=length, run_id_matched=True,
                second_ready_poweroff=True, virtual_hardware=True, native_boot_verified=False,
                android_file_retrieval_verified=False)
