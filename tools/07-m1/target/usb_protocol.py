"""Pinned OTA USB service handoff. Parse only; never load a firmware driver."""
import argparse
import json
from pathlib import Path
import struct
import zlib

from boot_selection import UEFI, application
from builtin.check import digest
from device import require
from target.boot_transport import audit as transport, release_case
from target.handoff import address, word
from target.usb_completion import review as completion_review
from target.usb_submit import review as submit_review


def drivers(raw):
    require(digest(raw) == UEFI, "different UEFI image")
    decoder = zlib.decompressobj(31)
    fv = decoder.decompress(raw[0x1932a0:0x2df57b], 3907593)
    require(decoder.eof and not decoder.unused_data and len(fv) == 3907592, "bad USB volume")

    def section(start, size, name, expected):
        end = start + size
        require(word(fv, start-4) == 0x10000004 + size and
                fv.startswith((name + "\0").encode("utf-16le"), end+4), "different driver section")
        pe = fv[start:end]
        require(digest(pe) == expected, "different " + name)
        return pe

    return (section(0x25755c, 0xd000, "UsbDeviceDxe",
                    "1781818727132a6fbb1a67f2f36e46c4e736aba59125af1e05bf7c131e779b4d"),
            section(0x1e4298, 0x18000, "UsbfnDwc3Dxe",
                    "1968618e84bc6bb234ed93cb05a09153dbd01fc9cd418755cc5103ec489bd4f2"))


def constant(pe, reg, sites):
    """MOVZ then three MOVKs, in ascending halfword order."""
    require(len(sites) == 4, "incomplete protocol constant")
    value = 0
    for n, pc in enumerate(sites):
        op = word(pe, pc)
        base = 0xf2800000 if n else 0xd2800000
        require(op & 0xffe0001f == base | n << 21 | reg, "different protocol constant")
        value |= ((op >> 5) & 65535) << (16*n)
    return value


def blocks(pe, groups):
    for pc, ops in groups.items():
        require(all(word(pe, pc+i*4) == op for i, op in enumerate(ops)),
                "different USB operation at " + hex(pc))


def interfaces(abl, dev, fn):
    # ABL locates the GUID at sp+72. Driver installs its table with the same ID.
    protocol = struct.pack("<QQ", constant(abl, 10, (0x28ff0, 0x29004, 0x29014, 0x29028)),
                           constant(abl, 9, (0x28fec, 0x28ffc, 0x29010, 0x29024)))
    blocks(abl, {
        0x29054: (0xa904a7ea,), 0x29090: (0x910123e0, 0xaa1f03e1, 0xaa1403e2,
                                          0xf940a108, 0xd63f0100),
        0x200f8: (0xd63f0280, 0x97ff8678, 0x72001c1f),
        0x28484: (0x17ffdf56,), 0x20214: (0x1400220d,), 0x28a4c: (0x17ffdd8c,),
    })
    require(address(abl, 0x29088, 0x2908c, 20) == 0xd0978 and
            abl.startswith(b"OKAY\0", address(abl, 0x2020c, 0x20210, 0)) and
            abl.startswith(b"\0", address(abl, 0x2847c, 0x28480, 0)) and
            abl.startswith(b"%a%a\0", address(abl, 0x200b4, 0x200b8, 2)), "unexpected reply")
    table = address(dev, 0x2018, 0x2024, 2)
    require(dev.startswith(protocol, address(dev, 0x2014, 0x2020, 1))
            and struct.unpack_from("<4Q", dev, table+16) == (0x1680, 0x1708, 0x1a5c, 0x1ae0),
            "different USB device interface")
    # The function interface is installed at context +8, so offsets 88 and
    # 112 in the context correspond to protocol slots +80 and +104.
    guid = address(dev, 0x1fac, 0x1fb4, 0)
    require(fn.startswith(dev[guid:guid+16], address(fn, 0x1a50, 0x1a58, 1)) and
            address(dev, 0x1fb0, 0x1fb8, 2) == 0xb460, "different function interface")
    blocks(dev, {
        0x2034: (0xf940a508, 0xd63f0100), 0x1fc4: (0xf940a108, 0xd63f0100),
        0x1690: (0xd0000048, 0x12000c14, 0xaa0203e4, 0x53071c02, 0xf90007e1, 0x910023e3,
                 0xf9423108, 0x2a1403e1, 0xf9402909, 0xaa0803e0, 0xd63f0120, 0xaa0003f3,
                 0xb7f800c0, 0x35000194),
        0x16f4: (0xaa1303e0,), 0x1704: (0xd65f03c0,),
        0x1aec: (0xd0000048, 0xaa0003e1, 0xf9423108, 0xf9403509, 0xaa0803e0,
                 0xd63f0120, 0xaa0003f3, 0xb6f80100),
    })
    require(address(fn, 0x1668, 0x1670, 10) == 0x3084 and
            address(fn, 0x1698, 0x169c, 10) == 0x3284, "different DWC3 methods")
    blocks(fn, {
        0x1610: (0xaa0003f3,), 0x167c: (0xa9052809,), 0x16a4: (0xa9072c0a,),
        0x19b8: (0xb00000b6,), 0x19d8: (0xf90272d3,), 0x1a54: (0xf94272c9,),
        0x1a64: (0xf940a508, 0x91002122, 0xd63f0100),
        0x31c8: (0x14000a73,),
        # Non-null release returns zero even when the list search finds no entry.
        0x328c: (0xb40000a1, 0xaa0103e0, 0x94002d46, 0xaa1f03e0, 0x14000009),
        0xe7ac: (0x17ffffd5,), 0xe714: (0xeb09011f, 0x54000180, 0xf85e810a, 0xeb00015f,
                                       0x54000060, 0xf9400108, 0x17fffffa),
        0xe734: (0x381fc11f,), 0xe748: (0xd65f03c0,),
    })


def handoff(send_status, tx_status, rx_status):
    require(type(send_status) is int and 0 <= send_status < 1 << 64, "invalid send status")
    cleanup = release_case(tx_status, rx_status)
    return dict(send_error=bool(send_status >> 63), release_calls=cleanup["release_calls"],
                cleanup_error=cleanup["cleanup_error"], boot_linux_call=cleanup["boot_linux_call"])


def audit(uefi, abl):
    pe = application(abl)
    transport(pe)
    dev, fn = drivers(uefi)
    interfaces(pe, dev, fn)
    completion = completion_review(pe, dev, fn, blocks)
    error = 1 << 63
    return dict(completion=completion, submission=submit_review(fn, blocks),
                protocol_ids_matched=True, reply_endpoint=0x81, reply_bytes=4,
                success=handoff(0, 0, 0), send_failure=handoff(error, 0, 0),
                tx_failure=handoff(0, error, None), rx_failure=handoff(0, 0, error),
                release_success_proves_list_match=False, runtime_binding_verified=False,
                transfer_complete_before_release_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uefi", type=Path)
    parser.add_argument("abl", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.uefi.read_bytes(), args.abl.read_bytes()), indent=2, sort_keys=True))
