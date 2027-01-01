"""Offline normal EP1 IN request and completion paths in the pinned OTA."""
import struct

from device import require
from target.handoff import address


def queue_offset(endpoint):
    require(type(endpoint) is int and 0 <= endpoint <= 255 and not endpoint & 0x70,
            "invalid endpoint address")
    return 0x7b8 + (endpoint & 15) * 32 + (endpoint >> 7) * 16


def device_event(message):
    """Translate a normal non-control function transfer record to a device event."""
    require(type(message) is bytes and len(message) == 32, "bad transfer record")
    length, raw, ep, direction, buffer = struct.unpack("<QIB3xI4xQ", message)
    require(1 <= ep <= 15 and direction in (0, 1), "bad transfer endpoint")
    mapped = (3, 1, 2, 0, 3)[raw] if raw <= 4 else 3
    return struct.pack("<IB3xQQ", mapped, ep | (direction << 7), length, buffer)


def reply_event(count, status, *, data_mode=False):
    """Synthetic DWC3 message for a four-byte reply, assuming normal completion reporting."""
    require(type(count) is int and 0 <= count <= 4 and type(status) is int and
            0 <= status <= 4 and type(data_mode) is bool, "outside reply model")
    # The function driver copies 32 bytes starting at message node +24.
    node = bytearray(56)
    struct.pack_into("<Q", node, 24, count)
    struct.pack_into("<I", node, 32, status)
    node[36] = 1
    struct.pack_into("<I", node, 40, 1)
    event = device_event(bytes(node[24:]))
    code, endpoint, transferred, _ = struct.unpack("<IB3xQQ", event)
    # ABL branches on status and endpoint. The count is not a predicate here.
    accepted = endpoint == 0x81 and code == 1
    return dict(usb_status=code, reported_bytes=transferred, complete_count=transferred == 4,
                receive_request=("data" if data_mode else "command") if accepted else None)


def review(abl, dev, fn, blocks):
    require(address(fn, 0x1664, 0x166c, 9) == 0x2e40, "different event method")
    blocks(fn, {
        # Normal non-control IN transfer. Save pointer, length and original
        # buffer. Queue only after the three submission helpers succeed.
        0x313c: (0xf94002e3, 0x340001a8), 0x3174: (0xaa1303e4, 0x1400000c),
        0x31b4: (0xaa1303e5,), 0x5be4: (0x97fffdf3, 0xf94007f4, 0xb4000454),
        0x5c08: (0x72001ebf, 0x54000501), 0x5cb8: (0x350000a9,),
        0x5cd8: (0xf9000d4b, 0xf9422a8a, 0xf900095a, 0x54000241),
        0x5d34: (0xb9044a99, 0xf9000109, 0x72001edf, 0xf9022e97, 0x540003e0),
        0x5d5c: (0x97fffe44, 0xb7f80060, 0xaa1f03f8, 0x1400000e),
        0x572c: (0x94000f17, 0x37f80240), 0x5740: (0x94000f69, 0x37f80220),
        0x5750: (0x9400112e, 0x37f80220, 0x92401ec8, 0xaa1303e1, 0x8b0816a8,
                 0x8b341108, 0x911ee100, 0x94001c27, 0xaa1f03e0, 0x14000011),
        # Linked list append and unlink, using the same per-direction head.
        0xc860: (0xf9000274, 0xaa1403e0, 0xf9400688, 0xf9000668, 0xf9000113, 0xf9000693),
        0xc970: (0xa9402269, 0xf9000528, 0xa9402668, 0xf9000128),
        0x5460: (0x92401c28, 0xaa0303f3, 0x8b081408, 0x8b221108, 0x911ee114),
        0x5498: (0x94001d02, 0xf9000260, 0xa9414ff4, 0xa8c27bfd, 0x14001d24),
        0x57fc: (0x97ffff16, 0xf94007f4, 0xb40001d4),
        # Completion message type, byte count, status, endpoint and direction.
        0x58f4: (0x72001f1f, 0x52800048, 0x1a880508, 0xb90012e8),
        0x5984: (0xf9422e88, 0xf9001ae8, 0xb9402288, 0xf9000ee8),
        0x59b4: (0xb90022e8, 0x39404288, 0x390092e8, 0x39404688, 0xb9002ae8),
        0x5a38: (0x9106e260, 0xaa1703e1, 0x94001b72, 0x9126e260, 0xaa1403e1, 0x94001b6f),
        0x53c0: (0x9126e015,), 0x2ee4: (0x9106e277,), 0x2f28: (0x9400265e,),
        0x2f38: (0xb8410f08, 0x51000909, 0x7100093f, 0x54000303),
        0x2fa4: (0x910062e1, 0x52800402, 0x52800419),
        0x2ffc: (0x9400245f,), 0x3008: (0xb90002a8, 0xf9000299),
    })
    blocks(dev, {
        0x1758: (0xf9402409, 0xd63f0120), 0x178c: (0x121f790a, 0x7100095f, 0x54000741),
        0x1824: (0xb94023ec, 0x5280004d, 0xb9801beb, 0x5280030e, 0xb900028d,
                 0x7100019f, 0xf94017ed, 0x1a9f07ec, 0x7100117f, 0xf90002ae,
                 0x2a0c1d4a, 0xf9400bec, 0x3900126a, 0xa900b66c, 0x540000a8),
        0x1868: (0xb86b794a, 0x14000002, 0x5280006a, 0xb900026a),
    })
    require(struct.unpack_from("<5I", dev, address(dev, 0x1860, 0x1864, 10)) ==
            (3, 1, 2, 0, 3), "different completion status map")
    blocks(abl, {
        0x28c10: (0x394053e9, 0x12000d28, 0x7100051f, 0x54001581, 0xb94013e8,
                  0x7100091f, 0x37380749),
        0x28d10: (0x54000640, 0x7100051f, 0x54000841),
        0x28d64: (0x97ffebbb,), 0x28d7c: (0x7100069f, 0x54000ba1, 0x97ffeba6),
        0x28ef8: (0xf944c102, 0x52800020, 0xaa1303e1, 0xd63f02a0),
    })
    return dict(endpoint=0x81, request_head_offset=queue_offset(0x81),
                normal=reply_event(4, 1), short_control=reply_event(2, 1),
                status_two_control=reply_event(4, 2), data_mode_control=reply_event(4, 1, data_mode=True),
                hardware_completion_observed=False, host_receipt_verified=False)
