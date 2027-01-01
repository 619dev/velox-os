"""Reviewed v4 command-line path in the pinned waffle OTA. No firmware execution."""
from ram.verify import require

CAPACITY = 3584
VENDOR_OFFSET = 28
BOOT_OFFSET = 44


def audit(image):
    from boot_selection import ABL, application
    from target.handoff import address, word
    pe = application(image)
    # Anchor the two header pointers, v4 branch and three bounded string
    # operations. Only these reviewed RVAs apply to the pinned PE.
    checks = {
        0x6f38: 0xf94043f9, 0x6f44: 0x38428d0a, 0x6f50: 0xb9045a68,
        0x756c: 0xf9407f89, 0xa1a8: 0xa909abe9, 0x75b0: 0xf9006b80,
        0x75bc: 0x7100111f, 0x75c0: 0x54000060, 0x75cc: 0xf9404fe8,
        0x75d4: 0xf94043f9, 0x75d8: 0x91007102, 0x75dc: 0x97ffefc0,
        0x75e0: 0xf9406b80, 0x75f0: 0x97fff092, 0x75f4: 0xf9406b80,
        0x75f8: 0x9100b322, 0x7600: 0x97fff08e,
        # Nonempty input at +208 is copied to the later buffer at +192.
        0x8180: 0x9101e3e0, 0x819c: 0x94002299, 0x10c54: 0xf940681c,
        0x10d54: 0x34000348, 0x10d64: 0xb90097ff, 0x11f14: 0xf90017fc,
        0x1257c: 0xf9006100, 0x12580: 0xb94097e8, 0x12584: 0x37000088,
        0x12588: 0xf94017e2, 0x12590: 0x97ffc3d3,
        # Pass that buffer to the DT update routine as x1, then x3.
        0x8a58: 0xf9406381, 0x8a64: 0x9400fd9f, 0x48108: 0xaa0103f7,
        0x4946c: 0x94000638, 0x49478: 0xb4000837, 0x494ac: 0xaa1703e3,
        0x494b0: 0x94000d20,
    }
    require(all(word(pe, pc) == op for pc, op in checks.items()), "different ABL command path")
    require(all(word(pe, pc) == (0x52800001 | CAPACITY << 5)
                for pc in (0x75d0, 0x75ec, 0x75fc)), "unexpected string bound")
    for page, add, reg, value in ((0x75e4, 0x75e8, 2, b" "), (0x49464, 0x49468, 1, b"/chosen"),
                                  (0x4947c, 0x49480, 26, b"bootargs")):
        require(pe.startswith(value + b"\0", address(pe, page, add, reg)), "unexpected ABL literal")
    return dict(abl_sha256=ABL, initial_buffer_bytes=CAPACITY, vendor_offset=VENDOR_OFFSET,
                boot_offset=BOOT_OFFSET, property="/chosen/bootargs",
                installed_abl_verified=False, physical_forwarding_verified=False)


def vendor_args(vendor):
    field = vendor[VENDOR_OFFSET:2076]
    require(len(field) == 2048 and b"\0" in field, "unterminated vendor command")
    return field.split(b"\0", 1)[0].decode("ascii")


def merge(prefix, header, suffix):
    require(header and len(header) == 1536 and b"\0" in header, "unterminated boot command")
    token = header.split(b"\0", 1)[0].decode("ascii")
    for fragment in (prefix, suffix):
        require(fragment.isascii() and fragment.isprintable() and "VELOX_RUN=" not in fragment
                and "VELOX_RETURN=" not in fragment and "VELOX_PMSG=" not in fragment
                and "VELOX_PANEL=" not in fragment and "VELOX_USB=" not in fragment
                and "VELOX_EARLY=" not in fragment and "--" not in fragment.split(), "ambiguous trial command")
    initial = prefix + " " + token
    require(len(initial) < CAPACITY, "initial ABL command too long")
    return initial + (" " + suffix if suffix else "")


def verify_guest(console, run_id, *, stale_receipt=False):
    lines = [line.partition(b"Kernel command line: ")[2].split() for line in console.splitlines()
             if b"Kernel command line: " in line]
    require(len(lines) == 1, "missing or duplicate kernel command")
    args = lines[0]
    require([arg for arg in args if arg.startswith((b"rdinit=", b"init=", b"panic="))] ==
            [b"rdinit=/velox-init", b"init=/init", b"panic=1"] and b"--" not in args,
            "unexpected entry or panic timeout")
    labels = [a for a in args if a.startswith(b"VELOX_RUN=")]
    if stale_receipt:
        require(run_id is not None, "missing stale trial")
        other = ("0" if run_id[0] != "0" else "1") + run_id[1:]
        extra = [b"VELOX_RETURN=" + run_id.encode("ascii"), b"VELOX_PMSG=" + other.encode("ascii")]
    else:
        extra = []
    require([a for a in args if a.startswith((b"VELOX_RETURN=", b"VELOX_PMSG=", b"VELOX_USB="))] == extra,
            "unexpected diagnostic arguments")
    if run_id is None:
        require(not labels, "unexpected trial ID")
        return
    label = b"VELOX_RUN=" + run_id.encode("ascii")
    require(labels == [label], "lost or duplicated trial ID")
    i = args.index(label)
    require(i >= 2 and args[i-2:i] == [b"sysctl.kernel.firmware_config.force_sysfs_fallback=1",
                                      b"bootconfig"] and
            args[i+1:i+3+len(extra)] == extra + [b"loglevel=6", b"init=/init"],
            "unexpected trial argument order")
