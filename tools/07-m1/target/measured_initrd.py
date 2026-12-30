"""Replay the crDroid chosen range, without copying the phone's initrd."""
from initrd_range import compare
from ram.verify import require
from target.placement import DT_GAP, PAGE


def fixture(window, measured, ram, config):
    limit = int(window["window_end_exclusive"], 16)
    start = int(window["ota"]["ramdisk_start"], 16) + measured["start_delta_bytes"]
    end = limit - measured["end_margin_bytes"]
    require(compare(start, end, window) == measured, "inconsistent chosen range")
    # Only the initrd endpoints were observed. Retain the reviewed ABL DT gap.
    dtb = start - DT_GAP
    slack = dtb - int(window["velox"]["kernel_end_exclusive"], 16)
    require(start % PAGE == 0 and slack >= 0 and end <= limit, "unsupported measured placement")
    fill = end - start - len(ram) - len(config)
    require(0 <= fill <= 1 << 20, "unexpected fixture size difference")
    layout = dict(window["velox"], ramdisk_start=hex(start), dtb_start=hex(dtb),
                  kernel_headroom_bytes=slack)
    report = dict(synthetic_zero_bytes=fill, kernel_headroom_bytes=slack,
                  physical_dtb_verified=False, physical_kernel_base_verified=False,
                  phone_contents_reproduced=False)
    return dict(window, velox=layout), ram + bytes(fill) + config, report
