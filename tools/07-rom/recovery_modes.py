# SPDX-License-Identifier: AGPL-3.0-only
"""Offline comparison of the 12.11 ABL mode checks and the packaged Recovery."""
import json
from pathlib import Path

from recovery_check import OUT, NAME, RECOVERY, read_partition, require
from recovery_image import contents, ramdisk
from boot_selection import application
from boot_reason import review, flag_writes


def requests(command, reason, enabled):
    require(len(command) == 32, "command width")
    return flag_writes(reason, command.startswith(b"boot-recovery"),
                       command.startswith(b"boot-fastboot"), enabled)


def check():
    review(application(Path("out/07m1/abl-lab/abl.img").read_bytes()))
    image = read_partition(OUT / NAME, "recovery", 100 << 20)
    require(image == (OUT / RECOVERY).read_bytes(), "different Recovery in package")
    files = dict(contents(ramdisk(image)))
    once = b"bootonce-bootloader"
    require(once+b"\0" in files[b"system/bin/init"] and
            b"boot-rescue\0" in files[b"system/bin/recovery"], "unexpected Recovery literals")
    command = once.ljust(32, b"\0")
    for enabled in (False, True):
        require(not any(requests(command, 0, enabled).values()), "unexpected mode request")
        require(requests(command, 2, enabled)["fastboot"], "independent reset reason lost")
    return dict(abl_recovery_init_prefix_match=False, reason_2_sets_fastboot=True,
                init_contains_boot_once=True, final_mode_predicted=False)


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
