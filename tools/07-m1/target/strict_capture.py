# SPDX-License-Identifier: AGPL-3.0-only
"""Run the SDK-captured module-free kernel in a pair of virtual boots."""
import json
from pathlib import Path
import secrets
import sys

from boot_identity import properties
from builtin.check import digest
from device import require
from ram.start import bootconfig
from target import cmdline, poweroff
from target.entry_check import ramdisk
from target.fixture import config_for, merged_board
from target.image_v4 import PAGE, arm64, trial_args, trial_payload
from target.measured_initrd import fixture
from target.pmsg import receipt
from target.pmsg_export import FAULTS, run as export
from target.quiet import evidence
from target.reentry import pair
from target.usb_entry import record


def request(plain, token, *, warm=False):
    normal = trial_payload(plain, token, return_id=token, pmsg_id=token)
    if not warm:
        return normal
    end = normal.index(b"\0", 44, 1580)
    option = b" reboot=w"
    require(end + len(option) < 1580, "no room for warm reset")
    return normal[:end] + option + normal[end+len(option):]


def unpack(token, captured, target, reference, *, warm=False):
    plain = captured[:44] + bytes(1536) + captured[1580:]
    require(len(captured) == reference["payload_bytes"] and digest(plain) == reference["payload_sha256"],
            "different strict payload")
    require(request(plain, token, warm=warm) == captured,
            "unexpected strict request")
    image = captured[PAGE:PAGE+target["kernel_bytes"]]
    require(digest(image) == target["kernel_sha256"] and arm64(image) > 0, "different kernel")
    return plain, image


def command_budget(config, line):
    # Pinned arm64 drivers/of/fdt.c prepends CONFIG_CMDLINE under EXTEND.
    fields = config.splitlines()
    builtin = [json.loads(f.split("=", 1)[1]) for f in fields if f.startswith("CONFIG_CMDLINE=")]
    require(len(builtin) == 1 and "CONFIG_CMDLINE_EXTEND=y" in fields and
            "CONFIG_PANIC_TIMEOUT=-1" in fields, "different kernel command policy")
    full = builtin[0] + " " + line
    require(full.isascii() and full.isprintable() and len(full) < 2048, "arm64 command truncation")
    require([a for a in full.split() if a.startswith(("rdinit=", "init=", "panic=", "console="))]
            == ["console=ttynull", "rdinit=/velox-init", "init=/init"], "changed strict entry")
    return dict(modeled_bytes=len(full), spare_bytes=2047-len(full), physical_order_verified=False)


def board_line(board, vendor, tagged, observed):
    from bootarg_layout import ANCHORS
    chosen = observed["chosen"]
    pos = chosen["positions"]
    require(board.startswith(ANCHORS["board"]) and board.endswith(ANCHORS["board_end"])
            and pos["board"] == 1 and pos["board_end"] == len(board)-len(ANCHORS["board_end"])+1
            and pos["vendor"] == len(board)+2 and vendor == ANCHORS["vendor"]
            and tagged.startswith(vendor + " VELOX_RUN="), "unexpected board or vendor order")
    # Preserve measured offsets with inert whitespace, never copy private arguments.
    before = pos["entry"] - pos["vendor"] - len(vendor)
    after = chosen["length"] - pos["entry"] + 1 - len("init=/init ro")
    require(0 < before < 2048 and 0 <= after < 2048 and
            observed["proc"]["chosen_at"] + chosen["length"] - 1 == observed["proc"]["length"],
            "invalid measured ranges")
    return board + " " + tagged + " "*before + "init=/init ro" + " "*after


def run(*, warm=False):
    target = record("strict-target")
    reference = record("strict-v4")
    token = sys.stdin.buffer.read(32).decode("ascii")
    payload = sys.stdin.buffer.read(reference["payload_bytes"]+1)
    plain, image = unpack(token, payload, target, reference, warm=warm)
    vendor = Path("/vendor_boot.img").read_bytes()
    require(digest(vendor) == record("receipt")["partitions"]["vendor_boot"]["sha256"] and
            digest(Path("/derived.config").read_bytes()) == target["config_sha256"], "changed inputs")
    board = merged_board(record("boot-path"))
    poweroff.prepare(board)
    config = config_for("board", bootconfig(vendor), record("boot-path"))
    window, data, _ = fixture(record("window"), record("initrd-range"), ramdisk(vendor, "board"), config)
    Path("Image").write_bytes(image)
    Path("test.initrd").write_bytes(data)
    prefix = cmdline.vendor_args(vendor)
    suffix = "loglevel=6 init=/init ro panic=1"
    args = board.strings(board.node("/chosen"), "bootargs")
    require(len(args) == 1 and args[0].startswith("loglevel=6 "), "unexpected board command")
    tagged_line = cmdline.merge(prefix, payload[44:1580], "")
    modeled = board_line(args[0], prefix, tagged_line, record("bootarg-layout"))
    budget = command_budget(Path("/derived.config").read_text(), modeled)
    budget["board_bytes"] = len(args[0])
    following = secrets.token_hex(16)
    require(following != token, "reused label")
    second = trial_args(trial_payload(plain, following), plain, following, prefix, suffix)
    zone, console, events = pair(window, modeled, second, identity=properties(),
                                 size=record("boot-placement")["fdt_bytes"], pmsg=True)
    length = receipt(zone, token)
    cmdline.verify_guest(console, following)
    after = evidence(console, "board", following)
    partial = tuple(key for key in FAULTS if key != "cleared")
    cases = ("shared", "relocated", "cleared", "cold", "warm") + partial

    def tagged(case, *, request, receipt):
        require(case in {"ota-" + key for key in cases} and request == receipt == "match",
                "unexpected replay mode")
        return modeled, token

    result = export(window, tagged, properties(), record("boot-placement")["fdt_bytes"],
                    record, board, captured=True, warm_request=warm)
    recovery = {case: result[case]["current"] for case in ("shared", "relocated", "cleared")}
    traces = {mode: result[mode]["events"]["psci"] for mode in (("warm",) if warm else ("cold", "warm"))}
    retention = {key: {k: v for k, v in result[key].items() if k != "events"} for key in partial}
    return dict(partial_retention=retention, virtual_reset=traces, first_receipt_bytes=length, events=events, second_status=after["pid1_status"],
                ota_kernel_receipt=recovery, ota_command=budget,
                second_shutdown=after["shutdown"], external_init_executed=False,
                usb_drivers_requested=False, android_return_verified=False, native_boot_verified=False)


if __name__ == "__main__":
    require(sys.argv[1:] in ([], ["--warm"]), "unknown capture mode")
    print(json.dumps(run(warm=bool(sys.argv[1:]))))
