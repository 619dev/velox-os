"""Round-trip the pinned waffle v4 payload in RAM. Never sign or write a partition."""
import json
from pathlib import Path
import secrets
import struct
import subprocess

from builtin.check import digest
from layout import aligned, parse
from ram.start import bootconfig
from ram.verify import require
from target import cmdline
from target.entry import validate
from target.fixture import COMMAND, config_for, identity_tree, verify_board
from target.quiet import quiet
from target.outcomes import run_suffix

PAGE = 4096


def arm64(image):
    require(len(image) >= 68 and image[:2] == b"MZ" and image[56:60] == b"ARM\x64",
            "unexpected ARM64 Image")
    offset, footprint, flags, a, b, c = struct.unpack_from("<6Q", image, 8)
    require((offset, flags, a, b, c) == (0, 10, 0, 0, 0) and footprint >= len(image),
            "unexpected target Image layout")
    pe, = struct.unpack_from("<I", image, 60)
    require(pe == 64 and image[pe:pe+4] == b"PE\0\0", "unexpected EFI header")
    # Both reviewed kernels describe exactly two contiguous sections. The final
    # section needs more RAM than its on-disk data; never size RAM by file length.
    require(len(image) >= 328, "truncated EFI header")
    machine, count, _, _, _, optional, _ = struct.unpack_from("<HHIIIHH", image, pe+4)
    require((machine, count, optional) == (0xaa64, 2, 160), "unexpected PE machine or sections")
    start = pe + 24
    magic, = struct.unpack_from("<H", image, start)
    memory, headers = struct.unpack_from("<II", image, start+56)
    require(magic == 0x20b and memory == footprint and headers == 65536,
            "inconsistent EFI memory size")
    cursor = headers
    for i, name in enumerate((b".text", b".data")):
        key, virtual, address, raw, position = struct.unpack_from("<8sIIII", image, start+optional+40*i)
        require(key.rstrip(b"\0") == name and address == position == cursor and
                0 < raw <= virtual and cursor + raw <= len(image), "invalid section bounds")
        if i == 0:
            require(virtual == raw, "unexpected text gap")
        else:
            require(cursor + virtual == footprint, "invalid final memory extent")
        cursor += raw
    require(cursor == len(image), "unexpected trailing kernel bytes")
    return footprint


def encode(kernel, os_version):
    # This OTA uses no boot ramdisk, header signature, or boot command line.
    # Do not copy the stock footer, signature data or partition padding.
    arm64(kernel)
    page = bytearray(PAGE)
    struct.pack_into("<8s9I", page, 0, b"ANDROID!", len(kernel), 0, os_version,
                     1584, 0, 0, 0, 0, 4)
    return bytes(page) + kernel + bytes(aligned(len(kernel)) - len(kernel))


def decode(payload, original_header, expected, limit):
    info = parse("boot", payload[:PAGE], len(payload))
    size = info["kernel_bytes"]
    require(len(payload) == PAGE + aligned(size) <= limit, "unexpected payload length")
    require(payload[:8] == original_header[:8] and payload[12:PAGE] == original_header[12:PAGE],
            "unexpected header changes")
    kernel = payload[PAGE:PAGE+size]
    require(not any(payload[PAGE+size:]) and digest(kernel) == expected, "kernel or padding changed")
    arm64(kernel)
    return kernel


def trial_payload(payload, run_id, *, return_id=None, pmsg_id=None, usb_id=None, panel_id=None):
    # v4 cmdline occupies bytes [44, 1580). Keep the reference payload
    # unchanged and never write the tagged boot image to disk.
    require(run_suffix(run_id) and len(payload) >= PAGE and
            struct.unpack_from("<I", payload, 40)[0] == 4 and not any(payload[44:1580]),
            "expected an empty v4 command line")
    command = ("VELOX_RUN=" + run_id).encode("ascii")
    if panel_id is not None:
        require(panel_id == run_id and usb_id is None and return_id is None and pmsg_id is None,
                "invalid panel diagnostic request")
        command += (" VELOX_PANEL=" + panel_id).encode("ascii")
    if usb_id is not None:
        require(run_suffix(usb_id) and pmsg_id is None, "invalid USB diagnostic request")
        command += (" VELOX_USB=" + usb_id).encode("ascii")
    if return_id is not None:
        run_suffix(return_id)
        command += (" VELOX_RETURN=" + return_id).encode("ascii")
    if pmsg_id is not None:
        require(return_id == run_id and run_suffix(pmsg_id), "receipt requires a return request")
        command += (" VELOX_PMSG=" + pmsg_id).encode("ascii")
    return payload[:44] + command + payload[44+len(command):]


def trial_args(tagged, payload, run_id, prefix, suffix="", *, return_id=None, pmsg_id=None, usb_id=None, panel_id=None):
    require(tagged == trial_payload(payload, run_id, return_id=return_id, pmsg_id=pmsg_id, usb_id=usb_id, panel_id=panel_id),
            "unexpected trial payload changes")
    return cmdline.merge(prefix, tagged[cmdline.BOOT_OFFSET:1580], suffix)


def original_payload(boot):
    # Footer geometry is read only after checking the full OTA partition digest.
    magic, major, minor, length, start, size = struct.unpack_from(">4sIIQQQ", boot, len(boot)-64)
    require((magic, major, minor) == (b"AVBf", 1, 0) and length == start and
            size >= 256 and start + size <= len(boot)-64 and boot[start:start+4] == b"AVB0",
            "unexpected stock boot footer")
    info = parse("boot", boot[:PAGE], length)
    original = boot[PAGE:PAGE+info["kernel_bytes"]]
    os_version, = struct.unpack_from("<I", boot, 16)
    require(encode(original, os_version) == boot[:length], "stock round trip failed")
    return os_version, length, arm64(original)


def split(vendor, init):
    v = parse("vendor_boot", vendor[:PAGE], len(vendor))
    i = parse("init_boot", init[:PAGE], len(init))
    table = PAGE + aligned(v["ramdisk_bytes"]) + aligned(v["dtb_bytes"])
    size, offset, kind = struct.unpack_from("<III", vendor, table)
    require(v["fragments"] == 1 and (size, offset, kind) == (v["ramdisk_bytes"], 0, 1)
            and not any(vendor[table+12:table+108]), "unexpected vendor fragment")
    require(init[44:PAGE] == bytes(PAGE-44), "unexpected init_boot command or signature")
    return vendor[PAGE:PAGE+size] + init[PAGE:PAGE+i["ramdisk_bytes"]], bootconfig(vendor)


def run():
    def record(name):
        return json.loads(Path(f"/record/{name}.json").read_text())

    parts = record("receipt")["partitions"]

    def partition(name):
        raw = Path(f"/{name}.img").read_bytes()
        require(len(raw) == parts[name]["size"] and digest(raw) == parts[name]["sha256"],
                "unexpected " + name)
        return raw

    boot = partition("boot")
    os_version, original_size, original_memory = original_payload(boot)
    fast = record("fastboot")
    require(fast["product"] == "pineapple" and fast["current-slot"] == "b"
            and int(fast["partition-size:boot_b"], 0) == len(boot), "wrong device record")
    limit = min(len(boot), int(fast["max-download-size"], 0))
    import os
    strict = os.getenv("VELOX_STRICT_INIT") == "1"
    require(not strict or not Path("/abl.img").exists(),
            "use full OTA for strict entry")
    target = record("strict-target" if strict else "target")
    payload = encode(Path("/target/Image").read_bytes(), os_version)
    kernel = decode(payload, boot[:PAGE], target["kernel_sha256"], limit)
    require(len(kernel) == target["kernel_bytes"], "wrong Image length")
    footprint = arm64(kernel)
    vendor = partition("vendor_boot")
    init = partition("init_boot")
    ram, config = split(vendor, init)
    require(digest(ram + config) == target["external_initrd_sha256"], "external initrd mismatch")
    board = record("boot-path")
    require((board["reported_base"], board["reported_overlay"], board["reported_project"]) ==
            (2, 11, 22825), "unexpected board")
    merged = identity_tree(board)
    packed_size = struct.unpack_from(">I", merged.buf, 4)[0]
    window = None
    if Path("/abl.img").is_file() or Path("/ota.zip").is_file():
        from boot_selection import application, firmware_images, slot_evidence
        from target.boot_return import audit as boot_returns
        from target.boot_transport import audit as boot_transport
        from target.download import check
        from target.placement import compare
        from target.window import audit
        images = (firmware_images(Path("/ota.zip"), record("receipt"), include_config=True)
                  if Path("/ota.zip").is_file() else {"abl": Path("/abl.img").read_bytes()})
        inputs = (original_memory, footprint, len(ram), len(config_for("board", config, board)), packed_size)
        pe = application(images["abl"])
        slots = slot_evidence(pe, fast, board, record("boot-storage"))
        Path("slot-guard.json").write_text(json.dumps(slots, indent=2, sort_keys=True) + "\n")
        download = check(images["abl"], payload, fast)
        from target.loaded_images import audit as loaded_images
        download["image_table"] = loaded_images(pe, download, parts)
        download["return_paths"] = boot_returns(pe)
        download["transport"] = boot_transport(pe)
        download["command_line"] = cmdline.audit(images["abl"])
        Path("download.json").write_text(json.dumps(download, indent=2, sort_keys=True) + "\n")
        placement = compare(images["abl"], *inputs)
        if "xbl_config" in images:
            from target.usb_protocol import audit as usb_protocol
            usb = usb_protocol(images["uefi"], images["abl"])
            Path("usb-protocol.json").write_text(json.dumps(usb, indent=2, sort_keys=True) + "\n")
            from target.fastboot_menu import review as menu_review
            from target.handoff import review
            from target.button_mode import review as button_review
            from target.project_reason import review as project_review
            from target.reset_reason import review as reset_review
            from target.power_input import review as input_review
            from target.poweroff import prepare
            prepare(merged)
            window = audit(images["xbl_config"], merged, *inputs)
            window["firmware_handoff"] = review(images["uefi"], images["abl"])
            window["project_reason"] = project_review(images["uefi"], pe)
            window["power_input"] = input_review(images["uefi"], images["xbl_config"], pe)
            window["fastboot_menu"] = menu_review(pe)
            window["button_mode"] = button_review(images["uefi"], pe)
            window["reset_reason"] = reset_review(images["uefi"], pe)
            Path("window.json").write_text(json.dumps(window, indent=2, sort_keys=True) + "\n")
        Path("placement.json").write_text(json.dumps(placement, indent=2, sort_keys=True) + "\n")
    # QEMU receives only the extracted Image and the virt DT with identity fields.
    Path("Image").write_bytes(kernel)
    prefix = cmdline.vendor_args(vendor)
    suffix = "loglevel=6 init=/init ro panic=1"
    args = prefix + " " + suffix
    require("rdinit=" not in args, "external entry override")
    results = {}
    direct_results = {}
    run_ids = {}

    from target.direct import run as direct

    reentries = {}

    def tagged_args(mode, *, request=None, receipt=None):
        run_id = secrets.token_hex(16)
        require(run_id not in run_ids.values(), "duplicate trial ID")
        run_ids[mode] = run_id
        require(request in (None, "match", "mismatch"), "invalid return case")
        return_id = run_id if request else None
        if request == "mismatch":
            return_id = ("0" if run_id[0] != "0" else "1") + run_id[1:]
        require(receipt in (None, "match", "mismatch"), "invalid receipt case")
        pmsg_id = run_id if receipt else None
        if receipt == "mismatch":
            pmsg_id = ("0" if run_id[0] != "0" else "1") + run_id[1:]
        tagged = trial_payload(payload, run_id, return_id=return_id, pmsg_id=pmsg_id)
        check(images["abl"], tagged, fast)
        # QEMU models forwarding of the extracted command line, not ABL.
        return trial_args(tagged, payload, run_id, prefix, suffix, return_id=return_id, pmsg_id=pmsg_id), run_id

    def fixed_case(mode):
        result = direct(window, serial_args, mode)
        forwarded, run_id = tagged_args(mode)
        result["silent"] = direct(window, forwarded, mode, silent=True, run_id=run_id)
        if mode == "board":
            # Keep the same kernel and initrd, omit only the boot-header token.
            result["dropped_label"] = direct(window, args, mode, silent=True, dropped_id=run_id)
        if mode in ("board", "missing-init"):
            from target.reentry import run as reenter
            line, label = tagged_args("reentry-" + mode)
            if strict:
                # A strict entry failure powers off. Use two separate machines,
                # so no guest reset or memory retention is implied here.
                stopped = direct(window, args.removesuffix(" panic=1"), "strict-stop", silent=True)
                following = direct(window, line, mode, silent=True, run_id=label)
                reentries[mode] = dict(first=stopped, following=following, separate_guests=True,
                                       android_return_verified=False)
            else:
                reentries[mode] = reenter(window, args, line, mode, label)
        return result

    serial_args = args.replace("loglevel=6", "loglevel=7") + " console=ttyAMA0"
    for mode in ("board", "wrong-slot", "missing-identity", "wrong-overlay", "wrong-soc"):
        Path("test.initrd").write_bytes(ram + config_for(mode, config, board))
        log = Path(mode + ".log")
        tree = "other.dtb" if mode == "wrong-soc" else "board.dtb"
        subprocess.run(COMMAND + ["-kernel", "Image", "-dtb", tree, "-initrd", "test.initrd",
                                  "-serial", "file:" + str(log), "-append", serial_args],
                       check=True, timeout=90)
        text = log.read_text(errors="replace")
        verify_board(mode, text)
        if mode == "board":
            validate(text, 7)
        if window and mode in ("board", "wrong-slot"):
            direct_results[mode] = fixed_case(mode)
        if mode in ("board", "missing-identity", "wrong-overlay"):
            results[mode] = quiet("test.initrd", args, mode, kernel="Image", tree="board.dtb")
        else:
            results[mode] = {"marker_count": 0}
    if direct_results:
        from target.init_boot import padded_ramdisk, review as review_split
        review_split(pe)
        fixture = config_for("board", config, board)
        padded, report = padded_ramdisk(payload, init, ram, fixture)
        # Keep addresses fixed only when both representations reserve the same pages.
        require(aligned(len(padded)) == aligned(len(ram)), "different initrd placement")
        Path("test.initrd").write_bytes(padded + fixture)
        report["direct"] = direct(window, serial_args, "board", log_name="aligned-init")
        Path("aligned-init.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        from target.measured_initrd import fixture as measured_fixture
        measured, blob, replay = measured_fixture(window, record("initrd-range"), padded, fixture)
        Path("test.initrd").write_bytes(blob)
        replay["direct"] = direct(measured, serial_args, "board", log_name="measured-initrd")
        line, label = tagged_args("measured-initrd")
        replay["silent"] = direct(measured, line, "board", silent=True, run_id=label)
        Path("measured-initrd.json").write_text(json.dumps(replay, indent=2, sort_keys=True) + "\n")
        from target.placement_replay import assess
        # arm64() already checked the pinned PE offset and section table.
        text_rva, = struct.unpack_from("<I", boot, PAGE + 248 + 12)
        edges = assess(record("boot-placement"), record("initrd-range"), measured,
                       original_memory, text_rva, packed_size)
        edges["direct"] = direct(measured, serial_args, "board", log_name="placement",
                                 fdt_bytes=edges["fdt_bytes"])
        line, label = tagged_args("placement")
        edges["silent"] = direct(measured, line, "board", silent=True, run_id=label,
                                 fdt_bytes=edges["fdt_bytes"])
        Path("placement-replay.json").write_text(json.dumps(edges, indent=2, sort_keys=True) + "\n")
        # Hold addresses and identity constant. Remove just the generic
        # ramdisk, keeping the vendor fragment and bootconfig intact.
        vendor_size = parse("vendor_boot", vendor[:PAGE], len(vendor))["ramdisk_bytes"]
        require(0 < vendor_size < len(ram), "missing split ramdisk boundary")
        from target.modified_replay import replay as modified_replay
        modified = modified_replay(record, measured, ram[:vendor_size], fixture, serial_args, tagged_args, merged)
        Path("modified-replay.json").write_text(json.dumps(modified, indent=2, sort_keys=True) + "\n")
        Path("test.initrd").write_bytes(ram[:vendor_size] + config_for("board", config, board))
        direct_results["missing-init"] = fixed_case("missing-init")
        faults = {key: direct(window, line, "strict-stop" if strict else "root-fault", silent=silent)
                  for key, line, silent in (("serial", serial_args, False), ("silent", args, True),
                                            ("silent-default", args.removesuffix(" panic=1"), True))}
        Path("reentry.json").write_text(json.dumps(reentries, indent=2, sort_keys=True) + "\n")
        Path("root-fault.json").write_text(json.dumps(faults, indent=2, sort_keys=True) + "\n")
        Path("virtual-run-ids.json").write_text(json.dumps(run_ids, indent=2) + "\n")
        Path("direct.json").write_text(json.dumps(direct_results, indent=2, sort_keys=True) + "\n")
    report = dict(ota_payload_roundtrip=True, original_payload_bytes=original_size,
                  original_arm64_memory_bytes=original_memory, arm64_memory_bytes=footprint,
                  additional_memory_vs_ota=footprint-original_memory, memory_over_file=footprint-len(kernel),
                  efi_layout_checked=True, serial_boots=5, quiet_boots=3,
                  kernel_bytes=len(kernel), payload_bytes=len(payload), kernel_sha256=digest(kernel),
                  payload_sha256=digest(payload), external_initrd_sha256=digest(ram + config),
                  cases=results, physical_load_address_verified=False, bootloader_acceptance_verified=False,
                  native_boot_verified=False, flashable_image_exported=False)
    Path("report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    run()
