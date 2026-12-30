"""Replay observed file metadata with an inert /init, never the phone's files."""
import stat
from pathlib import Path

from boot_identity import LIVE_COMPAT, LIVE_IDS, properties
from early_args import EXPECTED
from device import require
from layout import aligned
from ram.start import compress
from target.direct import run


def archive(size):
    require(0 < size <= 1 << 20, "invalid test file size")
    data = bytearray()
    for ino, (name, mode, length) in enumerate(((b"proc", stat.S_IFDIR | 0o755, 0),
                                               (b"init", stat.S_IFREG | 0o400, size),
                                               (b"TRAILER!!!", 0, 0)), 1):
        fields = (ino, mode, 0, 0, 1, 0, length, 0, 0, 0, 0, len(name)+1, 0)
        data.extend(b"070701" + b"".join(b"%08x" % i for i in fields) + name + b"\0")
        data.extend(bytes(-len(data) % 4 + length))
        data.extend(bytes(-len(data) % 4))
    return bytes(data)


def replay(record, window, vendor, config, args, tagged, board):
    sample = record("modified-init")
    length = sample["init_bytes"]
    size = aligned(sample["header"]["ramdisk_bytes"])
    chosen = record("initrd-range")
    require(sample["init_regular"] and not sample["velox_entry_present"] and
            sample["compression"] == "legacy-lz4" and sample["chosen_matches_previous"] and
            sample["padding_zero"] and sample["header_except_length_matches"], "unexpected modified init")
    require(size - record("aligned-init")["copy_bytes"] == sample["copy_growth_bytes"]
            == -chosen["start_delta_bytes"], "inconsistent ramdisk growth")
    extra = chosen["initrd_bytes"] - len(vendor) - size
    require(extra == sample["remaining_bytes_after_vendor_and_generic"] >= len(config),
            "inconsistent chosen length")
    report = dict(external_init_executed=False, synthetic_init_bytes=length,
                  generic_copy_bytes=size, unexplained_bytes=extra-len(config))

    def prepare(n):
        generic = compress(archive(n))
        require(len(generic) <= size, "synthetic archive too long")
        Path("test.initrd").write_bytes(vendor + generic + bytes(size-len(generic)+extra-len(config)) + config)

    prepare(length)
    report["identity"] = identity_replay(record, window, args, tagged, board)
    report["direct"] = run(window, args, "board", log_name="modified")
    for name, n, mode in (("silent", length, "board"), ("wrong_size", length+1, "split-inputs")):
        prepare(n)
        line, label = tagged("modified-" + name)
        report[name] = run(window, line, mode, silent=True, run_id=label)
    return report


def identity_replay(record, window, args, tagged, board):
    sample = record("boot-identity")
    require(sample["live_pair_matches"] and sample["compatible"] == list(LIVE_COMPAT)
            and sample["msm_cells"] == list(LIVE_IDS) and sample["fits_reader"]
            and sample["fields"] == dict.fromkeys(EXPECTED, "match"), "unconfirmed board inputs")
    size = record("boot-placement")["fdt_bytes"]
    compat, ids = properties()
    serial = run(window, args, "board", log_name="identity", fdt_bytes=size, identity=(compat, ids))
    line, label = tagged("identity")
    silent = run(window, line, "board", silent=True, run_id=label,
                 fdt_bytes=size, identity=(compat, ids))
    storage = run(window, args, "storage", fdt_bytes=size, identity=(compat, ids))
    line, label = tagged("storage")
    storage["silent"] = run(window, line, "storage", silent=True, run_id=label,
                            fdt_bytes=size, identity=(compat, ids))
    returns = {}
    for case, request, mode, reset in (
            ("serial", "match", "board", True), ("matched", "match", "board", True),
            ("default", None, "board", False), ("mismatch", "mismatch", "board", False),
            ("storage", "match", "storage", False)):
        line, label = tagged("return-" + case, request=request)
        # Virtual DT only. A panic must time out instead of satisfying the reset check.
        line = line.replace("panic=1", "panic=0")
        if case == "serial":
            line = line.replace("loglevel=6", "loglevel=7") + " console=ttyAMA0"
        returns[case] = run(window, line, mode, silent=case != "serial", run_id=label,
                            log_name="return-" + case, identity=(compat, ids),
                            fdt_bytes=size, expect_reset=reset)
    from target.reentry import ready_pair
    reset_result = ready_pair(window, tagged, (compat, ids), size)
    from target.pmsg import replay as pmsg_replay
    pmsg = pmsg_replay(window, tagged, (compat, ids), size)
    line, label = tagged("pmsg-missing", request="match", receipt="match")
    pmsg["no_device"] = run(window, line.replace("panic=1", "panic=0"), "board",
                            silent=True, run_id=label, identity=(compat, ids),
                            fdt_bytes=size, expect_reset=False)
    # With a real virtual ring, a stale request must still power off.
    line, label = tagged("pmsg-stale", request="match", receipt="mismatch")
    pmsg["stale"] = run(window, line, "board", silent=True, run_id=label,
                        identity=(compat, ids), fdt_bytes=size, stale_receipt=True)
    from target.pmsg_export import run as export
    pmsg["ota_export"] = export(window, tagged, (compat, ids), size, record, board)
    # Do not accept a cross-product of OTA and live values or ignore trailing data.
    invalid = {"mixed": (compat, ids[:8]), "reverse": (b"qcom,pineapple\0", ids),
               "suffix": (compat + b"x\0", ids), "revision": (compat, ids[:-1] + b"\1")}
    rejected = []
    for key, pair in invalid.items():
        run(window, args, "wrong-soc", log_name="identity-" + key, fdt_bytes=size, identity=pair)
        rejected.append(key)
    return dict(pmsg=pmsg, ready_pair=reset_result, return_probe=returns, direct=serial, silent=silent, storage=storage,
                rejected=rejected, compatible_bytes=len(compat),
                msm_id_bytes=len(ids), full_phone_tree_used=False)
