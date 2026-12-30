"""Replay observed file metadata with an inert /init, never the phone's files."""
import stat
from pathlib import Path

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


def replay(record, window, vendor, config, args, tagged):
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
    report["direct"] = run(window, args, "board", log_name="modified")
    for name, n, mode in (("silent", length, "board"), ("wrong_size", length+1, "split-inputs")):
        prepare(n)
        line, label = tagged("modified-" + name)
        report[name] = run(window, line, mode, silent=True, run_id=label)
    return report
