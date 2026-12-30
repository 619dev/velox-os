"""Distinguish virtual PSCI reset from poweroff without reserving ramoops."""
from ram.verify import require
from target import poweroff
from target.outcomes import PREFIX, STATUS, run_suffix


def check_serial(text, label):
    events = ("Run /velox-init as init process", PREFIX + STATUS["board"] + run_suffix(label),
              "reboot: Restarting system")
    require(all(text.count(e) == 1 for e in events) and text.count(PREFIX) == 1
            and any(line.endswith(events[1]) for line in text.splitlines())
            and text.index(events[0]) < text.index(events[1]) < text.index(events[2])
            and not any(e in text for e in ("Kernel panic", "Oops:", "BUG:", "reboot: Power down")),
            "unexpected return sequence")


def observe(load, args, mode, label, log, reset):
    tokens = args.split()
    requests = [t.split("=", 1)[1] for t in tokens if t.startswith("VELOX_RETURN=")]
    # This fixture has no ramoops device. A requested receipt must fail closed.
    receipts = [t for t in tokens if t.startswith("VELOX_PMSG=")]
    require(not receipts or receipts == ["VELOX_PMSG=" + label], "invalid receipt request")
    require(mode in ("board", "storage") and run_suffix(label)
            and [t for t in tokens if t.startswith("panic=")] == ["panic=0"]
            and [t for t in tokens if t.startswith("VELOX_RUN=")] == ["VELOX_RUN=" + label]
            and (not requests or (len(requests) == 1 and run_suffix(requests[0])))
            and reset == (mode == "board" and requests == [label] and not receipts), "unexpected return inputs")
    serial = "none" if log is None else "file:" + str(log)
    result = poweroff.observe(poweroff.command() + ["-serial", serial] + load, reset=reset)
    if log is not None:
        check_serial(log.read_text(errors="replace"), label)
    return dict(result, serial_marker_verified=log is not None, pstore_used=False,
                native_boot_verified=False, panic_timeout=0)
