"""Fixed PID 1 messages shared by virtual boot checks and Recovery inspection."""
from ram.verify import require

PREFIX = "VELOX07 waffle pid1 "
STATUS = {
    "board": "root-ro worker-ready",
    "missing-init": "missing external init",
    "wrong-slot": "reject slot",
    "wrong-overlay": "reject overlay",
    "missing-identity": "reject missing key",
    "wrong-base": "reject base dt",
    "wrong-project": "reject project",
    "wrong-hardware": "reject hardware",
    "wrong-controller": "reject usb controller",
    "duplicate-key": "reject duplicate key",
    "config-read": "reject config read",
    "config-open": "reject config open",
    "config-line": "reject config line",
    "split-inputs": "reject split inputs",
    "proc-mount": "reject proc mount",
    "proc-cleanup": "reject proc cleanup",
    "root": "reject root",
    "writable-root": "reject writable-root",
    "runtime": "reject runtime",
    "vendor": "reject vendor",
    "fork": "reject fork",
    "worker-cleanup": "reject worker cleanup",
    "cleanup": "reject cleanup",
    "wait": "reject wait",
    "worker-timeout": "reject worker timeout",
    "exec": "reject exec",
    "worker": "reject worker",
    "readiness": "reject readiness",
}


def verify_status(log, mode):
    lines = [line.partition(PREFIX)[2] for line in log.splitlines() if PREFIX in line]
    if mode == "wrong-soc":
        require(not lines, "marker before platform check")
        return
    require(mode in STATUS and lines == [STATUS[mode]] and log.count(PREFIX) == 1,
            "missing or ambiguous PID 1 outcome")
    require(log.index(PREFIX) < log.find("reboot: Power down"), "late PID 1 outcome")


def console_filter():
    """POSIX shell filter. Read stdin on-device and emit only a fixed category."""
    from shlex import quote
    choices = "\n".join(f"*{quote(PREFIX + status)}) result={quote(mode)} ;;"
                        for mode, status in STATUS.items())
    return f"""result=absent
stopped=no
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *'Kernel panic'*|*'Oops:'*|*'BUG:'*|*'Decoding failed'*) result=ambiguous; break ;;
        *'{PREFIX}'*)
            if [ "$result" != absent ] || [ "$stopped" = yes ]; then result=ambiguous; break; fi
            case "$line" in
                *'{PREFIX}'*'{PREFIX}'*) result=ambiguous ;;
                {choices}
                *) result=ambiguous ;;
            esac ;;
        *'reboot: Power down'*)
            if [ "$stopped" = yes ]; then result=ambiguous; break; fi
            stopped=yes ;;
    esac
done
if [ "$stopped" != yes ] && [ "$result" != absent ]; then result=ambiguous; fi
printf '%s\\n' "$result" """
