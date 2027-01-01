"""Fixed PID 1 messages shared by virtual boot checks and Recovery inspection."""
import re

from ram.verify import require

STRICT_STOP = "Velox PID 1 unavailable, refusing fallback"
PREFIX = "VELOX07 waffle pid1 "
STATUS = {
    "invalid-run": "reject run id",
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
    "storage": "reject storage",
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


def run_suffix(run_id):
    if run_id is None:
        return ""
    require(isinstance(run_id, str) and re.fullmatch(r"[0-9a-f]{32}", run_id), "invalid run ID")
    return " run=" + run_id


def verify_status(log, mode, run_id=None):
    suffix = run_suffix(run_id)
    lines = [line.partition(PREFIX)[2] for line in log.splitlines() if PREFIX in line]
    if mode == "wrong-soc":
        require(not lines, "marker before platform check")
        return
    require(mode in STATUS and lines == [STATUS[mode] + suffix] and log.count(PREFIX) == 1,
            "missing or ambiguous PID 1 outcome")
    require(log.index(PREFIX) < log.find("reboot: Power down"), "late PID 1 outcome")


def console_filter(run_id=None):
    """POSIX shell filter. Read stdin on-device and emit only a fixed category."""
    from shlex import quote
    suffix = run_suffix(run_id)
    # Match the label once, keeping the shell command small on ADB.
    strip = ""
    if suffix:
        strip = f"""case "$line" in
                *'{suffix}') line=${{line%'{suffix}'}} ;;
                *) result=ambiguous; break ;;
            esac"""
    choices = "\n".join(f"*{quote(PREFIX + status)}) result={quote(mode)} ;;"
                        for mode, status in STATUS.items())
    return f"""result=absent
stopped=no
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *'{STRICT_STOP}'*|*'Kernel panic'*|*'Oops:'*|*'BUG:'*|*'Decoding failed'*) result=ambiguous; break ;;
        *'{PREFIX}'*)
            if [ "$result" != absent ] || [ "$stopped" = yes ]; then result=ambiguous; break; fi
            {strip}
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


ROOT_PANIC = "Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)"
STOP_CPUS = "SMP: stopping secondary CPUs"
COUNTDOWN = "Rebooting in 1 seconds.."


def root_fault_filter():
    """Classify terminal kernel faults without attributing them to a trial."""
    return f"""stage=none
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *'VELOX07 '*|*'Oops:'*|*'BUG:'*|*'Decoding failed'*|*'{STRICT_STOP}'*'{STRICT_STOP}'*)
            stage=other; break ;;
        *'Run /velox-init as init process')
            [ "$stage" = none ] || {{ stage=other; break; }}
            stage=attempt ;;
        *'Failed to execute /velox-init (error '*')')
            [ "$stage" = attempt ] || {{ stage=other; break; }}
            stage=failed ;;
        *' as init process'*|*'Failed to execute '*) stage=other; break ;;
        *'{STRICT_STOP}')
            [ "$stage" = none ] || [ "$stage" = failed ] || {{ stage=other; break; }}
            stage=refused ;;
        *'reboot: Power down')
            [ "$stage" = refused ] || {{ stage=other; break; }}
            stage=strict-init-stop ;;
        *'reboot:'*) stage=other; break ;;
        *'{ROOT_PANIC}')
            if [ "$stage" != none ]; then stage=other; break; fi
            stage=panic ;;
        *'{STOP_CPUS}')
            if [ "$stage" != panic ]; then stage=other; break; fi
            stage=root-mount-panic ;;
        *'Kernel panic'*|*'SMP: stopping secondary CPUs'*) stage=other; break ;;
    esac
done
case "$stage" in
    root-mount-panic|strict-init-stop) echo "$stage" ;;
    *) echo inconclusive ;;
esac"""


def restart_filter(run_id, *, pmsg=False):
    """Require one ordered command, matching PID 1 receipt and ordinary reset."""
    suffix = run_suffix(run_id)
    require(suffix, "restart inspection requires a trial ID")
    return f"""result=absent
stage=start
seen=
set -f
while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        *'{STRICT_STOP}'*|*'Kernel panic'*|*'Oops:'*|*'BUG:'*|*'Decoding failed'*|*'reboot: Power down'*)
            result=ambiguous; break ;;
        *'Kernel command line: '*'Kernel command line: '*|*'{PREFIX}'*'{PREFIX}'*|*'reboot:'*'reboot:'*)
            result=ambiguous; break ;;
        *'Kernel command line: '*)
            case "$stage" in start|wrapped) ;; *) result=ambiguous; break ;; esac
            args=${{line#*Kernel command line: }}
            [ -n "$args" ] || {{ result=ambiguous; break; }}
            for arg in $args; do
                case "$arg" in
                    VELOX_RUN={run_id}) seen=${{seen}}R ;;
                    VELOX_RETURN={run_id}) seen=${{seen}}T ;;
                    VELOX_PMSG={run_id}) seen=${{seen}}P ;;
                    VELOX_*|--) seen=bad ;;
                esac
            done
            case "$args" in
                *' \\') stage=wrapped; continue ;;
            esac
            [ "$seen" = {"RTP" if pmsg else "RT"} ] || {{ result=ambiguous; break; }}
            stage=command ;;
        *'{PREFIX}'*)
            [ "$stage" = command ] || {{ result=ambiguous; break; }}
            case "$line" in
                *'{PREFIX}{STATUS["board"]}{suffix}') stage=ready ;;
                *) result=ambiguous; break ;;
            esac ;;
        *'reboot: Restarting system')
            [ "$stage" = ready ] || {{ result=ambiguous; break; }}
            stage=done; result=board ;;
        *'reboot:'*) result=ambiguous; break ;;
        *) if [ "$stage" = wrapped ]; then result=ambiguous; break; fi ;;
    esac
done
if [ "$stage" = wrapped ] || [ "$stage" = command ] || [ "$stage" = ready ]; then result=ambiguous; fi
printf '%s\\n' "$result" """
