"""Check fresh M15 campaigns, restart comparisons and local permission regressions."""
from pathlib import Path
import hashlib
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m13"))
from records import boots, campaign, require


def timing(line, key, minimum, maximum):
    match = re.fullmatch(key + r" ([0-9]+)", line)
    require(match and minimum <= int(match[1]) <= maximum, key)
    return int(match[1])


def recovery(path, control):
    lines = path.read_text().splitlines()
    require(len(lines) == (12 if control else 16), "restart trace length")
    require(lines[:8] == [
        "threshold 3 interval 1000", "clean-1 0 0 2 0", "clean-2 0 0 3 0", "clean-3 0 0 4 0",
        "cut-1 1 0 5 0", "cut-2 2 0 6 0", "cut-3 3 1 7 0", "protected read deferred"
    ] and lines[9] == "recovered 2 0 7 0", "initial restart sequence")
    first = timing(lines[8], "observed_wait_s", 990, 1130)
    if control:
        require(lines[10:] == ["extra-cut 3 1 8 0", "control relocked"], "control")
        return first
    require(lines[10] == "residual deferred" and lines[12:] == [
        "drained 0 0 7 0", "extra-cut 1 0 8 0", "clean-final 1 0 9 0",
        "generation 2 NV, data and slot state verified"], "residual recovery")
    total = timing(lines[11], "total_wait_s", 2990, 3250)
    require(0 < total - first <= 2130, "residual recovery time")
    return total


def summarize(folder, logs=None):
    whole = boots(folder / "boots.csv", logs)
    workers = campaign(folder / "cycles.csv", 7200)
    control = recovery(folder / "control.txt", True)
    waits = [recovery(folder / name, False) for name in ("drain.txt", "verified.txt")]
    return [whole, workers, f"relocked after {control}s, zero residual after {waits[0]}s and {waits[1]}s, "
            "one further cut each without lockout"]


def validate(root):
    docs = root / "docs"
    folder = docs / "06-m15"
    summary = summarize(folder)
    require((folder / "summary.txt").read_text().splitlines() == summary, "M15 summary")
    for name in ("boots.csv", "cycles.csv"):
        require((folder / name).read_bytes() != (docs / "06-m13" / name).read_bytes(), "old campaign")
    checks = docs / "05-review/m15-checks.txt"
    names = ["system", "diagnostic", "developer", "contracts", "review", "evidence"]
    require(checks.read_text().splitlines() == [
        *(f"verified {name}.tar.gz" for name in names), "verified 05-m7-offline.md",
        "Local inputs verified. Independent review and approval remain pending.",
        "PASS unsupported 12, outgoing 0", "PASS late callback suppressed and cancellation idempotent",
        "PASS playback detach, aborted GET releases once and ignores late poll",
        *(f"test result: ok. {n} passed; 0 failed; 0 ignored" for n in (7, 8, 8))
    ], "local M7 checks")
    paths = [checks, *sorted(folder.iterdir()), docs / "06-m15.md", docs / "en/06-m15.md"]
    return paths, *summary


if __name__ == "__main__":
    root = Path.cwd()
    if len(sys.argv) == 2:
        print(*summarize(root / "docs/06-m15", Path(sys.argv[1])), sep="\n")
    else:
        for path in validate(root)[0]:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
