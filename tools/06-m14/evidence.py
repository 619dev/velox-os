"""Verify pre-release records without treating simulator output as board evidence."""
import csv
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pair import lines as pair_lines

TPM_STAGES = ["threshold 3 interval 1000", "clean-1 0 0", "clean-2 0 0", "clean-3 0 0",
              "cut-1 1 0", "cut-2 2 0", "cut-3 3 1", "protected read deferred",
              None, "recovered 2 0", "clean-final 2 0", "generation 2 NV, data and slot state verified"]


def validate_tpm(text, clock):
    values = text.splitlines()
    stages = list(TPM_STAGES)
    if clock:
        for pos, reset in zip((1, 2, 3, 4, 5, 6, 9, 10), (2, 3, 4, 5, 6, 7, 7, 8)):
            stages[pos] += f" {reset} 0"
    if len(values) != len(stages) or not re.fullmatch(r"observed_wait_s [0-9]+", values[8]):
        raise ValueError("lockout evidence")
    waited = int(values[8].split()[-1])
    stages[8] = values[8]
    if values != stages or not 990 <= waited <= 1130:
        raise ValueError("unexpected lockout sequence")
    return waited


def validate(root):
    docs = root / "docs"
    folder = docs / "06-m14"
    pair = docs / "05-review/pair-ordered.txt"
    if pair.read_text().splitlines() != pair_lines():
        raise ValueError("five-turn pair")
    waits = [validate_tpm((folder / name).read_text(), name == "clock.txt")
             for name in ("da.txt", "clock.txt")]
    if (folder / "regression.csv").read_bytes() != (docs / "06-m13/regression.csv").read_bytes():
        raise ValueError("regression matrix")
    if (folder / "trial.csv").read_bytes() != (docs / "06-m12/results.csv").read_bytes():
        raise ValueError("trial sequence")
    if (folder / "readiness.csv").read_text().splitlines() != [
            "suite,boot,services,timeouts", *[f"{label},{n},5,0" for label, boots in
            (("stock", (1, 2)), ("readback", (1, 2)), ("trial", (1, 2, 4, 5))) for n in boots]]:
        raise ValueError("readiness summary")
    return waits, [pair, *sorted(folder.iterdir()), docs / "06-m14.md", docs / "en/06-m14.md"]


def readiness(directory):
    yield ["suite", "boot", "services", "timeouts"]
    for suite, boots in (("stock", (1, 2)), ("readback", (1, 2)), ("trial", (1, 2, 4, 5))):
        folder = Path((directory / (suite + ".txt")).read_text().splitlines()[0])
        for n in boots:
            log = (folder / str(n) / "serial.log").read_text(errors="replace")
            if "start operation timed out" in log or "Failed with result 'timeout'" in log:
                raise ValueError("service timeout")
            pos = log.index("systemd.log_target=kmsg")
            for unit in ("device@battery", "device@sensor", "resource@audio", "resource@camera",
                         "resource@network"):
                pos = log.index(f"systemd[1]: Started velox-{unit}.service", pos) + 1
            yield [suite, n, 5, 0]


if __name__ == "__main__":
    if len(sys.argv) == 2:
        csv.writer(sys.stdout, lineterminator="\n").writerows(readiness(Path(sys.argv[1])))
    else:
        root = Path.cwd()
        for file in validate(root)[1]:
            print(hashlib.sha256(file.read_bytes()).hexdigest(), " " + str(file.relative_to(root)))
