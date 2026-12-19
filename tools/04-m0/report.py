"""Generate a compact transcript from a completed 04-00 run."""
from hashlib import sha256
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2] / "out/04m0"


def events(path, tokens):
    data = (root / path).read_bytes()
    text = data.decode(errors="replace")
    print(path, sha256(data).hexdigest())
    if re.search(r"Kernel panic|Scheduled restart job|layout timed out|EXT4-fs error|missing portrait mode", text):
        raise ValueError(path)
    for token in tokens:
        print(next(line.strip() for line in text.splitlines() if token in line))


print("04-00 / v0.3.0-rc.2 / ARM64")
print((root / "source/SHA256SUMS").read_text().strip())
for name in ["docs.check", "evidence.check", next(root.glob("check-kit.*/integrity.log")).relative_to(root)]:
    rows = (root / name).read_text().splitlines()
    assert rows and all(r.endswith(": OK") for r in rows)
    print(Path(name).name, len(rows))
events("kit.log", ["kit author check PASS"])
rust = (root / "rust.log").read_bytes()
print("rust.log", sha256(rust).hexdigest())
print("passed", sum(map(int, re.findall(rb"test result: ok. (\d+) passed", rust))))
for mode in ("gtk", "headless"):
    for i in (1, 2):
        prefix = "gtk-" if mode == "gtk" else ""
        events(f"{mode}/{prefix}{i}.log", ["desktop page=Locked", "keyboard focus acquired",
                                          "desktop page=Home", "reboot: Power down"])
    prefix = "volume-" if mode == "gtk" else ""
    a, b = [(root / mode / f"{prefix}{i}.sha256").read_text().split()[0] for i in (1, 2)]
    assert a == b
    print(mode, "volume", a)
events("gtk.log", ["PASS GTK boot 1", "PASS persistent volume and marker", "PASS GTK boot 2"])
events("headless.log", ["PASS boot 1", "PASS boot 2"])
volumes = {}
for case in ("write", "read"):
    tokens = ["V4 verified installed", "V5 storage.get OK", "utf16=2"]
    if case == "write":
        tokens.append("V5 storage.commit OK")
    events(case + "/serial.log", tokens + ["reboot: Power down"])
    events(case + ".log", ["state ", "dev-org.example.notes", "PASS " + case])
    volumes[case] = re.findall(r"^([a-f0-9]{64})  data.raw$", (root / (case + ".log")).read_text(), re.M)
    print(case, "data.raw", *volumes[case])
    print(case, "png", sha256((root / case / (case + ".png")).read_bytes()).hexdigest())
assert volumes["write"][-1] == volumes["read"][0]
noise = (root / "noise2.log").read_text().splitlines()
samples = [line.strip() for line in noise if "M0 " in line and " ns n=" in line]
assert len(samples) == 6
print(*samples, sep="\n")
