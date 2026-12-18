"""Verify the two builds and all benchmark checkpoints before emitting evidence."""

from pathlib import Path
from statistics import median
import hashlib
import json
import re
import subprocess
import tarfile

here = Path(__file__).resolve().parent
root = here.parents[1]
out = root / "out/03m0"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def trial(name, engine, count=5, *, inspect_origin=None):
    directory = out / name
    serial = directory / "serial.log"
    log = serial.read_text(errors="replace")
    with tarfile.open(directory / "driver.tar") as disk:
        require(
            disk.extractfile("page.html").read() == (here / "page.html").read_bytes(),
            name,
        )
        require(
            ("origin.py" in disk.getnames()) == ((count == 1 or name == "extended") if inspect_origin is None else inspect_origin), name
        )
    require(f"M0 ENV aarch64 6.12.122+deb13-arm64 {engine} {count}" in log, name)
    for token in ["M0 COMPLETE", "reboot: Power down"]:
        require(token in log, (token, name))
    require(
        not re.search(
            "M0 MISSED|Out of memory:|Killed process |segfault|dumped core|Traceback",
            log,
        ),
        name,
    )
    if count > 1:
        require("M0 ISOLATION PASS" in log, name)
    print(
        name, "serial", digest(serial), "fixture disk", digest(directory / "driver.tar")
    )
    print("base available KiB", re.search(r"M0 BASE (\d+)", log)[1])
    nets = set()
    samples = []
    for i in range(1, count + 1):

        def line(label):
            return re.search(rf"^M0 {label} {i} (.+)", log, re.M)[1]

        frame, edit = [float(line(k).split()[0]) for k in ["FRAME", "EDIT"]]
        require(0 < frame < edit and frame <= 45 and edit <= 60, (name, i))
        gap = re.findall(r"\d+", line("GAP"))
        if name in ("source", "cadence", "extended"):
            require(len(gap) == 1 and 0 <= int(gap[0]) <= 20, (name, i, gap))
        for state in ["ready", "edit"]:
            png = (directory / f"{i}-{state}.png").read_bytes()
            require(
                len(png) > 1000 and png[16:24] == bytes.fromhex("000002d0000005a0"),
                (name, i, state),
            )
        print(
            "slot", i, "frame_s", frame, "edit_s", edit, "gaps", gap[0] if gap else "NA"
        )
        if i not in (1, 3, 5):
            continue
        pss, available, parts = line("SAMPLE").split(maxsplit=2)
        parts = json.loads(parts)
        require(len(parts) == i and min(parts) > 0 and sum(parts) == int(pss), parts)
        samples.append(
            (frame, edit, round(int(pss) / 1024, 2), round(int(available) / 1024, 2))
        )
        print("KiB group_pss available per_slot", line("SAMPLE"))
        groups = re.findall(
            r"^M0 PROCS (\d+) (.+)", log.split(f"M0 SAMPLE {i} ")[0], re.M
        )[-i:]
        require(len(groups) == i, name)
        nets.clear()
        for j, (slot, raw) in enumerate(groups, 1):
            roles = json.loads(raw)
            require(int(slot) == j and all(p[1] == 20100 + j for p in roles), slot)
            browser = next(
                p for p in roles if p[0] == ("cog" if engine == "cog" else "chromium")
            )
            nets.add(browser[4])
            workers = [p for p in roles if p[0] in ("renderer", "WPEWebProcess")]
            require(
                workers
                and all(
                    p[2] == 2 and p[3] != browser[3] and p[4] != browser[4]
                    for p in workers
                ),
                workers,
            )
            if i == count:
                print(
                    "uid",
                    browser[1],
                    "browser",
                    *browser[3:],
                    "renderers",
                    len(workers),
                    "seccomp=2",
                    *workers[0][3:],
                )
        require(len(nets) == i, nets)
    if name == "source":
        require("M0 ORIGIN PASS" in log, name)
        print("top frame and five negative controls PASS")
    return samples


def main():
    subprocess.run(
        ["shasum", "-a", "256", "-c", "tools/03-m0/inputs.lock"], cwd=root, check=True
    )
    subprocess.run(["node", here / "check.mjs"], check=True)
    for build in ["A1", "B1"]:
        d = out / build
        build_log = (d / "build.log").read_text()
        checked = [
            row.split()[1] for row in (here / "debs.lock").read_text().splitlines()
        ]
        require(all(name + ": OK" in build_log for name in checked), build)
        require("Pass 5: Checking group summary information" in build_log, build)
        print(
            build,
            len(checked),
            "deb hashes OK, ext4 checked, packages",
            digest(d / "packages.txt"),
        )
        require(
            (d / "packages.txt").read_bytes() == (here / "packages.txt").read_bytes(),
            build,
        )
        subprocess.run(["shasum", "-a", "256", "-c", "SHA256SUMS"], cwd=d, check=True)
        print(build, (d / "SHA256SUMS").read_text().strip())
    for i in range(1, 4):
        d = out / f"idle{i}"
        r = json.loads((d / "result.json").read_text())
        require(r["exit"] == 0 and "PASS smoke" in (d / "host.log").read_text(), i)
        print(
            "v0.2.0",
            i,
            r["times"],
            "event durations s",
            [round(b - a, 3) for _, _, a, b in r["events"]],
        )
    require(
        (out / "frontend1/dist/index.html").exists()
        and list((out / "frontend1/dist/assets").glob("*.js")),
        "empty frontend build",
    )
    for f in sorted((out / "frontend1/dist").rglob("*")):
        if f.is_file():
            rel = f.relative_to(out / "frontend1")
            require(digest(f) == digest(out / "frontend2" / rel), rel)
            print("frontend", rel, digest(f))
    for suffix, engine in [("c", "chromium"), ("w", "cog")]:
        trials = [trial(f"r{i}{suffix}", engine) for i in range(1, 4)]
        for n, rows in zip([1, 3, 5], zip(*trials)):
            print(
                engine,
                n,
                "median frame_s edit_s PSS_MiB available_MiB",
                *map(median, zip(*rows)),
            )
    trial("source", "chromium", 1)
    trial("cadence", "cog", 1)
    trial("extended", "cog")
    print("03-00 controlled lab PASS")


if __name__ == "__main__":
    main()
