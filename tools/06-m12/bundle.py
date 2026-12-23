"""Create and independently read back a local, unsigned QEMU review bundle."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile

FILES = ("Image", "initrd.img", "standard.raw.gz", "source.tar.gz", "REVISION",
         "EVIDENCE.sha256", "RC-CHECKS.json", "SHA256SUMS")
ROOT = Path(__file__).resolve().parents[2]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def pins(revision):
    def show(path):
        return subprocess.check_output(["git", "show", revision + ":" + path], cwd=ROOT).decode()
    data = [line.split() for line in show("docs/05-m7/a.sha256").splitlines()]
    source = subprocess.check_output(["git", "archive", "--format=tar", "--prefix=velox/", revision], cwd=ROOT)

    def exists(path):
        return subprocess.run(["git", "cat-file", "-e", revision + ":" + path],
                              cwd=ROOT, stderr=subprocess.DEVNULL).returncode == 0

    markers = {
        13: "root.sha256", 14: "clock.txt", 15: "summary.txt", 16: "root.sha256",
        17: "matrix.csv", 18: "warm.csv", 19: "proxy.csv", 20: "nv.csv", 21: "timing.csv",
        22: "gated.csv",
    }
    version = max((v for v, name in markers.items() if exists(f"docs/06-m{v}/{name}")), default=12)
    return {name: value for value, name in data[:2]} | {
        "waits": [int(show("docs/06-m14/" + name).splitlines()[8].split()[-1])
                  for name in ("da.txt", "clock.txt")] if version >= 14 else [],
        "gated": show("docs/06-m22/gated.csv").splitlines() if version >= 22 else None,
        "timing": show("docs/06-m21/timing.csv").splitlines() if version >= 21 else None,
        "nv": show("docs/06-m20/nv.csv").splitlines() if version >= 20 else None,
        "proxy": show("docs/06-m19/proxy.csv").splitlines() if version >= 19 else None,
        "warm": show("docs/06-m18/warm.csv").splitlines() if version >= 18 else None,
        "matrix": show("docs/06-m17/matrix.csv").splitlines() if version >= 17 else None,
        "reboot": show("docs/06-m16/reboot.txt").splitlines() if version >= 16 else None,
        "recovery": show("docs/06-m15/summary.txt").splitlines()[2] if version >= 15 else None,
        "campaigns": show("docs/06-m15/summary.txt").splitlines()[:2] if version >= 15 else
                     show("docs/06-m13/summary.txt").splitlines()[1:] if version >= 13 else [],
        "kind": f"velox-0.6-m{version}-source-review",
        "source.tar": hashlib.sha256(source).hexdigest(),
        "standard.raw": show("docs/06-m16/root.sha256" if version >= 16 else "docs/06-m13/root.sha256" if version >= 13 else "docs/06-m11/root.sha256").split()[0]}


def verify(path, revision, expected):
    with tarfile.open(path, "r:") as tar:
        entries = tar.getmembers()
        require(tuple(e.name for e in entries) == FILES and all(e.isfile() for e in entries),
                "unexpected bundle layout")

        def stream(name):
            return tar.extractfile(name)

        def small(name):
            require(tar.getmember(name).size < 65536, "metadata too large")
            return stream(name).read().decode()

        require(small("REVISION").strip() == revision, "wrong revision")
        receipt = json.loads(small("RC-CHECKS.json"))
        require(receipt["revision"] == revision and receipt["kind"] == expected.get("kind", "velox-0.6-m12-source-review")
                and receipt["release_approved"] is False and receipt["signature"] is None
                and receipt["hardware_validation"] == receipt["physical_power_cut"] == "pending",
                "unexpected approval or version")
        versions = {f"velox-0.6-m{v}-source-review": v for v in range(12, 23)}
        require(receipt["kind"] in versions, "unsupported source review")
        version = versions[receipt["kind"]]
        if version >= 22:
            require(receipt.get("gated_disk_trials") == expected["gated"], "M22 guest launch order")
        if version >= 21:
            require(receipt.get("tpm_startup_timing") == expected["timing"], "M21 TPM timing")
        if version >= 20:
            require(receipt.get("guest_nv_disk") == expected["nv"]
                    and receipt.get("nv_check_in_standard_root") is False, "M20 guest NV disk")
        if version >= 19:
            require(receipt.get("vtpm_proxy") == expected["proxy"]
                    and receipt.get("proxy_image_included") is False, "M19 vTPM proxy")
        if version >= 18:
            require(receipt.get("synthetic_warm_boots") == expected["warm"], "M18 warm boots")
        if version >= 17:
            require(receipt.get("synthetic_reboot_matrix") == expected["matrix"], "M17 reboot matrix")
        if version >= 16:
            require(receipt["guest_reboot"] == expected["reboot"]
                    and receipt["fault_campaign_root"] == "M13", "M16 reboot evidence")
        if version >= 15:
            require(receipt["swtpm_recovery"] == expected["recovery"], "M15 recovery evidence")
        if version >= 14:
            require(receipt["standard_root_version"] == ("M16" if version >= 16 else "M13")
                    and receipt["regression_version"] == ("M16" if version >= 16 else "M14")
                    and receipt["permission_turns"] == 5 and receipt["physical_reset_validation"] == "pending"
                    and receipt["tpm_lockout_wait_seconds"] == expected["waits"], "M14 evidence")
        if version >= 13:
            require(receipt["physical_board"] == receipt["independent_approval"] == "pending"
                    and receipt["fault_campaign_version"] == ("M15" if version >= 15 else "M13")
                    and [receipt["standard_boot_campaign"], receipt["fault_campaign"]] == expected["campaigns"]
                    and receipt["regression_boot_count"] == 10, "preflight evidence")
        sums = [line.split() for line in small("SHA256SUMS").splitlines()]
        require([name for _, name in sums] == list(FILES[3:-1]), "source manifest")
        for value, name in sums:
            require(digest(stream(name)) == value, "source kit " + name)
        require(receipt["archive_sha256"] == sums[0][0] and receipt["evidence_sha256"] == sums[2][0],
                "receipt digests")
        with gzip.GzipFile(fileobj=stream("source.tar.gz")) as raw:
            require(digest(raw) == expected["source.tar"], "source tree differs from Git")
        for name in ("Image", "initrd.img"):
            require(digest(stream(name)) == expected[name], name)
        with gzip.GzipFile(fileobj=stream("standard.raw.gz")) as raw:
            require(digest(raw) == expected["standard.raw"] == receipt["standard_root_sha256"],
                    "standard root digest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--create", nargs=2, metavar=("SOURCE_KIT", "STANDARD_DIR"), type=Path)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "--verify", "--end-of-options",
                                        args.revision + "^{commit}"], cwd=ROOT).decode().strip()
    expected = pins(revision)
    if args.create:
        kit, standard = args.create
        with tarfile.open(args.archive, "x:") as tar:
            for name in FILES:
                folder = ROOT / "out/05m7/a" if name in FILES[:2] else standard if name == FILES[2] else kit
                source = folder / name
                require(source.is_file() and not source.is_symlink(), name)
                entry = tarfile.TarInfo(name)
                entry.size = source.stat().st_size
                with source.open("rb") as src:
                    tar.addfile(entry, src)
    verify(args.archive, revision, expected)
    with args.archive.open("rb") as stream:
        print(digest(stream), " " + args.archive.name)


if __name__ == "__main__":
    main()
