"""Verify the pinned local diagnostic archive without unpacking it or opening devices."""
import hashlib
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "docs/07-m0"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(path):
    require(path.is_file() and not path.is_symlink(), "expected a local regular archive")
    digest, name = (RECORD / "archive.sha256").read_text().split()
    manifest = (RECORD / "SHA256SUMS").read_bytes()
    expected = {filename: sha for sha, filename in
                (line.split() for line in manifest.decode().splitlines())}
    require(set(expected) == {"Image", "probe.cpio.gz", "pinephone-ram.dtb", "extlinux/extlinux.conf"},
            "unexpected boot files")
    require(expected["Image"] == (ROOT / "platform/pinephone/inputs.sha256").read_text().split()[0],
            "kernel differs from pinned input")
    expected["SHA256SUMS"] = hashlib.sha256(manifest).hexdigest()
    with path.open("rb") as stream:
        require(name == "pinephone-ram.tar" and hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                "archive digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:") as archive:
            for entry in archive:
                if entry.isdir() and entry.name in (".", "./extlinux"):
                    continue
                filename = entry.name.removeprefix("./")
                require(entry.isfile() and filename in expected, "unexpected archive entry")
                with archive.extractfile(entry) as src:
                    require(hashlib.file_digest(src, "sha256").hexdigest() == expected.pop(filename),
                            "incorrect " + filename)
    require(not expected, "incomplete archive")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
    print("PinePhone RAM probe verified offline. Board boot pending.")
