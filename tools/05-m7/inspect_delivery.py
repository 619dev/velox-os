"""Read pinned delivery bytes without extracting files or printing secret material."""
import argparse
import hashlib
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[2]
HEADER = re.compile(rb"-----BEGIN (?:[A-Z0-9-]{1,24} )?PRIVATE KEY-----\r?\n")
EXTENSIONS = {".key", ".p12", ".pfx", ".jks", ".keystore"}


def inspect_stream(stream):
    tail = b""
    digest = hashlib.sha256()
    hits = []
    offset = 0
    while block := stream.read(1024 * 1024):
        digest.update(block)
        data = tail + block
        if b"-----BEGIN " in data:
            for match in HEADER.finditer(data):
                if match.end() > len(tail):
                    hits.append(offset - len(tail) + match.start())
        offset += len(block)
        tail = data[-96:]
    return digest.hexdigest(), hits


def examine(directory):
    baseline = ROOT / "docs/05-review/inputs.sha256"
    expected = {name: sha for sha, name in
                (row.split() for row in (ROOT / "docs/05-m7/a.sha256").read_text().splitlines())}
    expected["start"] = hashlib.sha256(Path(__file__).with_name("start").read_bytes()).hexdigest()
    failed = False
    for line in baseline.read_text().splitlines():
        sha, name = line.split()
        path = directory / name
        with path.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != sha:
                raise ValueError(f"changed input: {name}")
            source.seek(0)
            count = names = markers = 0
            if name.endswith(".tar.gz"):
                with tarfile.open(fileobj=source, mode="r|gz", bufsize=1024*1024) as archive:
                    for item in archive:
                        names += Path(item.name).suffix.lower() in EXTENSIONS
                        if not item.isfile():
                            continue
                        count += 1
                        with archive.extractfile(item) as member:
                            digest, detected = inspect_stream(member)
                        markers += len(detected)
                        if detected and item.name.endswith("root.raw"):
                            print(name, "root_4KiB_blocks", *sorted({x // 4096 for x in detected}))
                        if name == "system.tar.gz" and item.name in expected:
                            if expected.pop(item.name) != digest:
                                raise ValueError("standard component mismatch")
            else:
                count = 1
                markers = len(inspect_stream(source)[1])
        print(name, "files", count, "flagged_names", names, "pem_hits", markers, flush=True)
        failed |= bool(names or markers)
    if expected:
        raise ValueError("missing standard components")
    print("Standard kernel, initrd, root and launcher match")
    if failed:
        print("Manual inspection required")
        return 2
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    raise SystemExit(examine(parser.parse_args().directory))
