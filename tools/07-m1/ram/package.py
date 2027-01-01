"""Build deterministic newc archives without root, device passthrough or mknod."""
import gzip
import hashlib
import lzma
from pathlib import Path
import stat
import subprocess


def archive(probe, fixture=None, modules=None, *, overlay=False, reader_files=None, generic=False, lab_panel=None, iris=None):
    data = bytearray()

    def add(name, mode=0, blob=b"", major=0, minor=0):
        encoded = name.encode() + b"\0"
        fields = (len(data) + 1, mode, 0, 0, 1, 0, len(blob), 0, 0, major, minor, len(encoded), 0)
        data.extend(b"070701" + b"".join(b"%08x" % i for i in fields) + encoded)
        data.extend(bytes(-len(data) % 4))
        data.extend(blob)
        data.extend(bytes(-len(data) % 4))

    if generic:
        if overlay or fixture or modules or reader_files is not None:
            raise ValueError("generic init must be standalone")
        add("proc", stat.S_IFDIR | 0o755)
    if overlay and (fixture or modules):
        raise ValueError("overlay must contain only the Velox executable")
    if not overlay:
        add("dev", stat.S_IFDIR | 0o755)
        add("sys", stat.S_IFDIR | 0o755)
        add("dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    if generic:
        add("dev/kmsg", stat.S_IFCHR | 0o600, major=1, minor=11)
    if lab_panel is not None:
        if not generic or not lab_panel.startswith(b"\x7fELF"):
            raise ValueError("expected generic lab display module")
        add("panel.ko", stat.S_IFREG | 0o400, lab_panel)
    if iris is not None:
        if lab_panel is None:
            raise ValueError("expected lab panel")
        add("lib", stat.S_IFDIR | 0o755)
        add("lib/firmware", stat.S_IFDIR | 0o755)
        for name, blob in sorted(iris.items()):
            if "/" in name or "\0" in name or not name.endswith(".fw"):
                raise ValueError("invalid firmware name")
            add("lib/firmware/"+name, stat.S_IFREG | 0o400, blob)
    if reader_files is not None:
        if overlay or fixture or modules:
            raise ValueError("standalone virtual reader only")
        add("dev/null", stat.S_IFCHR | 0o600, major=1, minor=3)
        for folder in ("proc", "bin", "lib", "lib/aarch64-linux-gnu"):
            add(folder, stat.S_IFDIR | 0o755)
        for name, blob in reader_files.items():
            if not name.startswith(("bin/", "lib/")) or ".." in name.split("/"):
                raise ValueError("unexpected reader path")
            add(name, stat.S_IFREG | 0o500, blob)
    if fixture:
        add("dev/ttyACM0", stat.S_IFCHR | 0o600, major=166, minor=0)
        add("init", stat.S_IFREG | 0o500, fixture)
        for name, blob in sorted(modules.items()):
            add(name, stat.S_IFREG | 0o400, blob)
    add("velox-init" if overlay else ("probe" if fixture else "init"), stat.S_IFREG | 0o500, probe)
    add("TRAILER!!!")
    data.extend(bytes(-len(data) % 512))
    return gzip.compress(bytes(data), mtime=0)


def modules():
    result = {}
    for line in Path("/tools/modules.sha256").read_text().splitlines():
        digest, path = line.split()
        subprocess.run(["debugfs", "-R", f"dump {path} module.xz", "/a/root.raw"], check=True,
                       stderr=subprocess.PIPE)
        blob = Path("module.xz").read_bytes()
        Path("module.xz").unlink()
        if hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError(path)
        result[Path(path).stem] = lzma.decompress(blob)
    return result


if __name__ == "__main__":
    probe = Path("probe").read_bytes()
    Path("/proof/waffle-ram.cpio.gz").write_bytes(archive(probe))
    Path("fixture.gz").write_bytes(archive(probe, Path("fixture").read_bytes(), modules()))
