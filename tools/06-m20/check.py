"""Read-only comparison of a disposable guest's second disk with a test NV pin."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

SIZE = 8 * 1024**3


def read_pin():
    return subprocess.run(
        ["/usr/lib/velox-nv/tpm2_nvread", "-T", "device:/dev/tpmrm0", "-C", "o", "0x1500020"],
        env={"LD_LIBRARY_PATH": "/usr/lib/velox-nv"}, stdout=subprocess.PIPE, check=True, timeout=30
    ).stdout


def verify(pin, expected, stream, size=SIZE):
    if len(pin) != 32 or pin != expected:
        raise ValueError("NV pin mismatch")
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = stream.read(min(remaining, 4 * 1024**2))
        if not chunk:
            raise ValueError("short disk")
        digest.update(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise ValueError("oversized disk")
    return digest.digest() == pin


def drain_trace():
    # Read only the portion produced since the proxy reported device readiness.
    offset = int(Path("/run/velox-tpm.offset").read_text())
    with open("/run/velox-tpm.log", "rb") as trace:
        trace.seek(offset)
        data = trace.read(1024**2 + 1)
    if not 0 < len(data) <= 1024**2:
        raise ValueError("invalid TPM log size")
    sys.stdout.buffer.write(data)
    print("M622 buffered NV read", flush=True)


def main():
    expected = bytes.fromhex(Path("/usr/lib/velox-nv/root.sha256").read_text().split()[0])
    pin = read_pin()
    if os.environ.get("VELOX_LAB_BUFFERED") == "1":
        drain_trace()
    with open("/dev/vdb", "rb", buffering=0) as disk:
        if not stat.S_ISBLK(os.fstat(disk.fileno()).st_mode) or Path("/sys/block/vdb/ro").read_text().strip() != "1":
            raise ValueError("expected read-only disk")
        print("M620 NV read, hashing read-only vdb", flush=True)
        matches = verify(pin, expected, disk)
    print("M620 8589934592 bytes " + ("match" if matches else "mismatch"), flush=True)
    return 0 if matches else 42


if __name__ == "__main__":
    sys.exit(main())
