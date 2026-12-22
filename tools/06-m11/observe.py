"""Read only the running Linux board's boot identity and checkpoint, without exporting cmdline."""
import hashlib
import json
import os
from pathlib import Path
from uuid import UUID


def observe(base):
    model = (base / "sys/firmware/devicetree/base/model").read_bytes().rstrip(b"\0").decode()
    boot = UUID((base / "proc/sys/kernel/random/boot_id").read_text().strip())
    args = (base / "proc/cmdline").read_text().split()
    root, = [a.removeprefix("root=") for a in args if a.startswith("root=")]
    if not root.startswith("PARTUUID="):
        raise ValueError("expected PARTUUID")
    part = str(UUID(root.removeprefix("PARTUUID=")))
    marker = hashlib.sha256((base / "srv/checkpoint.bin").read_bytes()).hexdigest()
    if [a for a in args if a.startswith("velox.checkpoint=")] != ["velox.checkpoint=" + marker]:
        raise ValueError("checkpoint mismatch")
    dev = os.stat(base).st_dev
    block = (base / f"sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve(strict=True)
    if not (block / "partition").is_file():
        raise ValueError("expected direct partition root")
    if (base / "dev/disk/by-partuuid" / part).resolve(strict=True).name != block.name:
        raise ValueError("mounted root mismatch")
    return dict(model=model, boot_id=str(boot), partuuid=part, marker=marker, root=block.name)


if __name__ == "__main__":
    print(json.dumps(observe(Path("/")), sort_keys=True))
