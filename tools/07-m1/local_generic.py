# SPDX-License-Identifier: AGPL-3.0-only
"""Read only the verified, padded B-slot archive for a diskless local VM."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess

from boot_backup import capacity, private_file, read_manifest
from boot_overlay import check
from device import require
from layout import aligned
from modified_init import decode, entries
from rehearse import record
from target.entry_ram import DEVICES


def validate(raw):
    meta = {}
    files = entries(raw, metadata=meta)
    for name, (mode, _, _) in files.items():
        require(meta[name][:3] == (0, 0, 1), "unexpected owner or link count")
        require(stat.S_ISDIR(mode) or stat.S_ISREG(mode) or stat.S_ISLNK(mode)
                or (name in DEVICES and stat.S_ISCHR(mode)), "unsupported generic entry")
        if b"/" in name:
            parent = name.rsplit(b"/", 1)[0]
            require(parent in files and stat.S_ISDIR(files[parent][0]), "non-directory parent")
        require(not name.startswith(b"dev/") or name in DEVICES, "unexpected device path")


def read(folder):
    manifest = read_manifest(folder)
    expected = record("boot-overlay")
    require(check(folder, panel=True) == expected, "unexpected external archive layout")
    path = folder/"init_boot.img"
    capacity("init_boot", private_file(path))
    image = path.read_bytes()
    require(hashlib.sha256(image).hexdigest() == manifest["images"]["init_boot"]["sha256"],
            "generic backup changed")
    length = expected["generic_compressed_bytes"]
    block = image[4096:4096+aligned(length)]
    require(len(block) == aligned(length) and not any(block[length:]), "unexpected archive padding")
    kind, raw = decode(block[:length])
    require(kind == "legacy-lz4" and len(raw) == expected["generic_unpacked_bytes"], "archive changed")
    validate(raw)
    return block


def isolate(cmd):
    require(not os.getenv("DOCKER_HOST"), "unexpected Docker host override")
    endpoint = subprocess.check_output(["docker", "context", "inspect", "--format",
                                        "{{.Endpoints.docker.Host}}"], text=True).strip()
    require(endpoint in ("unix:///var/run/docker.sock", "unix://"+str(Path.home()/".docker/run/docker.sock")),
            "local Docker socket required")
    require(cmd[cmd.index("--network")+1] == "none" and "--rm" in cmd, "unsafe VM transport")
    # Pin this invocation to the checked socket. No image, archive or guest
    # RAM output is exported. The source backup is never mounted.
    cmd[1:1] = ["--host", endpoint]
    cmd += ["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=5g",
            "--ulimit", "core=0", "--log-driver", "none"]
