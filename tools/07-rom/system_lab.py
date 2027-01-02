# SPDX-License-Identifier: AGPL-3.0-only
"""Boot a separate RAM-only mount harness with the packaged system partition."""
import json
from pathlib import Path
import subprocess
import zipfile

import payload
from lp_lab import super_image
from images import digest, require, word
from ram.package import archive
from target.fixture import COMMAND


def system():
    with zipfile.ZipFile("/rom.zip") as z, z.open("payload.bin") as src:
        meta, _ = payload.header(src)
        manifest = meta[24:]
        expected = payload.targets(manifest)["system"]
        require(expected["size"] == 132 << 20, "unexpected system size")
        part = dict(payload.parts(manifest))["system"]
        image = bytearray()
        for op, size in payload.operations(part):
            src.seek(len(meta) + payload.SIG + op[2])
            image.extend(payload.decode(op[1], payload.read_blob(src, op), size))
        require(payload.sha(image).hexdigest() == expected["sha256"], "system digest")
        return bytes(image)


def run():
    boot = Path("/boot.img")
    require(digest(boot) == json.loads(Path("/receipt.json").read_text())["partitions"]["boot"]["sha256"],
            "wrong kernel")
    data = boot.read_bytes()
    Path("kernel").write_bytes(data[4096:4096+word(data, 8)])
    original = system()
    Path("system_digest.inc").write_text(",".join(map(str, payload.sha(original).digest())))
    subprocess.run(["gcc", "-I/tmp", "-Wall", "-Wextra", "-Werror", "-static", "-Os", "-s",
                    "/project/platform/oneplus12/ram/system_lab.c", "-o", "init", "-lcrypto"], check=True)
    for name, expected in (
            ("backup","VXROOT LP rejected"), ("overlap","VXROOT LP rejected"),
            ("backup_b","VXROOT LP rejected"), ("alias_b","VXROOT LP rejected"),
            ("missing","VXROOT snapshot unavailable"), ("stale","VXROOT digest rejected"),
            ("handoff","VXROOT handoff rejected"), ("tail","VXROOT digest rejected"), ("packaged","VXROOT session verified"),
            ("snapshot","VXROOT session verified")):
        updated = name in ("missing","stale","snapshot","handoff")
        image = super_image(original, updated=updated, fault=name)
        if name=="tail":
            image[(69<<20)-1] ^= 1
        files = {"lib/system.img":image}
        if name=="handoff":
            files["lib/no-handoff"] = b"1"
        if name in ("stale","snapshot","handoff"):
            files["lib/replace.bin"] = bytes(4096) if name=="stale" else original[:4096]
        Path("ram").write_bytes(archive(Path("init").read_bytes(), reader_files=files))
        result = subprocess.run(COMMAND + ["-kernel", "kernel", "-initrd", "ram", "-serial", "stdio",
                                          "-append", "console=ttyAMA0 ro panic=1"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240, check=True)
        text = result.stdout.decode(errors="replace")
        print(name, [s for s in text.splitlines() if "VXROOT" in s], flush=True)
        if name in ("stale","snapshot"):
            steps = ("VXROOT early block served", "VXROOT handoff ready", "VXROOT replacement served", expected)
            require(all(text.count(step)==1 for step in steps) and
                    sorted(steps,key=text.index)==list(steps), "missing snapshot I/O after handoff")
        if name=="handoff":
            require("VXROOT early block served" in text and "VXROOT replacement served" not in text
                    and "VXROOT read-only system" not in text, "continued after handoff failure")
        require(text.count(expected) == 1 and "VXROOT failure" not in text and
                "Kernel panic" not in text and "Power down" in text, "unexpected shutdown")
        require(("event=session_ready" in text) == (name in ("packaged","snapshot")), "unexpected exec")
        require(("OK state=locked generation=0 pid=0 retry=false" in text) == (name in ("packaged","snapshot")),
                "wrong session state")


if __name__ == "__main__":
    run()
