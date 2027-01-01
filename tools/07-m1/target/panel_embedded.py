# SPDX-License-Identifier: AGPL-3.0-only
"""Build a v4 display entry and replay it on virt before any local export."""
from pathlib import Path
import subprocess

from target.iris import FILES


def build(files, options, vendor, *, board=False, candidate=False):
    if candidate:
        from target.panel_candidate import check_program
        check_program(Path("velox-init").read_bytes())
    entries = ["dir /sys 0755 0 0", "dir /dev 0755 0 0", "dir /lib 0755 0 0",
               "dir /lib/firmware 0755 0 0", "nod /dev/console 0600 0 0 c 5 1",
               "nod /dev/kmsg 0600 0 0 c 1 11", "file /velox-init /tmp/velox-init 0500 0 0"]
    modules = ["panel.ko"] if board else ["panel.ko", "iris_probe.ko", "vkms.ko"]
    for name in modules + ["lib/firmware/"+f for f in FILES]:
        entries.append(f"file /{name} /tmp/{name} 0400 0 0")
    Path("/work/velox.list").write_text("\n".join(entries)+"\n")
    subprocess.run(["bash", "/project/tools/07-m1/target/panel_kernel"], check=True)
    from target.panel_split import replay
    report, payload = replay(files, options, vendor, board=board)
    if candidate:
        from target.panel_candidate import export
        export(report, payload)
