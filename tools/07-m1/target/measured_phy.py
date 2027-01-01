# SPDX-License-Identifier: AGPL-3.0-only
"""Diskless registration control, separate from the board binding experiment."""
import json
from pathlib import Path
import subprocess

from target.phy import COMMAND, prepare, validate


def run():
    measured = json.loads(Path("/record/usb-suppliers.json").read_text())
    plan = prepare(measured=measured)
    report = dict(native_boot_verified=False, physical_usb_verified=False, controller_bound=False,
                  matching_references=plan["matching_references"], cases={})
    for mode in ("staged", "wait-board"):
        log = Path(mode + ".log")
        subprocess.run(COMMAND + ["-kernel", "/target/Image", "-initrd", "test.initrd",
                                  "-serial", "file:" + str(log), "-append",
                                  f"console=ttyAMA0 ro panic=1 CASE={mode}"], check=True, timeout=90)
        text = log.read_text(errors="replace")
        evidence = validate(text, "target", mode, measured=measured)
        report["cases"][mode] = dict(result=evidence["result"], loaded=text.count("PHY /lib/modules/"),
                                    registered_checks=text.count("DRIVER "), missing_checks=text.count("WAIT "),
                                    diagnostics=evidence["diagnostics"])
    Path("report.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    run()
