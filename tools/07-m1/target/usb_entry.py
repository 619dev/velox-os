# SPDX-License-Identifier: AGPL-3.0-only
"""Generate the two measured manifests for the embedded USB entry."""
import json
from pathlib import Path

from ram.verify import require
from target.phy import MODULES, PROVIDERS, SUPPLIERS, CONTROLLER
from target.stages import plan, measured_plan, header
from usb_rails import rail_header


def record(name):
    return json.loads(Path("/record", name + ".json").read_text())


def generate(folder):
    early = plan(MODULES, PROVIDERS, SUPPLIERS, CONTROLLER)
    require(list(early) == record("phy")["early_order"] and
            list(CONTROLLER) == record("phy")["controller_modules"], "changed USB module order")
    early = measured_plan(early, record("usb-suppliers"))
    audit = record("usb-resources")
    evidence = record("controller-trees"), record("usb-bindings")
    (folder / "rails.h").write_text(rail_header(audit, record("usb-rails")))
    (folder / "stages.h").write_text(header(early, CONTROLLER, record("crdroid-bindings"),
                                            audit, record("crdroid-pins"), measured=evidence))


if __name__ == "__main__":
    generate(Path("/tmp"))
