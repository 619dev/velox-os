# SPDX-License-Identifier: AGPL-3.0-only
"""Patch a disposable copy only, after verifying the exact Linux source."""
from pathlib import Path

from builtin.check import digest
from device import require

SOURCE = "9590e4a0b065491c6dc54825ddbe4090cbe9ce0c6401900987f811e0dc408775"
ENTRY = "void __init __no_sanitize_address setup_arch(char **cmdline_p)"
PSCI = "\tif (acpi_disabled)\n\t\tpsci_dt_init();\n\telse\n\t\tpsci_acpi_init();"


def patch(text):
    require(text.count(ENTRY) == text.count(PSCI) == 1, "different setup sequence")
    hook = Path(__file__).with_suffix(".c").read_text()
    return text.replace(ENTRY, hook+"\n"+ENTRY).replace(PSCI, """\tif (acpi_disabled) {
\t\tif (!psci_dt_init())
\t\t\tvx_after_psci();
\t} else {
\t\tpsci_acpi_init();
\t}""")


if __name__ == "__main__":
    path = Path("/work/linux/arch/arm64/kernel/setup.c")
    require(digest(path.read_bytes()) == SOURCE, "different source")
    path.write_text(patch(path.read_text()))
