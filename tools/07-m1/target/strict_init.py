"""Clang overlay for the diagnostic kernel only. Never change the shared source."""
import hashlib
import json
import os
from pathlib import Path

SOURCE = "85f73c47b95ddf8fd253ab983c453a7cdd1d22d077e5b0bda70867318e80ac68"


def patch(text):
    changes = (
        ("#include <linux/init.h>", "#include <linux/init.h>\n#include <linux/reboot.h>"),
        ("if (init_eaccess(ramdisk_execute_command) != 0) {\n"
         "\t\tramdisk_execute_command = NULL;\n\t\tprepare_namespace();\n\t}",
         'if (!ramdisk_execute_command || strcmp(ramdisk_execute_command, "/velox-init") ||\n'
         '\t    init_eaccess(ramdisk_execute_command) != 0)\n\t\tramdisk_execute_command = NULL;'),
        ("\t\t       ramdisk_execute_command, ret);\n\t}",
         "\t\t       ramdisk_execute_command, ret);\n\t}\n"
         '\tpr_emerg("Velox PID 1 unavailable, refusing fallback\\n");\n'
         '\tkernel_power_off();\n\tpanic("Velox poweroff returned");'),
    )
    for old, new in changes:
        if text.count(old) != 1:
            raise ValueError("unexpected init source: " + old.splitlines()[0])
        text = text.replace(old, new)
    return text


def generate(source, folder):
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE:
        raise ValueError("unreviewed init source")
    text = patch(raw.decode())
    if os.getenv("sealed_entry") == "1":
        from target.entry_files import seal
        text = seal(text, fixture=os.getenv("sealed_receipt") == "1")
    dest = folder / ("velox-init-" + hashlib.sha256(text.encode()).hexdigest())
    dest.mkdir(exist_ok=True)
    replacement = dest / "main.c"
    replacement.write_text(text)
    overlay = dest / "overlay.json"
    overlay.write_text(json.dumps({"version": 0, "use-external-names": False,
                                   "roots": [{"type": "file", "name": str(source),
                                              "external-contents": str(replacement)}]}))
    return overlay


if __name__ == "__main__":
    print(generate(Path("/work/linux/init/main.c"), Path("/tmp")))
