"""Build a Clang overlay for ram.o only. Never edit the shared kernel tree."""
import hashlib
import json
from pathlib import Path

SOURCE = "263c0c0a71e3518041fae7c221914aae802eefd1113936ffd6c3eefe612c86a7"
WRITE = "return persistent_ram_write_user(cxt->mprz, buf, record->size);"
BODY = """ret = persistent_ram_write_user(cxt->mprz, buf, record->size);
		/* Velox diagnostic PID 1 writes one receipt to the cached RAM ring.
		 * Cover the header and data even if a write wrapped. Do not clean
		 * an ioremap, unrelated reserved memory, or a failed write.
		 */
		if (ret == 63 && record->size == 63 && current->pid == 1 &&
		    cxt->memtype == 2 && cxt->mprz->size == SZ_2M &&
		    pfn_valid(cxt->mprz->paddr >> PAGE_SHIFT)) {
			unsigned long base = (unsigned long)cxt->mprz->vaddr;

			dcache_clean_pop(base, base + cxt->mprz->size);
			pr_notice("Velox pmsg cache clean complete\\n");
		}
		return ret;"""


def generate(source, folder):
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SOURCE:
        raise ValueError("unreviewed ramoops source")
    text = raw.decode().replace('#include "internal.h"',
                                '#include <asm/cacheflush.h>\n#include <linux/sizes.h>\n#include "internal.h"')
    guard = "if (!cxt->mprz)"
    if text.count(WRITE) != 1 or text.count(guard) != 1:
        raise ValueError("unexpected pmsg writer")
    text = text.replace(guard, "int ret;\n\n\t\t" + guard).replace(WRITE, BODY)
    # Include the modified content digest in the compile command for Kbuild.
    dest = folder / ("velox-pmsg-" + hashlib.sha256(text.encode()).hexdigest())
    dest.mkdir(exist_ok=True)
    replacement = dest / "ram.c"
    replacement.write_text(text)
    overlay = dest / "overlay.json"
    overlay.write_text(json.dumps({"version": 0, "use-external-names": False,
                                   "roots": [{"type": "file", "name": str(source),
                                              "external-contents": str(replacement)}]}))
    return overlay


if __name__ == "__main__":
    print(generate(Path("/work/linux/fs/pstore/ram.c"), Path("/tmp")))
