# SPDX-License-Identifier: AGPL-3.0-only
"""Keep boot reservations through shutdown in the short-lived diagnostic only."""
from pathlib import Path

from builtin.check import digest
from device import require
from target.panel_fix import once

SOURCE = "9c0493cbebdf3cee7c49f412839247211650a7191723da32447aa1a4b5849fbe"


def patch(raw):
    require(digest(raw) == SOURCE, "unexpected SDE source")
    text = raw.decode()
    start = text.index("static int _sde_kms_release_shared_buffer(")
    end = text.index("static int _sde_kms_one2one_mem_map_ipcc_reg(", start)
    text = text[:start] + text[end:]
    text = once(text, """		rc = _sde_kms_release_shared_buffer(splash->splash_buf_base,
				splash->splash_buf_size, splash->ramdump_base,
				splash->ramdump_size);""",
                """		/* Diagnostic only. Leave boot pages reserved until poweroff. */""")
    require(all(s not in text for s in ("memblock_free(", "free_reserved_page(",
                                        "_sde_kms_release_shared_buffer")), "unexpected release")
    guard = text[text.index("static int _sde_kms_splash_mem_put("):
                 text.index("static int _sde_kms_unmap_all_splash_regions(")]
    require(guard.index("splash->ref_cnt--;") < guard.index("if (!splash->ref_cnt)") <
            guard.index("mmu->funcs->one_to_one_unmap(mmu,") < guard.index("splash->splash_buf_base = 0;")
            < guard.index("splash->splash_buf_size = 0;"), "lost IOMMU teardown")
    return text


def check_embedded(data, lab):
    require(len(data) == lab["stripped_bytes"] and lab["memblock_free_imported"] is False and
            digest(data) == "9ad84a97fc7e19c4f18062ee8e55d9ed15da03f02ab57e1c7eccb95662fadf97",
            "different stripped retained module")


if __name__ == "__main__":
    path = Path("msm/sde/sde_kms.c")
    path.write_text(patch(path.read_bytes()))
