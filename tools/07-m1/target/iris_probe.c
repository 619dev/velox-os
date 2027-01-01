// SPDX-License-Identifier: GPL-2.0-only
// Diskless virt test only. Check bytes through the same kernel firmware API as Iris.
#include <linux/crc32.h>
#include <linux/firmware.h>
#include <linux/module.h>
#include <linux/of.h>

static const struct {
    const char *name;
    size_t size;
    u32 crc;
} files[] = {
#include "expected.h"
};

static int __init check_iris(void)
{
    unsigned int i;
    if (!of_machine_is_compatible("linux,dummy-virt"))
        return -ENODEV;
    for (i = 0; i < ARRAY_SIZE(files); i++) {
        const struct firmware *fw;
        int ret = request_firmware(&fw, files[i].name, NULL);
        bool ok;

        if (ret)
            return ret;
        ok = fw->size == files[i].size &&
             (crc32_le(~0U, fw->data, fw->size) ^ ~0U) == files[i].crc;
        release_firmware(fw);
        if (!ok)
            return -EBADMSG;
        pr_info("VXIRIS matched %u\n", i);
    }
    return 0;
}
module_init(check_iris);
MODULE_LICENSE("GPL");
