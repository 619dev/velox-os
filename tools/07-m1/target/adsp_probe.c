// SPDX-License-Identifier: GPL-2.0-only
// Diskless virt only. Never initialize PAS or start a remote processor.
#include <linux/crc32.h>
#include <linux/firmware.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/soc/qcom/mdt_loader.h>
#include <linux/vmalloc.h>

struct part { const char *name; size_t size; u32 crc; };
struct image { const char *name; phys_addr_t base; size_t size; u32 crc; };
#include "expected.h"

static int __init check_adsp(void)
{
    typeof(&qcom_mdt_load_no_init) load;
    const struct firmware *fw;
    unsigned int i;
    int ret;

    if (!of_machine_is_compatible("linux,dummy-virt"))
        return -ENODEV;
    for (i = 0; i < ARRAY_SIZE(parts); i++) {
        ret = request_firmware(&fw, parts[i].name, NULL);
        if (!ret) {
            if (fw->size != parts[i].size)
                ret = -EINVAL;
            else if ((crc32_le(~0U, fw->data, fw->size) ^ ~0U) != parts[i].crc)
                ret = -EBADMSG;
            release_firmware(fw);
        }
        if (ret) {
            pr_info("VXMDT reject %s %d\n", parts[i].name, ret);
            return ret;
        }
    }
    pr_info("VXMDT ready %zu\n", ARRAY_SIZE(parts));
    load = symbol_get(qcom_mdt_load_no_init);
    if (!load)
        return -ENOSYS;
    for (i = 0; i < ARRAY_SIZE(images); i++) {
        const struct image *img = &images[i];
        phys_addr_t base = 0;
        void *memory = vmalloc(img->size);
        if (!memory) {
            ret = -ENOMEM;
            break;
        }
        memset(memory, 0xa5, img->size);
        ret = request_firmware(&fw, img->name, NULL);
        if (!ret) {
            ret = load(NULL, fw, img->name, 0, memory, img->base, img->size, &base);
            release_firmware(fw);
            if (!ret && (base != img->base ||
                (crc32_le(~0U, memory, img->size) ^ ~0U) != img->crc))
                ret = -EBADMSG;
        }
        vfree(memory);
        if (ret)
            break;
        pr_info("VXMDT matched %s\n", img->name);
    }
    symbol_put(qcom_mdt_load_no_init);
    return ret;
}
module_init(check_adsp);
MODULE_LICENSE("GPL");
