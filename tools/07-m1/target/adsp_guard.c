// SPDX-License-Identifier: GPL-2.0-only
// Resolve through the target firmware loader, including higher-priority paths.
// Never request a processor start or call PAS.
#include <crypto/sha2.h>
#include <linux/firmware.h>
#include <linux/module.h>
#include <linux/of.h>

struct part { const char *name; size_t size; u8 digest[SHA256_DIGEST_SIZE]; };
#include "expected.h"

static int __init validate_adsp(void)
{
    unsigned int i;

    static_assert(ARRAY_SIZE(parts) == 56);
#ifdef VELOX_BOARD_ADSP_ENTRY
    // The replay substitutes board compatibility but keeps QEMU's root model.
    struct device_node *root = of_find_node_by_path("/");
    const char *model;
    bool guest = root && !of_property_read_string(root, "model", &model) &&
                 !strcmp(model, "linux,dummy-virt");
    of_node_put(root);
    if (!guest)
#else
    if (!of_machine_is_compatible("linux,dummy-virt"))
#endif
        return -ENODEV;
    for (i = 0; i < ARRAY_SIZE(parts); ++i) {
        const struct firmware *fw;
        const struct part *p = &parts[i];
        u8 digest[SHA256_DIGEST_SIZE];
        int ret = request_firmware_direct(&fw, p->name, NULL);

        if (!ret) {
            if (fw->size != p->size) {
                ret = -EINVAL;
            } else {
                sha256(fw->data, fw->size, digest);
                if (memcmp(digest, p->digest, sizeof(digest)))
                    ret = -EBADMSG;
            }
            release_firmware(fw);
        }
        if (ret) {
            pr_info("VXFW reject %s %d\n", p->name, ret);
            return ret;
        }
    }
    pr_info("VXFW matched %zu\n", ARRAY_SIZE(parts));
    return 0;
}
module_init(validate_adsp);
MODULE_LICENSE("GPL");
