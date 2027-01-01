// SPDX-License-Identifier: GPL-2.0-only
// QEMU only. Synthetic data never runs, no memory mappings or hardware operations.
#include <linux/firmware.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/remoteproc.h>

static int load(struct rproc *rp, const struct firmware *fw)
{
    pr_info("VXRP load\n");
    if (fw->size != 1 || fw->data[0] > 1)
        return -EBADMSG;
    *(u8 *)rp->priv = fw->data[0];
    return 0;
}

static int start(struct rproc *rp)
{
    pr_info("VXRP start\n");
    return *(u8 *)rp->priv ? -ETIMEDOUT : 0;
}

static int stop(struct rproc *rp)
{
    pr_info("VXRP stop\n");
    return 0;
}

static const struct rproc_ops ops = { .load = load, .start = start, .stop = stop };

static int attach_fixture(struct platform_device *pdev)
{
    struct rproc *rp;
    int err = -ENOMEM;

    rp = rproc_alloc(&pdev->dev, "velox-fixture", &ops, "velox-fixture.bin", 1);
    if (rp) {
        rp->auto_boot = false;
        err = rproc_add(rp);
        if (!err)
            return 0;
        rproc_free(rp);
    }
    return err;
}

// The vendor loader obtains a reference through the parent platform driver.
static const struct of_device_id matches[] = {
    { .compatible = "velox,remote-fixture" }, {}
};
static struct platform_driver fixture_driver = {
    .driver = { .name = "velox-fixture", .of_match_table = matches },
    .probe = attach_fixture,
};

static int __init register_fixture(void)
{
    struct device_node *node;
    struct platform_device *pdev;
    int err;

    if (!of_machine_is_compatible("linux,dummy-virt"))
        return -ENODEV;
    node = of_find_compatible_node(NULL, NULL, "velox,remote-fixture");
    if (node) {
        of_node_put(node);
        return platform_driver_register(&fixture_driver);
    }
    pdev = platform_device_register_simple("velox-fixture", -1, NULL, 0);
    if (IS_ERR(pdev))
        return PTR_ERR(pdev);
    err = attach_fixture(pdev);
    if (err)
        platform_device_unregister(pdev);
    return err;
}
module_init(register_fixture);
MODULE_LICENSE("GPL");
