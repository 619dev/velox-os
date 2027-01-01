// SPDX-License-Identifier: GPL-2.0-only
// No transport leaves the diskless guest. Model one dual-role port.
#include <linux/delay.h>
#include <linux/rpmsg.h>
#include <linux/usb/role.h>
#include "rpmsg_internal.h"

struct test_channel {
    struct rpmsg_device dev;
    struct rpmsg_endpoint ept;
    struct work_struct rebind;
    u8 scenario;
    unsigned int resets;
    u32 cci;
    u32 message[4];
};

// The synthetic switch lives for the lifetime of the diskless guest.
static int set_role(struct usb_role_switch *sw, enum usb_role role)
{
    pr_info("VXSW role %u\n", role);
    return 0;
}

static struct device *switch_parent;

static int switch_probe(struct platform_device *pdev)
{
    switch_parent = &pdev->dev;
    pr_info("VXSW probed\n");
    return 0;
}

static const struct of_device_id switch_match[] = {
    { .compatible = "velox,role-switch" }, {}
};

static struct platform_driver switch_driver = {
    .driver = { .name = "velox-role-switch", .of_match_table = switch_match },
    .probe = switch_probe,
};

static int add_switch(void)
{
    struct usb_role_switch_desc desc = {
        .name = "velox", .set = set_role,
        .allow_userspace_control = true,
    };
    struct usb_role_switch *sw;

    if (!switch_parent)
        return -ENODEV;
    desc.fwnode = dev_fwnode(switch_parent);
    sw = usb_role_switch_register(switch_parent, &desc);

    if (IS_ERR(sw))
        return PTR_ERR(sw);
    pr_info("VXSW registered\n");
    return 0;
}

// UCSI 1.2 control at offset 8. Respond to the initialization subset only.
static int control(struct test_channel *ch, u8 cmd)
{
    struct rpmsg_endpoint *ept = &ch->ept;
    u32 ack[4] = {32779, 1, 0x12};
    u32 notify[6] = {32779, 1, 0x13};
    int ret;

    memset(ch->message, 0, sizeof(ch->message));
    ch->cci = BIT(31); // command complete
    switch (cmd) {
    case 0x01:
        if (ch->scenario == 11 && ++ch->resets == 2) {
            ret = add_switch();
            if (ret)
                return ret;
        }
        ch->cci = BIT(27);
        break;
    case 0x04: ch->cci = BIT(29); break; // acknowledgement
    case 0x05: break; // notification mask
    case 0x06: // capability, one connector
        ch->cci |= 16 << 8;
        ch->message[1] = 1;
        ch->message[3] = 0x01200000;
        break;
    case 0x07: // connector capability, DRP with source and sink
        ch->cci |= 2 << 8;
        ch->message[0] = 0x0304;
        break;
    case 0x12:
        if (ch->scenario == 13) {
            pr_info("VXCH status held\n");
            msleep(250);
        }
        ch->cci |= 9 << 8;
        // Flags start at byte 2. DFP with data, DFP power only, or UFP.
        if (ch->scenario >= 7 && ch->scenario != 12) {
            u32 flags = BIT(3) | 1; // connected, default current

            flags |= ch->scenario == 9 ? BIT(14) | BIT(4) : BIT(13);
            if (ch->scenario != 8 && ch->scenario < 14)
                flags |= BIT(5);
            ch->message[0] = flags << 16;
        }
        break;
    default:
        pr_err("VXCH unknown command %u\n", cmd);
        return -EINVAL;
    }
    pr_info("VXCH command %u\n", cmd);
    ret = ept->cb(ept->rpdev, ack, sizeof(ack), ept->priv, ept->rpdev->dst);
    if (ret || cmd == 0x01)
        return ret;
    notify[3] = ch->cci;
    return ept->cb(ept->rpdev, notify, sizeof(notify), ept->priv, ept->rpdev->dst);
}

// PID 1 removes the driver synchronously. Deferred probe workers also
// clear the mask before a retry, which cannot count as a removal receipt.
static bool notifications_off;
module_param(notifications_off, bool, 0444);

// The transmitter holds rpdev_sem for reading. Reprobe on a worker so
// the driver's remove callback can acquire it for writing after send returns.
static void rebind_channel(struct work_struct *work)
{
    struct test_channel *ch = container_of(work, struct test_channel, rebind);
    struct device *dev = &ch->dev.dev;
    int err = device_reprobe(dev);

    pr_info("VXCH reprobe %d\n", err);
    put_device(dev);
}

static int reply(struct rpmsg_endpoint *ept, void *data, int len)
{
    struct test_channel *ch = container_of(ept, struct test_channel, ept);
    u32 *msg = data;
    u32 answer[16] = {32779, 1, 0x11};

    if (len == 64 && msg[0] == 32779 && msg[1] == 1 && msg[2] == 0x12) {
        if (ch->scenario >= 6) {
            bool disable = msg[5] == 5 && !msg[6];
            int ret;

            if (disable && ch->scenario == 15 && current->pid == 1) {
                pr_info("VXDET write accepted without ack\n");
                return 0;
            }
            if (disable && ch->scenario == 14 && current->pid == 1) {
                pr_info("VXDET notifications refused\n");
                return -ENOTCONN;
            }
            ret = control(ch, msg[5] & 0xff);

            if (!ret && (msg[5] & 0xff) == 5 && current->pid == 1) {
                WRITE_ONCE(notifications_off, disable);
                if (disable) {
                    pr_info("VXDET notifications disabled\n");
                    if (ch->scenario == 16) {
                        get_device(&ch->dev.dev);
                        if (!schedule_work(&ch->rebind))
                            put_device(&ch->dev.dev);
                    }
                }
            }
            return ret;
        }
        pr_info("VXCH write refused\n");
        return -ENOTCONN;
    }
    if (len != 12 || memcmp(msg, answer, 12)) {
        pr_err("VXCH unexpected\n");
        return -EINVAL;
    }
    if (ch->scenario == 3) {
        pr_info("VXCH read refused\n");
        return -ENOTCONN;
    }
    if (ch->scenario >= 5)
        answer[3] = 0x0120;
    answer[4] = ch->cci;
    memcpy(answer + 7, ch->message, sizeof(ch->message));
    if (ch->scenario < 6)
        pr_info("VXCH version %u\n", answer[3]);
    return ept->cb(ept->rpdev, answer, sizeof(answer), ept->priv, ept->rpdev->dst);
}

static void destroy_endpoint(struct rpmsg_endpoint *ept)
{
    pr_info("VXCH removed\n");
}

static const struct rpmsg_endpoint_ops endpoint_ops = {
    .destroy_ept = destroy_endpoint, .send = reply, .trysend = reply,
};

static struct rpmsg_endpoint *create_endpoint(struct rpmsg_device *dev,
        rpmsg_rx_cb_t cb, void *priv, struct rpmsg_channel_info info)
{
    struct test_channel *ch = container_of(dev, struct test_channel, dev);
    struct rpmsg_endpoint *ept = &ch->ept;

    mutex_init(&ept->cb_lock);
    kref_init(&ept->refcount);
    ept->ops = &endpoint_ops;
    ept->addr = info.src;
    ept->rpdev = dev;
    ept->cb = cb;
    ept->priv = priv;
    pr_info("VXCH created\n");
    return ept;
}

static const struct rpmsg_device_ops channel_ops = { .create_ept = create_endpoint };
static struct rpmsg_channel_info address = { .name = "PMIC_RTR_ADSP_APPS", .src = 7, .dst = 8 };

static void release_channel(struct device *dev)
{
    of_node_put(dev->of_node);
    kfree(container_of(dev, struct test_channel, dev.dev));
}

static int add_channel(struct rproc *rp)
{
    struct test_channel *ch = kzalloc(sizeof(*ch), GFP_KERNEL);
    struct rpmsg_device *dev;

    if (!ch)
        return -ENOMEM;
    INIT_WORK(&ch->rebind, rebind_channel);
    ch->scenario = *(u8 *)rp->priv;
    if (ch->scenario >= 7) {
        int err = platform_driver_register(&switch_driver);

        if (err) {
            kfree(ch);
            return err;
        }
    }
    if ((ch->scenario >= 7 && ch->scenario <= 9) || ch->scenario == 12 || ch->scenario == 13 || ch->scenario >= 14) {
        int err = add_switch();

        if (err) {
            kfree(ch);
            return err;
        }
    }
    dev = &ch->dev;
    dev->dev.parent = &rp->dev;
    dev->dev.release = release_channel;
    dev->dev.of_node = of_find_node_by_path("/velox-fixture/endpoint");
    if (!dev->dev.of_node) {
        kfree(ch);
        return -ENODEV;
    }
    strscpy(dev->id.name, address.name, sizeof(dev->id.name));
    dev->src = address.src;
    dev->dst = address.dst;
    dev->ops = &channel_ops;
    dev->little_endian = true;
    return rpmsg_register_device(dev);
}
