// SPDX-License-Identifier: GPL-2.0-only
// No transport leaves the diskless guest. Model one disconnected dual-role port.
#include <linux/rpmsg.h>
#include "rpmsg_internal.h"

struct test_channel {
    struct rpmsg_device dev;
    struct rpmsg_endpoint ept;
    u8 scenario;
    u32 cci;
    u32 message[4];
};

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
    case 0x01: ch->cci = BIT(27); break; // reset complete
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
    case 0x12: ch->cci |= 9 << 8; break; // disconnected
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

static int reply(struct rpmsg_endpoint *ept, void *data, int len)
{
    struct test_channel *ch = container_of(ept, struct test_channel, ept);
    u32 *msg = data;
    u32 answer[16] = {32779, 1, 0x11};

    if (len == 64 && msg[0] == 32779 && msg[1] == 1 && msg[2] == 0x12) {
        if (ch->scenario == 6)
            return control(ch, msg[5] & 0xff);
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
    if (ch->scenario != 6)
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
    ch->scenario = *(u8 *)rp->priv;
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
