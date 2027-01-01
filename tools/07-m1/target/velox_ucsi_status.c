// SPDX-License-Identifier: GPL-2.0-only
// Keep the outcome readable after ucsi_glink leaves. No reset or write interface.
#include <linux/module.h>
#include <linux/atomic.h>

static atomic_t outcome = ATOMIC_INIT(0);

void velox_ucsi_finish(int result);
void velox_ucsi_finish(int result)
{
    /* Multiple removals cannot be attributed to the one expected device. */
    if (atomic_cmpxchg(&outcome, 0, result < 0 ? result : 1))
        atomic_set(&outcome, -EALREADY);
}
EXPORT_SYMBOL_GPL(velox_ucsi_finish);

static int get_result(char *buf, const struct kernel_param *kp)
{
    return scnprintf(buf, PAGE_SIZE, "%d\n", atomic_read(&outcome));
}

static const struct kernel_param_ops result_ops = { .get = get_result };
module_param_cb(result, &result_ops, NULL, 0444);
MODULE_LICENSE("GPL");
