// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. The sole remoteproc must be the software fixture.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include "remote_value.h"
#include "isolation.h"
#include "insert_lab.h"
#include "modules.h"
#ifdef VELOX_ROLE
#include "typec_partner.h"
#endif
#include "remote_session.h"

// Serialize receipts with messages from the loader workqueue.
static int receipt;

static bool fixture(int fd, const char *state) {
    return lab() && isolated() &&
        same_node(fd, "device/driver", "/sys/bus/platform/drivers/velox-fixture") &&
        same_node(fd, "device/of_node", "/sys/firmware/devicetree/base/velox-fixture") &&
        adsp_value(fd, "name", "velox-fixture\n") &&
        adsp_value(fd, "firmware", "velox-fixture.bin\n") &&
        adsp_value(fd, "state", state);
}

static int send_request(int fd, bool start) {
    if (!fixture(fd, start ? "offline\n" : "running\n")) return EPERM;
    int attr = open("/sys/kernel/boot_adsp/boot", O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (attr < 0) return errno;
    ssize_t n = write(attr, start ? "1" : "0", 1);
    if (close(attr) || n != 1) return EIO;
    if (!start) return 0;
    dprintf(receipt, "<6>VXLD queued\n");
    return EINPROGRESS;
}

#ifdef VELOX_CHANNEL
#include "typec_port.h"
static void snapshot(const char *phase) {
    static const struct link_check links[] = {
        {"pmic", "/sys/bus/platform/drivers/pmic_glink",
         "/sys/firmware/devicetree/base/velox-pmic", "/sys/module/pmic_glink"},
        {"channel", "/sys/bus/rpmsg/drivers/pmic_glink_rpmsg",
         "/sys/firmware/devicetree/base/velox-fixture/endpoint", "/sys/module/pmic_glink"},
        {"ucsi", "/sys/bus/platform/drivers/ucsi_glink",
         "/sys/firmware/devicetree/base/velox-pmic/ucsi", "/sys/module/ucsi_glink"}
    };
    enum typec_result port = typec_scan("/sys/class/typec", links+2);
    dprintf(receipt, "<6>VXSN %s %d %d %d %d %d\n", phase, bound_link(links),
            bound_link(links+1), bound_link(links+2), port == TYPEC_BOUND, port == TYPEC_EMPTY);
}
#endif

static void exercise(void) {
    if (mount("sysfs", "/sys", "sysfs", MS_NODEV|MS_NOEXEC|MS_NOSUID, NULL)
        || !lab() || !isolated() || insert_phy("/remote_fixture.ko")) return;
    int fd = open("/sys/class/remoteproc/remoteproc0", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd < 0 || !fixture(fd, "offline\n")) return;
    for (size_t i = 0; i < sizeof drivers/sizeof drivers[0]; i++)
        if (!isolated() || insert_phy(drivers[i])) return;
#ifdef VELOX_CHANNEL
    snapshot("before");
#endif
    struct remote_session s = {REMOTE_NEW, fd, fixture, send_request};
    int result = remote_acquire_wait(&s, 21);
    if (remote_acquire(&s) != EALREADY) return;
    if (!result) {
        dprintf(receipt, "<6>VXLD running\n");
#ifdef VELOX_CHANNEL
        usleep(500000);
        snapshot("active");
#ifdef VELOX_ROLE
        int sw = open("/sys/class/usb_role/velox-role-switch", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        int port = open("/sys/class/typec/port0", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        int role = sw < 0 && port < 0 ? -1 :
                   adsp_value(sw, "role", "device\n") ? 2 :
                   adsp_value(sw, "role", "host\n") ? 1 :
                   adsp_value(sw, "role", "none\n") ? 0 : -2;
        int partner = typec_partner_open("/sys/class/typec", port, "port0");
        dprintf(receipt, "<6>VXROLE %d %d %d %d\n", role,
                adsp_value(port, "data_role", "host [device]\n"),
                adsp_value(port, "power_role", "source [sink]\n"),
                partner >= 0);
        if (partner >= 0) close(partner);
        if (port >= 0) close(port);
        if (sw >= 0) close(sw);
#endif
#endif
        if (remote_release(&s)) return;
#ifdef VELOX_CHANNEL
        snapshot("after");
#endif
        dprintf(receipt, "<6>VXLD released\n");
    } else {
        if (result != ETIMEDOUT || s.phase != REMOTE_PENDING || remote_release(&s) != EPERM) return;
        dprintf(receipt, "<6>VXLD unconfirmed\n");
    }
    if (fixture(fd, "offline\n")) dprintf(receipt, "<6>VXLD offline\n");
    close(fd);
}

int main(void) {
    if (getpid() != 1) return 1;
    receipt = open("/dev/kmsg", O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (receipt >= 0) exercise();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
