// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. The sole remoteproc must be the software fixture.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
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
#include "adsp_request.h"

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

static bool direct_denied(void) {
    int direct = open(ADSP_CONTROL, O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (direct >= 0) { close(direct); return false; }
    return errno == EROFS && adsp_readonly();
}

static int send_request(int fd, bool start) {
    if (!fixture(fd, start ? "offline\n" : "running\n") || !direct_denied()) return EPERM;
    int attr = adsp_control_open();
    if (attr < 0) { dprintf(receipt, "<6>VXLD open failed %d\n", errno); return EIO; }
    if (!direct_denied() || !fixture(fd, start ? "offline\n" : "running\n")) {
        close(attr);
        return EPERM;
    }
#ifdef VELOX_ROLE_RECEIPT
    if (!start) dprintf(1, "VXQUIET consumers gone\n");
#endif
    dprintf(receipt, "<6>VXLD scoped %d\n", start);
    ssize_t n = write(attr, start ? "1" : "0", 1);
    if (close(attr) || n != 1 || !direct_denied()) return EIO;
    if (!start) return 0;
    dprintf(receipt, "<6>VXLD queued\n");
    return EINPROGRESS;
}

#ifdef VELOX_CHANNEL
#include "typec_port.h"
static const struct link_check links[] = {
    {"pmic", "/sys/bus/platform/drivers/pmic_glink",
     "/sys/firmware/devicetree/base/velox-pmic", "/sys/module/pmic_glink"},
    {"channel", "/sys/bus/rpmsg/drivers/pmic_glink_rpmsg",
     "/sys/firmware/devicetree/base/velox-fixture/endpoint", "/sys/module/pmic_glink"},
    {"ucsi", "/sys/bus/platform/drivers/ucsi_glink",
     "/sys/firmware/devicetree/base/velox-pmic/ucsi", "/sys/module/ucsi_glink"}
};

static void snapshot(const char *phase) {
    enum typec_result port = typec_scan("/sys/class/typec", links+2);
    dprintf(receipt, "<6>VXSN %s %d %d %d %d %d\n", phase, bound_link(links),
            bound_link(links+1), bound_link(links+2), port == TYPEC_BOUND, port == TYPEC_EMPTY);
}
#endif

#ifdef VELOX_ROLE_RECEIPT
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include "usb_startup.h"

static bool channel_valid(void *context) {
    return fixture(*(int *)context, "running\n") && bound_link(links) && bound_link(links+1);
}

static enum usb_sample usb_role_sample(void) {
    const char *role = "/sys/class/usb_role/velox-role-switch/role";
    enum typec_result port = typec_scan("/sys/class/typec", links+2);
    if (port == TYPEC_EMPTY) return USB_PENDING;
    if (port != TYPEC_BOUND) return USB_REJECT;
    if (adsp_value(AT_FDCWD, role, "device\n")) return USB_READY;
    if (!adsp_value(AT_FDCWD, role, "none\n")) return USB_REJECT;
    dprintf(1, "VXWAIT port without device role\n");
    return USB_PENDING;
}

// Keep the same remote processor and Type-C partner through the last frame.
static int processor_fd, partner_fd;
static bool virtual_model(void) {
    if (!fixture(processor_fd, "running\n") || !bound_link(links) || !bound_link(links+1) ||
        typec_scan("/sys/class/typec", links+2) != TYPEC_BOUND ||
        !adsp_value(AT_FDCWD, "/sys/class/usb_role/velox-role-switch/role", "device\n"))
        return false;
    int port = open("/sys/class/typec/port0", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    if (port < 0) return false;
    int current = typec_partner_open("/sys/class/typec", port, "port0");
    struct stat a, b;
    bool ok = current >= 0 && !fstat(current, &a) && !fstat(partner_fd, &b) &&
              a.st_dev == b.st_dev && a.st_ino == b.st_ino &&
              adsp_value(port, "data_role", "host [device]\n") &&
              adsp_value(port, "power_role", "source [sink]\n");
    if (current >= 0) close(current);
    close(port);
    return ok;
}

#define VELOX_BOARD_USB_TEST
#define VELOX_LIVE_UART_TEST
#include "udc.h"

// Only the software UDC in the diskless fixture. Keep ConfigFS bound so
// the parent must detect a real controller state change and unbind itself.
static bool disconnect_dummy(size_t frame) {
    const char *root = "/sys/class/udc";
    const char *name = "dummy_udc.0";
    if (!lab() || !virtual_model() || !isolated() || !udc_check(root, name, true)) return false;
    int tree = open_tree(AT_FDCWD, "/sys/class/udc/dummy_udc.0", OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC);
    if (tree < 0) return false;
    struct mount_attr attr = {.attr_clr = MOUNT_ATTR_RDONLY,
        .attr_set = MOUNT_ATTR_NOSUID|MOUNT_ATTR_NODEV|MOUNT_ATTR_NOEXEC};
    int fd = -1;
    if (!mount_setattr(tree, "", AT_EMPTY_PATH, &attr, sizeof attr))
        fd = openat(tree, "soft_connect", O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    int failed = close(tree);
    if (fd < 0) return false;
    struct stat expected, actual;
    bool ok = !failed && !lstat("/sys/class/udc/dummy_udc.0/soft_connect", &expected) &&
              !fstat(fd, &actual) && S_ISREG(actual.st_mode) && expected.st_dev == actual.st_dev &&
              expected.st_ino == actual.st_ino && direct_denied() && udc_check(root, name, true);
    if (ok) {
        dprintf(1, "VXCUT before %zu\n", frame);
        ok = write(fd, "disconnect", 10) == 10;
    }
    return !close(fd) && ok;
}

#include "acm_lab.h"

#include "usb_teardown.h"

static bool usb_quiet(void) {
    return isolated() && acm_absent("/sys/class/tty/ttyGS0") &&
           acm_absent("/sys/class/tty/ttyACM0") &&
           (acm_absent("/sys/class/udc/dummy_udc.0") || dummy_idle());
}

static struct usb_teardown teardown = {.quiescent = usb_quiet};

#ifdef VELOX_DETACH_TEST
#include <sys/syscall.h>

static bool typec_empty(void) {
    DIR *dir = opendir("/sys/class/typec");
    if (!dir) return false;
    bool empty = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { empty = !errno; break; }
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) break;
    }
    return !closedir(dir) && empty;
}

static bool remove_test_module(int fd, const char *name) {
    char path[128];
    snprintf(path, sizeof path, "/sys/module/%s/refcnt", name);
    if (!lab() || !channel_valid(&fd) || !direct_denied() || !usb_quiet() ||
        !adsp_value(AT_FDCWD, path, "0\n")) return false;
    dprintf(1, "VXDET removing %s\n", name);
    if (syscall(SYS_delete_module, name, O_NONBLOCK)) {
        dprintf(1, "VXDET failed %d\n", errno);
        return false;
    }
    snprintf(path, sizeof path, "/sys/module/%s", name);
    return acm_absent(path) && channel_valid(&fd);
}

static bool detach_ucsi(int fd) {
    // Only the dummy controller lab, with the software remote still running.
#ifdef VELOX_UCSI_OBSERVER
    const char *mask = "/sys/module/velox_ucsi_status/parameters/result";
    const char *pending = "0\n", *confirmed = "1\n";
#else
    const char *mask = "/sys/module/remote_fixture/parameters/notifications_off";
    const char *pending = "N\n", *confirmed = "Y\n";
#endif
    if (teardown.started != teardown.removed || !bound_link(links+2) ||
        !adsp_value(AT_FDCWD, mask, pending)) return false;
#ifdef VELOX_DRAIN_TEST
    if (!remove_test_module(fd, "dwc3_msm") ||
        !remove_test_module(fd, "wcd_usbss_i2c") ||
        !remove_test_module(fd, "oplus_chg_v2")) return false;
#endif
    if (!bound_link(links+2) || !remove_test_module(fd, "ucsi_glink") ||
        !acm_absent("/sys/bus/platform/drivers/ucsi_glink") ||
        !typec_empty() || !channel_valid(&fd) || !usb_quiet()) return false;
    if (!adsp_value(AT_FDCWD, mask, confirmed)) {
#ifdef VELOX_UCSI_OBSERVER
        if (adsp_value(AT_FDCWD, mask, "-116\n")) dprintf(1, "VXOBS stale\n");
        if (adsp_value(AT_FDCWD, mask, "-107\n")) dprintf(1, "VXOBS refused\n");
        if (adsp_value(AT_FDCWD, mask, "-110\n")) dprintf(1, "VXOBS timeout\n");
#endif
        dprintf(1, "VXDET stop withheld\n");
        return false;
    }
#ifdef VELOX_UCSI_OBSERVER
    dprintf(1, "VXOBS write acknowledged\n");
#endif
    dprintf(1, "VXDET removed while running\n");
    return true;
}
#endif

static bool deliver(int processor, int partner, bool ready) {
    processor_fd = processor;
    partner_fd = partner;
    if (!ready || !virtual_model()) {
        dprintf(1, "VXUSB role unavailable\n");
        return true;
    }
    if (mount("tmpfs", "/run", "tmpfs", MS_NODEV|MS_NOSUID|MS_NOEXEC, "size=1m,mode=0700"))
        return false;
    teardown.started = true;
    bool removed;
    const char *result = acm_lab_cleanup("live", &removed);
    teardown.removed = !umount("/run") && removed && dummy_idle();
    if (!teardown.removed || !virtual_model()) return false;
    dprintf(1, "VXUSB %s\n", result);
    return true;
}
#endif

static bool legacy;

bool loader_lab_mount(void) {
    legacy = getenv("LEGACY_SYSFS") != NULL;
    if (legacy) {
        if (mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NODEV|MS_NOEXEC|MS_NOSUID, NULL)) return false;
    } else if (!adsp_sysfs_mount()) return false;
    if (!lab() || !isolated()) return false;
    receipt = open("/dev/kmsg", O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    return receipt >= 0;
}

void loader_lab_exercise(void) {
#ifdef VELOX_SEALED_RECEIPT
    if (!lab() || !isolated() || insert_phy("/adsp_guard.ko")) return;
#endif
    if (!lab() || !isolated() || insert_phy("/remote_fixture.ko")) return;
    int fd = open("/sys/class/remoteproc/remoteproc0", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd < 0 || !fixture(fd, "offline\n")) return;
    for (size_t i = 0; i < sizeof drivers/sizeof drivers[0]; i++)
        if (!isolated() || insert_phy(drivers[i])) return;
    if (legacy) {
        if (!direct_denied()) return;
        int attr = adsp_control_open();
        if (attr >= 0) { close(attr); return; }
        if (errno == EROFS && fixture(fd, "offline\n") && direct_denied())
            dprintf(receipt, "<6>VXLD legacy read-only\n");
        return;
    }
#ifdef VELOX_CHANNEL
    snapshot("before");
#endif
    struct remote_session s = {REMOTE_NEW, fd, fixture, send_request};
    int result = remote_acquire_wait(&s, 21);
    if (remote_acquire(&s) != EALREADY) return;
    if (!result) {
        dprintf(receipt, "<6>VXLD running\n");
#ifdef VELOX_CHANNEL
#ifdef VELOX_ROLE_RECEIPT
        bool ready = usb_wait_ready(21, usb_role_sample, channel_valid, &fd);
#else
        usleep(500000);
#endif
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
#ifdef VELOX_ROLE_RECEIPT
#ifdef VELOX_DRAIN_TEST
        processor_fd = fd;
        partner_fd = partner;
        if (!channel_valid(&fd) || !bound_link(links+2)) return;
        // dwc3_msm hooks endpoint initialization and assumes DWC3 objects.
        // Finish creating dummy endpoints before that global hook exists.
        if (ready && (!virtual_model() || insert_phy("/cdc-acm.ko") ||
                      !virtual_model() || insert_phy("/dummy_hcd.ko") || !dummy_idle())) return;
        for (size_t i = 0; i < sizeof late/sizeof late[0]; ++i)
            if (!channel_valid(&fd) || !usb_quiet() || insert_phy(late[i])) return;
#endif
        if (!deliver(fd, partner, ready)) return;
#endif
        if (partner >= 0) close(partner);
        if (port >= 0) close(port);
        if (sw >= 0) close(sw);
#endif
#endif
#ifdef VELOX_ROLE_RECEIPT
#ifdef VELOX_DETACH_TEST
        if (!detach_ucsi(fd)) return;
#endif
        if (usb_remote_release(&s, &teardown)) return;
#else
        if (remote_release(&s)) return;
#endif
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
