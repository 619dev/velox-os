// SPDX-License-Identifier: AGPL-3.0-only
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include "bound_link.h"
#include "isolation.h"
#include "insert_lab.h"
#include "remote_session.h"
#include "remote_value.h"

#define FIXTURE "/sys/devices/platform/velox-fixture"
#define CLASS "/sys/class/remoteproc"

static bool matches(int fd, const char *state) {
    return lab() && isolated() && same_node(fd, "device", FIXTURE) &&
           same_node(fd, "subsystem", CLASS) &&
           same_node(fd, ".", FIXTURE "/remoteproc/remoteproc0") &&
           adsp_value(fd, "name", "velox-fixture\n") &&
           adsp_value(fd, "firmware", "velox-fixture.bin\n") &&
           adsp_value(fd, "state", state);
}

static int request(int fd, bool start) {
    if (!matches(fd, start ? "offline\n" : "running\n")) return EPERM;
    int attr = openat(fd, "state", O_WRONLY|O_NOFOLLOW|O_CLOEXEC);
    if (attr < 0) return errno;
    const char *cmd = start ? "start" : "stop";
    ssize_t n = write(attr, cmd, strlen(cmd));
    int err = n < 0 ? errno : ((size_t)n == strlen(cmd) ? 0 : EIO);
    close(attr);
    return err;
}

static void exercise(void) {
    if (mount("sysfs", "/sys", "sysfs", MS_NODEV|MS_NOEXEC|MS_NOSUID, NULL)
        || !lab() || !isolated() || insert_phy("/remote_fixture.ko")) return;
    int fd = open(CLASS "/remoteproc0", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd < 0 || !matches(fd, "offline\n")) return;
    struct remote_session session = {REMOTE_NEW, fd, matches, request};
    int err = remote_acquire(&session);
    dprintf(1, "VXRP acquire %d\n", err);
    if (remote_acquire(&session) != EALREADY) return;
    if (err) {
        if (remote_release(&session) != EPERM) return;
    } else {
        struct remote_session second = {REMOTE_NEW, fd, matches, request};
        if (remote_acquire(&second) != EBUSY || remote_release(&second) != EPERM) return;
        if (remote_release(&session) || remote_release(&session) != EPERM) return;
    }
    if (matches(fd, "offline\n")) dprintf(1, "VXRP offline\n");
    close(fd);
}

int main(void) {
    if (getpid() != 1) return 1;
    exercise();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
