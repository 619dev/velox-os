// SPDX-License-Identifier: AGPL-3.0-only
// Caller must verify exclusive ownership, firmware and processor selection.
#pragma once
#include <sys/mount.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <linux/magic.h>
#include "bound_link.h"

#define ADSP_CONTROL "/sys/kernel/boot_adsp/boot"

// Request read-only access at the mount level from the outset.
static bool adsp_sysfs_mount(void) {
    int fs = fsopen("sysfs", FSOPEN_CLOEXEC);
    if (fs < 0) return false;
    int tree = -1;
    if (!fsconfig(fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0))
        tree = fsmount(fs, FSMOUNT_CLOEXEC, MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID |
                       MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
    int failed = close(fs);
    if (tree < 0) return false;
    bool ok = !failed && !move_mount(tree, "", AT_FDCWD, "/sys", MOVE_MOUNT_F_EMPTY_PATH);
    return !close(tree) && ok;
}

static bool adsp_readonly(void) {
    struct statvfs view;
    struct statfs fs;
    return !statfs(ADSP_CONTROL, &fs) && fs.f_type == SYSFS_MAGIC &&
           !statvfs(ADSP_CONTROL, &view) && (view.f_flag & ST_RDONLY);
}

// Never remount /sys or publish another writable path. Drop the detached
// directory before handing the sole write descriptor to the requester.
static int adsp_control_open(void) {
    struct stat expected, actual;
    errno = 0;
    if (!adsp_readonly() || lstat(ADSP_CONTROL, &expected) || !S_ISREG(expected.st_mode))
        return -1;
    int dir = open_tree(AT_FDCWD, "/sys/kernel/boot_adsp",
                        OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_SYMLINK_NOFOLLOW);
    if (dir < 0) return -1;
    struct mount_attr attr = { .attr_clr = MOUNT_ATTR_RDONLY,
        .attr_set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC };
    int fd = -1;
    if (!mount_setattr(dir, "", AT_EMPTY_PATH, &attr, sizeof attr))
        fd = openat(dir, "boot", O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    int failed = close(dir);
    if (fd < 0) return -1;
    if (failed || fstat(fd, &actual) || expected.st_dev != actual.st_dev ||
        expected.st_ino != actual.st_ino || !adsp_readonly()) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool adsp_direct_denied(void) {
    int direct = open(ADSP_CONTROL, O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if (direct >= 0) { close(direct); return false; }
    return errno == EROFS && adsp_readonly();
}

static int adsp_scoped_request(int fd, bool start, bool (*matches)(int, const char *), int receipt) {
    if (!matches(fd, start ? "offline\n" : "running\n") || !adsp_direct_denied()) return EPERM;
    int attr = adsp_control_open();
    if (attr < 0) return EIO;
    if (!adsp_direct_denied() || !matches(fd, start ? "offline\n" : "running\n")) {
        close(attr);
        return EPERM;
    }
#ifdef VELOX_ROLE_RECEIPT
    if (!start) dprintf(1, "VXQUIET consumers gone\n");
#endif
    if (receipt >= 0) dprintf(receipt, "<6>VXLD scoped %d\n", start);
    ssize_t n = write(attr, start ? "1" : "0", 1);
    if (close(attr) || n != 1 || !adsp_direct_denied()) return EIO;
    if (!start) return 0;
    if (receipt >= 0) dprintf(receipt, "<6>VXLD queued\n");
    return EINPROGRESS;
}
