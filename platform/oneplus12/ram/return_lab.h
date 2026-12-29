// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. A previous console always disarms the restart.
#pragma once
#if !defined(VELOX_PHY_TEST) || defined(VELOX_WAFFLE_PROBE)
#error Return testing requires the dedicated virtual USB fixture
#endif

static int return_fd = -1;
static const char *expected_result;
static char receipt[128];

static const char *arm_return(const char *mode, unsigned long flags) {
    if (!mode || !lab() || !isolated()) return "reject return platform";
    if (!strcmp(mode, "ready")) expected_result = "worker complete";
    else if (!strcmp(mode, "missing")) expected_result = "reject exec";
    else if (!strcmp(mode, "fifo")) expected_result = "reject readiness";
    else if (!strcmp(mode, "stall")) expected_result = "reject worker timeout";
    else if (!strcmp(mode, "wait-board")) expected_result = "stopped before charger";
    else return "reject return mode";
    const char *token = getenv("RETURN_ID");
    if (!token || strlen(token) != 32 || strspn(token, "0123456789abcdef") != 32)
        return "reject return token";
    snprintf(receipt, sizeof receipt, "VXRETURN %s %s\n", token, expected_result);
    if (mkdir("/logs", 0700) || mount("pstore", "/logs", "pstore", flags|MS_RDONLY, NULL))
        return "reject return pstore";
    int fd = open("/logs/console-ramoops-0", O_RDONLY|O_NOFOLLOW);
    if (fd >= 0) {
        static char data[262145];
        size_t n = 0;
        while (n < sizeof data) {
            ssize_t r = read(fd, data+n, sizeof data-n);
            if (r < 0) { close(fd); return "reject previous read"; }
            if (!r) break;
            n += r;
        }
        close(fd);
        const char *first = memmem(data, n, "VXRETURN ", 9);
        if (n == sizeof data || !first || memmem(data, n, receipt, strlen(receipt)) != first ||
            memmem(first+1, n-(size_t)(first+1-data), "VXRETURN ", 9))
            return "reject previous receipt";
        return "previous result confirmed";
    }
    if (errno != ENOENT || access("/sys/bus/platform/drivers/ramoops/70000000.ramoops", F_OK))
        return "reject return console";
    if (umount("/logs")) return "reject return mount";
    struct stat st;
    if (lstat("/dev/kmsg", &st) || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(1, 11))
        return "reject return kmsg";
    return_fd = open("/dev/kmsg", O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    return return_fd < 0 ? "reject return log" : NULL;
}

static void finish_return(const char *result) {
    if (return_fd < 0) return;
    if (!strcmp(result, expected_result) && isolated() && lab() &&
        write(return_fd, receipt, strlen(receipt)) == (ssize_t)strlen(receipt)) {
        close(return_fd);
        dprintf(1, "VELOX07 restart requested\n");
        reboot(RB_AUTOBOOT);
        dprintf(1, "VELOX07 reject restart\n");
    } else {
        close(return_fd);
        dprintf(1, "VELOX07 reject return result\n");
    }
}
