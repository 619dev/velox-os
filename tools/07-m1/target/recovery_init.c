// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt experiment only. Never include this wrapper in phone builds.
#define main velox_main
#include "/project/platform/oneplus12/ram/start.c"
#undef main

static bool virt_only(void) {
    const unsigned long flags = MS_NODEV|MS_NOSUID|MS_NOEXEC|MS_RDONLY;
    if (mount("sysfs", "/sys", "sysfs", flags, NULL)) return false;
    int fd = open("/sys/firmware/devicetree/base/model", O_RDONLY|O_CLOEXEC);
    char model[32];
    bool ok = fd >= 0 && read(fd, model, sizeof model) == sizeof("linux,dummy-virt")
              && !memcmp(model, "linux,dummy-virt", sizeof("linux,dummy-virt"))
              && pineapple_v2() && isolated();
    if (fd >= 0 && close(fd)) ok = false;
    return !umount("/sys") && ok;
}

static bool executable(const char *path, off_t length) {
    struct stat st;
    return !lstat(path, &st) && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           (st.st_mode & 07222) == 0200 && (st.st_mode & 0100) && st.st_size == length;
}

int main(int argc, char **argv) {
    if (getpid() != 1) return velox_main(argc, argv);
    if (argc == 1 && !strcmp(argv[0], "/init") && virt_only()) {
        struct stat st;
        bool missing = lstat("/system/bin/recovery", &st) && errno == ENOENT;
        if (missing && lstat("/system/bin/init", &st) && errno == ENOENT)
            return velox_main(argc, argv);
        // Only the pinned full 12.11 recovery archive in the isolated guest.
        if (executable("/system/bin/recovery", 2850000) &&
            executable("/system/bin/init", 2468872) && executable("/orig", 3436376)) {
            dprintf(1, "VXRECOVERY stock first stage requested\n");
            execv("/orig", argv);
        }
    }
    dprintf(1, "VXRECOVERY rejected\n");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
