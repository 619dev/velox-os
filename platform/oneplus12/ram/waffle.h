// SPDX-License-Identifier: AGPL-3.0-only
// Early diagnostic only. Do not infer physical identity from a QEMU test.
#pragma once
#include <ctype.h>

static bool pineapple_v2(void) {
    static const char expected[] = "qcom,pineapple";
    static const unsigned char soc[] = {0, 0, 2, 45, 0, 2, 0, 0}; // big-endian 557, 131072
    unsigned char buf[64];
    int fd = open("/sys/firmware/devicetree/base/compatible", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    if (n != sizeof expected || memcmp(buf, expected, sizeof expected)) return false;
    fd = open("/sys/firmware/devicetree/base/qcom,msm-id", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    n = read(fd, buf, sizeof buf);
    close(fd);
    return n == sizeof soc && !memcmp(buf, soc, sizeof soc);
}

// Only accept the six values in the reviewed OTA and live USB inventory.
// If the bootloader supplies different keys, stop and inspect the discrepancy.
static bool waffle_config(FILE *f) {
    static const char *const fields[] = {
        "androidboot.hardware = \"qcom\"\n",
        "androidboot.usbcontroller = \"a600000.dwc3\"\n",
        "androidboot.dtb_idx = \"2\"\n",
        "androidboot.dtbo_idx = \"11\"\n",
        "androidboot.prjname = \"22825\"\n",
        "androidboot.slot_suffix = \"_b\"\n"
    };
    bool seen[sizeof fields / sizeof fields[0]] = {false};
    char line[4096];
    while (fgets(line, sizeof line, f)) {
        if (!strchr(line, '\n')) return false;
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
            size_t n = strcspn(fields[i], " ");
            if (strncmp(line, fields[i], n) || !isspace((unsigned char)line[n])) continue;
            if (seen[i] || strcmp(line, fields[i])) return false;
            seen[i] = true;
        }
    }
    if (ferror(f)) return false;
    for (size_t i = 0; i < sizeof seen / sizeof seen[0]; ++i)
        if (!seen[i]) return false;
    return true;
}

static int waffle_log(void) {
    // Use the existing kernel log device supplied by init_boot. No files on disk.
    struct stat st;
    if (lstat("/dev/kmsg", &st) || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(1, 11))
        return -1;
    return open("/dev/kmsg", O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
}

static bool waffle_marker(int fd) {
    static const char msg[] = "<5>VELOX07 waffle pid1 root-ro worker-ready\n";
    ssize_t n = write(fd, msg, sizeof msg - 1);
    close(fd);
    return n == sizeof msg - 1;
}
