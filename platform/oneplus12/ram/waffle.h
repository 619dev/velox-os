// SPDX-License-Identifier: AGPL-3.0-only
// Early diagnostic only. Do not infer physical identity from a QEMU test.
#pragma once
#include <ctype.h>

// Require a complete pair from one profile. The extra byte makes a longer
// property distinguishable from a matching prefix, even on a short buffer.
static bool pineapple_v2(void) {
    static const char ota[] = "qcom,pineapple";
    static const char live[] = "qcom,pineapple-mtp\0qcom,pineapple\0"
                               "qcom,pineapplep-mtp\0qcom,pineapplep\0qcom,mtp";
    static const unsigned char soc[] = {0, 0, 2, 45, 0, 2, 0, 0, 0, 0, 2, 65, 0, 2, 0, 0};
    unsigned char buf[sizeof live + 1];
    int fd = open("/sys/firmware/devicetree/base/compatible", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    size_t expected;
    if (n == sizeof ota && !memcmp(buf, ota, sizeof ota)) expected = 8;
    else if (n == sizeof live && !memcmp(buf, live, sizeof live)) expected = sizeof soc;
    else return false;
    fd = open("/sys/firmware/devicetree/base/qcom,msm-id", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    n = read(fd, buf, sizeof buf);
    close(fd);
    return n >= 0 && (size_t)n == expected && !memcmp(buf, soc, expected);
}

// Only accept the six values in the reviewed OTA and live USB inventory.
// If the bootloader supplies different keys, stop and inspect the discrepancy.
static const char *waffle_config(FILE *f) {
    static const char *const fields[] = {
        "androidboot.hardware = \"qcom\"\n",
        "androidboot.usbcontroller = \"a600000.dwc3\"\n",
        "androidboot.dtb_idx = \"2\"\n",
#ifdef VELOX_SLOT_A_LAB
        "androidboot.dtbo_idx = \"5\"\n",
#else
        "androidboot.dtbo_idx = \"11\"\n",
#endif
        "androidboot.prjname = \"22825\"\n",
#if defined(VELOX_OTA_SLOT_A) && (!defined(VELOX_GENERIC_PANEL_ID) || defined(VELOX_SLOT_A_LAB))
#error OTA slot A needs the full 12.11 generic panel profile
#endif
#if defined(VELOX_SLOT_A_LAB) || defined(VELOX_OTA_SLOT_A)
        "androidboot.slot_suffix = \"_a\"\n"
#else
        "androidboot.slot_suffix = \"_b\"\n"
#endif
    };
    static const char *const mismatch[] = {
        "reject hardware", "reject usb controller", "reject base dt",
        "reject overlay", "reject project", "reject slot"
    };
    _Static_assert(sizeof fields == sizeof mismatch, "missing diagnostic");
    bool seen[sizeof fields / sizeof fields[0]] = {false};
    char line[4096];
    while (fgets(line, sizeof line, f)) {
        if (!strchr(line, '\n')) return "reject config line";
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
            size_t n = strcspn(fields[i], " ");
            if (strncmp(line, fields[i], n) || !isspace((unsigned char)line[n])) continue;
            if (seen[i]) return "reject duplicate key";
            if (strcmp(line, fields[i])) return mismatch[i];
            seen[i] = true;
        }
    }
    if (ferror(f)) return "reject config read";
    for (size_t i = 0; i < sizeof seen / sizeof seen[0]; ++i)
        if (!seen[i]) return "reject missing key";
    return NULL;
}

static int waffle_log(void) {
    // Accept only the kernel log device in the unpacked RAM filesystem.
    struct stat st;
    if (lstat("/dev/kmsg", &st) || !S_ISCHR(st.st_mode) || st.st_rdev != makedev(1, 11))
        return -1;
    return open("/dev/kmsg", O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
}

// Optional correlation label supplied via the kernel's init environment.
// Never copy an unvalidated string into kmsg. This is not authentication.
static bool waffle_run_valid(const char *id) {
    return !id || (strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32);
}

#ifdef VELOX_GENERIC_PANEL_ID
// PID 1 owns these best-effort checkpoints. A missing console must never
// enable a driver, change the shutdown path or substitute a caller's label.
static void panel_checkpoint(int fd, const char *stage) {
    if (!waffle_run_valid(VELOX_GENERIC_PANEL_ID)) return;
    char msg[96];
    int n = snprintf(msg, sizeof msg, "<5>VELOX07 panel stage %s run=%s\n",
                     stage, VELOX_GENERIC_PANEL_ID);
    if (n > 0 && (size_t)n < sizeof msg) {
        ssize_t written = write(fd, msg, (size_t)n);
        (void)written;
    }
}
#endif

static bool waffle_marker(int fd, const char *result) {
    const char *status = result;
    if (!strcmp(result, "board checks complete")) status = "root-ro worker-ready";
    if (!strcmp(result, "reject missing init")) status = "missing external init";
#ifdef VELOX_GENERIC_PANEL_ID
    const char *id = VELOX_GENERIC_PANEL_ID;
#else
    const char *id = getenv("VELOX_RUN");
#endif
    if (!waffle_run_valid(id)) id = NULL;
    char msg[128];
    int len = snprintf(msg, sizeof msg, "<5>VELOX07 waffle pid1 %s%s%s\n",
                       status, id ? " run=" : "", id ? id : "");
    bool ok = len > 0 && (size_t)len < sizeof msg && write(fd, msg, (size_t)len) == len;
    close(fd);
    return ok;
}

// Optional receipt in the ramoops user-message ring. No devtmpfs, no disk
// node and no reads of previous messages. The worker has already exited.
#if !defined(VELOX_PANEL_CANDIDATE) && !defined(VELOX_GENERIC_INIT)
static bool waffle_receipt(const char *trial) {
    char buf[96];
    int fd = open("/sys/module/ramoops/parameters/pmsg_size", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf);
    if (close(fd) || n != 8 || memcmp(buf, "2097152\n", 8)) return false;

    // The kernel dynamically allocates this character major at registration.
    fd = open("/sys/class/pmsg/pmsg0/dev", O_RDONLY|O_CLOEXEC);
    if (fd < 0) return false;
    n = read(fd, buf, sizeof buf - 1);
    if (close(fd) || n < 4 || n > 6) return false;
    buf[n] = 0;
    size_t digits = strspn(buf, "0123456789");
    if (!digits || digits + 3 != (size_t)n || buf[0] == '0' || strcmp(buf + digits, ":0\n"))
        return false;
    dev_t dev = makedev(strtoul(buf, NULL, 10), 0);
    if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID|MS_NOEXEC, "size=64k,mode=0700"))
        return false;
    bool ok = false;
    if (!mknod("/run/pmsg0", S_IFCHR|0200, dev)) {
        fd = open("/run/pmsg0", O_WRONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if (fd >= 0) {
            struct stat st;
            int len = snprintf(buf, sizeof buf, "VELOX07 pmsg worker-ready run=%s\n", trial);
            ok = !fstat(fd, &st) && S_ISCHR(st.st_mode) && st.st_rdev == dev &&
                 len > 0 && (size_t)len < sizeof buf && isolated() && write(fd, buf, len) == len;
            if (close(fd)) ok = false;
        }
    }
    return !umount("/run") && ok;
}
#endif
