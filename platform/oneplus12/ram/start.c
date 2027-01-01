// SPDX-License-Identifier: AGPL-3.0-only
// Standalone early userspace exercise. QEMU only, no modules or Android init.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include "isolation.h"
#ifdef VELOX_LIVE_UART_TEST
#include "live_uart_lab.h"
#endif
#ifdef VELOX_BOARD_SUPPLIER_TEST
#ifndef VELOX_LIVE_UART_TEST
#error Only the virtual board overlay may exercise supplier loading
#endif
static bool supplier_fixture(void) { return virtual_model(); }
#include "suppliers_lab.h"
#include "acm_prepare_lab.h"
#endif
#ifdef VELOX_PHY_TEST
#include "phy_lab.h"
#endif
#if defined(VELOX_ACM_TEST) || defined(VELOX_BOARD_USB_TEST)
#include "acm_lab.h"
#endif
#ifdef VELOX_WAFFLE_PROBE
#include "waffle.h"
static int log_fd = -1;
#endif

#ifdef VELOX_RETURN_TEST
#include "return_lab.h"
#endif

// A stuck worker must not strand PID 1. Even SIGKILL may be delayed by kernel I/O.
static int wait_worker(pid_t pid, int *status, unsigned milliseconds) {
    struct timespec start, now;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return -1;
    for (;;) {
        pid_t done = waitpid(pid, status, WNOHANG);
        if (done == pid) return 1;
        if (done < 0 && errno != EINTR) return -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        if ((now.tv_sec-start.tv_sec)*1000000000LL + now.tv_nsec-start.tv_nsec >=
            milliseconds*1000000LL) return 0;
        usleep(10000);
    }
}

static int worker(void) {
    if (getppid() != 1 || setgroups(0, NULL) || setgid(65534) || setuid(65534)) return 1;
#ifdef VELOX_RETURN_TEST
    if (getenv("CASE") && !strcmp(getenv("CASE"), "fifo"))
        return mkfifo("/run/ready", 0600) ? 1 : 0;
    if (getenv("CASE") && !strcmp(getenv("CASE"), "stall")) {
        dprintf(1, "TEST worker stalled\n");
        for (;;) pause();
    }
#endif
    int fd = open("/run/ready", O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
    if (fd < 0 || write(fd, "ready\n", 6) != 6 || close(fd)) return 1;
    return 0;
}

// Virtual machine only. Never read or clear an Android log.
static const char *warm_boot(unsigned long flags) {
    static const char marker[] = "VELOX07 pid1 warm-check";
    if (mkdir("/logs", 0700) || mount("pstore", "/logs", "pstore", flags|MS_RDONLY, NULL))
        return "reject pstore";
    int fd = open("/logs/console-ramoops-0", O_RDONLY|O_NOFOLLOW);
    if (fd >= 0) {
        static char buf[262144];
        size_t used = 0;
        while (used < sizeof buf) {
            ssize_t n = read(fd, buf + used, sizeof buf - used);
            if (n < 0) return "reject read";
            if (!n) break;
            used += n;
        }
        close(fd);
        return memmem(buf, used, marker, sizeof marker - 1) ? "warm marker recovered" : "reject marker";
    }
    if (errno != ENOENT || mknod("/dev/kmsg", S_IFCHR|0600, makedev(1, 11)))
        return "reject kmsg";
    fd = open("/dev/kmsg", O_WRONLY|O_NOFOLLOW);
    if (fd < 0 || write(fd, marker, sizeof marker - 1) != sizeof marker - 1)
        return "reject write";
    close(fd);
    dprintf(1, "VELOX07 warm restart requested\n");
    reboot(RB_AUTOBOOT);
    return "reject reboot";
}

// The split-boot lab keeps Android /init as data. Never execute it.
static const char *split_inputs(unsigned long flags, bool board) {
    struct stat st;
    if (lstat("/init", &st))
        return board && errno == ENOENT ? "reject missing init" : "reject split inputs";
    // Shape check only. Neither size authenticates Android init or permits executing it.
    bool known_init = st.st_size == 3436376;
#ifdef VELOX_WAFFLE_PROBE
    if (board && st.st_size == 603072) known_init = true; // observed modified init_boot_b
#endif
    if (!S_ISREG(st.st_mode) || !known_init ||
        lstat("/velox-init", &st) || !S_ISREG(st.st_mode)) return "reject split inputs";
    if (mount("proc", "/proc", "proc", flags|MS_RDONLY, NULL)) return "reject proc mount";
    FILE *f = fopen("/proc/bootconfig", "r");
    const char *error = "reject split inputs";
    if (f) {
        if (board) {
#ifdef VELOX_WAFFLE_PROBE
            error = waffle_config(f);
#endif
        } else {
            char line[256];
            bool hardware = false, usb = false;
            while (fgets(line, sizeof line, f)) {
                if (!strcmp(line, "androidboot.hardware = \"qcom\"\n")) hardware = true;
                if (!strcmp(line, "androidboot.usbcontroller = \"a600000.dwc3\"\n")) usb = true;
            }
            if (!ferror(f) && hardware && usb) error = NULL;
        }
        if (fclose(f)) error = "reject config read";
    } else if (board) error = "reject config open";
    return umount("/proc") ? "reject proc cleanup" : error;
}

static const char *start(const char *entry) {
    const unsigned long flags = MS_NODEV|MS_NOSUID|MS_NOEXEC;
    if (mount("sysfs", "/sys", "sysfs", flags|MS_RDONLY, NULL)) return "reject platform";
    bool board = !lab();
#ifdef VELOX_WAFFLE_PROBE
    if (board && (strcmp(entry, "/velox-init") || !pineapple_v2())) return "reject platform";
#else
    if (board) return "reject platform";
#endif
    bool storage_ok = isolated();
#ifdef VELOX_WAFFLE_PROBE
    // Report isolation failures even without a serial console. Only open
    // the checked kernel log device after the platform and storage probes.
    if (board && (log_fd = waffle_log()) < 0) return "reject log device";
    if (board && !waffle_run_valid(getenv("VELOX_RUN"))) return "reject run id";
#endif
    if (!storage_ok) return "reject storage";
    const char *mode = board ? NULL : getenv("CASE");
#ifdef VELOX_RETURN_TEST
    const char *prior = arm_return(mode, flags);
    if (prior) return prior;
#endif
    if (mode && !strcmp(mode, "warm")) return warm_boot(flags);
    bool split = !strcmp(entry, "/velox-init");
    if (split) {
        const char *error = split_inputs(flags, board);
        if (error) return error;
    }
    if (mkdir("/run", 0755) || mount("/", "/", NULL, MS_BIND|MS_REC, NULL) ||
        mount(NULL, "/", NULL, MS_REMOUNT|MS_BIND|MS_RDONLY|MS_NOSUID|MS_NODEV, NULL) ||
        chdir("/") || chroot(".") || chdir("/")) return "reject root";
    if (open("/write-test", O_CREAT|O_EXCL|O_WRONLY, 0600) >= 0 || errno != EROFS)
        return "reject writable-root";
    if (mount("tmpfs", "/run", "tmpfs", flags, "size=1m,mode=0700,uid=65534") ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return "reject runtime";
    if (split || (mode && !strcmp(mode, "vendor"))) {
        struct stat st;
        if (lstat("/lib/modules/modules.load", &st) || !S_ISREG(st.st_mode) || st.st_size != 1652)
            return "reject vendor";
    }
    pid_t pid = fork();
    if (pid < 0) return "reject fork";
    if (!pid) {
        execl(mode && !strcmp(mode, "missing") ? "/missing" : entry, "worker", "run", NULL);
        _exit(127);
    }
    int status;
    int done = wait_worker(pid, &status, 3000);
    if (done <= 0) {
        if (kill(pid, SIGKILL) || wait_worker(pid, &status, 500) != 1)
            return "reject worker cleanup";
        if (umount("/run")) return "reject cleanup";
        return done ? "reject wait" : "reject worker timeout";
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) {
        if (umount("/run")) return "reject cleanup";
        if (!WIFEXITED(status)) return "reject wait";
        return WEXITSTATUS(status) == 127 ? "reject exec" : "reject worker";
    }
    char buf[7];
    struct stat ready;
    int fd = open("/run/ready", O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    bool valid = fd >= 0 && !fstat(fd, &ready) && S_ISREG(ready.st_mode) &&
                 ready.st_uid == 65534 && ready.st_size == 6 &&
                 read(fd, buf, sizeof buf) == 6 && !memcmp(buf, "ready\n", 6);
    if (fd >= 0 && close(fd)) valid = false;
    if (!valid) return umount("/run") ? "reject cleanup" : "reject readiness";
#ifdef VELOX_ACM_TEST
    if (!split || board || !isolated()) return "reject acm platform";
    const char *result = acm_lab(mode ? mode : "");
    if (!isolated() || umount("/run")) return "reject cleanup";
    return result;
#endif
    if (!isolated() || umount("/run")) return "reject cleanup";
#ifdef VELOX_PHY_TEST
    if (!split || board || !mode) return "reject phy platform";
#ifdef VELOX_RETURN_TEST
    if (!strcmp(mode, "ready")) return "worker complete";
#endif
    return phy_lab(mode);
#endif
#ifdef VELOX_WAFFLE_PROBE
#ifdef VELOX_BOARD_SUPPLIER_TEST
    if (board) {
        if (!supplier_fixture()) return "reject supplier model";
        if (!load_stage(early_files, ELEMENTS(early_files))) return "reject early modules";
#ifdef VELOX_MEASURED_SUPPLIERS
        if (!same_node(AT_FDCWD, "/sys/bus/platform/drivers/qcom,spmi-sdam/module",
                       "/sys/module/nvmem_qcom_spmi_sdam") ||
            !same_node(AT_FDCWD, "/sys/bus/platform/drivers/msm-eud/module", "/sys/module/eud"))
            return "reject supplier registration";
        dprintf(1, "PHY SDAM and EUD registered\n");
#endif
        const char *stop = wait_suppliers();
        if (!strcmp(stop, "stopped before charger") && !prepare_acm_lab())
            return "reject unbound acm";
        return stop;
    }
#else
#ifdef VELOX_BOARD_USB_TEST
    if (board && !virtual_model()) return "reject USB model";
#endif
    if (board) return "board checks complete";
#endif
#endif
    if (split) return "pid1 split bootconfig root-ro tmpfs worker-ready";
    if (mode && !strcmp(mode, "vendor")) return "pid1 vendor-present root-ro tmpfs worker-ready";
    return "pid1 root-ro tmpfs worker-ready";
}

int main(int argc, char **argv) {
    if (getpid() != 1) return argc == 2 && !strcmp(argv[1], "run") ? worker() : 1;
    const char *entry = argc ? argv[0] : "";
    const char *result = !strcmp(entry, "/init") || !strcmp(entry, "/velox-init")
                         ? start(entry) : "reject entry";
#ifdef VELOX_WAFFLE_PROBE
    if (log_fd >= 0 && !waffle_marker(log_fd, result)) result = "reject kmsg";
#endif
    dprintf(1, "VELOX07 %s\n", result);
#ifdef VELOX_RETURN_TEST
    finish_return(result);
#endif
#ifdef VELOX_WAFFLE_PROBE
#ifdef VELOX_LIVE_UART_TEST
    if (!strcmp(result, "board checks complete")) {
#ifdef VELOX_BOARD_USB_TEST
        // The worker's tmpfs was already detached before the board marker.
        bool mounted = virtual_model() && isolated() &&
                       !mount("tmpfs", "/run", "tmpfs", MS_NODEV|MS_NOSUID|MS_NOEXEC, "size=1m,mode=0700");
        const char *usb = mounted ? acm_lab("live") : "reject USB runtime";
        if (mounted && umount("/run")) usb = "reject USB cleanup";
        dprintf(1, "VXUSB %s\n", usb);
        bool confirmed = !strcmp(usb, "live acm verified");
#else
        bool confirmed = live_uart_lab(getenv("VELOX_RUN"));
#endif
        dprintf(1, "VXUART %s\n", confirmed ? "complete" : "failed");
        if (!confirmed) result = "reject live receipt";
    }
#endif
    // Opt-in, single-download diagnostic. Never select a slot or a boot mode.
    // Any rejected input (including log failure) keeps the normal poweroff.
    const char *trial = getenv("VELOX_RUN");
    const char *request = getenv("VELOX_RETURN");
    const char *receipt = getenv("VELOX_PMSG");
    if (!strcmp(result, "board checks complete") && trial && request &&
        waffle_run_valid(trial) && !strcmp(trial, request) && isolated() &&
        (!receipt || (!strcmp(receipt, trial) && waffle_receipt(trial))))
        reboot(RB_AUTOBOOT);
#endif
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
