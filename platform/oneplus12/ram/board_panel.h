// SPDX-License-Identifier: AGPL-3.0-only
// Dedicated strict PID 1 profile. Never combine display with USB or VKMS.
#pragma once
#if defined(VELOX_BOARD_USB_ENTRY) || defined(VELOX_LIVE_UART_TEST) || defined(EMBED_FRAME) || defined(VELOX_PHY_TEST) || defined(VELOX_ACM_TEST) || defined(VELOX_RETURN_TEST)
#error Incompatible panel profile
#endif
#include <sys/syscall.h>
#include "board_card.h"
#include "driver_guard.h"
#include "panel_selection.h"
#include "rail_check.h"
#include "panel_order.h"
#if defined(SYNTHETIC_PANEL) == defined(VELOX_PANEL_CANDIDATE)
#error Select exactly one display environment
#endif
#include "iris_links.h"
#include "receipt_present.h"
#ifdef VELOX_PANEL_REBIND
#include "receipt_rebind.h"
#endif
#ifdef VELOX_PANEL_STOP
#include "panel_key.h"
#endif

#ifdef VELOX_GENERIC_PANEL_ID
#include "iris_files.h"
#endif

enum { PANEL_INPUT, PANEL_LOAD, PANEL_PROJECT, PANEL_BIND, PANEL_DRIVER, PANEL_CARD, PANEL_FRAME,
#ifdef VELOX_GENERIC_PANEL_ID
       PANEL_FIRMWARE,
#endif
       PANEL_DONE };

static bool panel_value(const char *path, const char *expected, bool newline) {
    int fd = open(path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return false;
    char buf[514];
    ssize_t count = read(fd, buf, sizeof buf);
    size_t length = strlen(expected);
    return !close(fd) && count > 0 && (size_t)count == length + newline &&
           !memcmp(buf, expected, length) && (!newline || buf[length] == '\n');
}

// The DSI driver calls is_project(), which uses SMEM rather than bootconfig.
static bool panel_project(void) {
    if (mount("proc", "/proc", "proc", MS_NODEV|MS_NOEXEC|MS_NOSUID|MS_RDONLY, NULL)) return false;
    bool ok = panel_value("/proc/oplusVersion/prjName", "22825", false);
    return !umount("/proc") && ok;
}

static bool panel_inputs(char values[2][512]) {
#ifdef SYNTHETIC_PANEL
    // The board identity fixture retains QEMU's model and peripherals.
    int fd = open("/sys/firmware/devicetree/base/model", O_RDONLY|O_CLOEXEC);
    char model[32];
    if (fd < 0) return false;
    ssize_t n = read(fd, model, sizeof model);
    if (close(fd) || n != sizeof("linux,dummy-virt") ||
        memcmp(model, "linux,dummy-virt", sizeof("linux,dummy-virt"))) return false;
#endif
    if (mount("proc", "/proc", "proc", MS_NODEV|MS_NOEXEC|MS_NOSUID|MS_RDONLY, NULL)) return false;
    FILE *f = fopen("/proc/cmdline", "r");
    char line[4096];
    bool ok = f && fgets(line, sizeof line, f) && strchr(line, '\n') && fgetc(f) == EOF &&
              !ferror(f) && panel_pair(line, PRIMARY_VALUE, SECONDARY_VALUE, values);
    if (f && fclose(f)) ok = false;
    return !umount("/proc") && ok;
}

static bool panel_ready(void) {
    _Static_assert(sizeof(iris_links)/sizeof(*iris_links) == 5, "unexpected Iris dependencies");
    return board_card() && !iris_missing(iris_links, true);
}

static bool panel_show(void) {
    if (!panel_ready() || !isolated() ||
        mount("tmpfs", "/run", "tmpfs", MS_NOSUID|MS_NOEXEC, "size=64k,mode=0700")) return false;
    int fd = -1;
    if (!mknod("/run/card", S_IFCHR|0600, makedev(226, 0)))
        fd = open("/run/card", O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
#ifdef VELOX_GENERIC_PANEL_ID
    const char *id = VELOX_GENERIC_PANEL_ID;
#else
    const char *id = getenv("VELOX_RUN");
#endif
    bool ok = fd >= 0 && !fstat(fd, &st) && S_ISCHR(st.st_mode) &&
              st.st_rdev == makedev(226, 0) && panel_ready() && isolated() &&
              !drmSetClientCap(fd, DRM_CLIENT_CAP_ATOMIC, 1) &&
#ifdef VELOX_PANEL_REBIND
              isolated();
    if (ok) {
        uint16_t code = (uint16_t)strtoul(id+28, NULL, 16);
        dprintf(1, "VXPANEL exact mode rebind\n");
        ok = receipt_rebind_splash(fd, code);
    }
#else
              receipt_splash(fd, (uint16_t)strtoul(id+28, NULL, 16));
#endif
    if (ok) ok = !sleep(5);
    if (fd >= 0 && close(fd)) ok = false;
    return !umount("/run") && ok && isolated();
}

// Probe completion can trail finit_module. Require all seven links in the
// same pass, and never retry loading a module or touch an unbound display.
static bool panel_suppliers(void) {
    _Static_assert(sizeof(required)/sizeof(*required) == 5, "unexpected display dependencies");
    _Static_assert(sizeof(panel_rails)/sizeof(*panel_rails) == 8, "unexpected display rails");
    unsigned missing = 0;
    int rails = 0;
#if defined(VELOX_PANEL_STOP) && defined(VELOX_PANEL_CANDIDATE)
    // Allow a two-second hold while late suppliers bind. Return immediately on success.
    const unsigned retries = 80;
#else
    const unsigned retries = 20;
#endif
    for (unsigned attempt = 0; attempt <= retries; ++attempt) {
        if (!isolated()) return false;
        missing = iris_missing(iris_links, false) << 5;
        for (unsigned j = 0; j < 5; ++j)
            if (!bound_link(&required[j])) missing |= 1u << j;
        rails = rail_count("/sys/class/regulator", panel_rails, 8);
        if (rails < 0) return false;
        if (!missing && rails == 8) return true;
        if (attempt < retries) usleep(50000);
    }
    dprintf(1, "VXPANEL rails %d\n", rails);
    dprintf(1, "VXPANEL missing suppliers %02x\n", missing);
    return false;
}

static int panel_worker(void) {
    char values[2][512], args[1052];
    if (close(log_fd) || !isolated() || !panel_inputs(values)) return PANEL_INPUT;
#ifdef VELOX_GENERIC_PANEL_ID
    if (!iris_files()) return PANEL_FIRMWARE;
    dprintf(1, "VXIRIS checked 6\n");
#endif
    int length = snprintf(args, sizeof args, "dsi_display0=%s%s%s", values[0],
                          values[1][0] ? " dsi_display1=" : "", values[1]);
    if (length < 0 || (size_t)length >= sizeof args) return PANEL_INPUT;
#if defined(VELOX_PANEL_STOP) && defined(VELOX_PANEL_CANDIDATE)
    bool watching = false;
#endif
    for (size_t i = 0; i < sizeof(files)/sizeof(*files); ++i) {
        bool final = i+1 == sizeof(files)/sizeof(*files);
        if (final != !strcmp(files[i], "/panel.ko") || !isolated()) return PANEL_LOAD;
#if defined(VELOX_PANEL_STOP) && defined(SYNTHETIC_PANEL)
        if (i == 10 && getenv("CASE") && !strcmp(getenv("CASE"), "key-stop") &&
            !panel_watch(-2)) return PANEL_LOAD;
#endif
        if (final) {
            if (!panel_project()) return PANEL_PROJECT;
#if defined(VELOX_PANEL_STOP) && defined(VELOX_PANEL_CANDIDATE)
            // Probe completion may trail module insertion. Require a valid
            // observer before the final driver even if the early probe missed.
            if (!watching && !panel_watch(panel_key_open())) return PANEL_BIND;
            dprintf(1, "VXPANEL key ready\n");
#endif
            if (!panel_suppliers()) return PANEL_BIND;
#if defined(VELOX_PANEL_STOP) && defined(SYNTHETIC_PANEL)
            if (!panel_watch(panel_key_open())) return PANEL_BIND;
#endif
        }
        int fd = open(files[i], O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        if (fd < 0) return PANEL_LOAD;
        int rc = syscall(SYS_finit_module, fd, final ? args : "", 0);
        if (close(fd) || rc || !isolated()) return PANEL_LOAD;
        dprintf(1, "VXBOARD loaded %s\n", files[i]);
#if defined(VELOX_PANEL_STOP) && defined(VELOX_PANEL_CANDIDATE)
        if (!strcmp(files[i], "/lib/modules/pinctrl-spmi-gpio.ko")) {
            int key = panel_key_open();
            if (key >= 0) {
                if (!panel_watch(key)) return PANEL_BIND;
                watching = true;
                dprintf(1, "VXPANEL key early\n");
            }
        }
#endif
    }
    for (unsigned i = 0; i < 2; ++i) {
        char path[64];
        snprintf(path, sizeof path, "/sys/module/msm_drm/parameters/dsi_display%u", i);
        if (!panel_value(path, values[i], true)) return PANEL_DRIVER;
    }
    for (int i = 0; i < 50; ++i) {
        if (panel_ready()) return panel_show() ? PANEL_DONE : PANEL_FRAME;
        usleep(100000);
    }
    return PANEL_CARD;
}

static const char *board_panel_boot(void) {
#ifdef VELOX_GENERIC_PANEL_ID
    if (getenv("VELOX_RUN") || getenv("VELOX_PANEL") || getenv("VELOX_USB") ||
        getenv("VELOX_RETURN") || getenv("VELOX_PMSG") || !waffle_run_valid(VELOX_GENERIC_PANEL_ID))
        return "reject panel request";
#else
    const char *run = getenv("VELOX_RUN"), *request = getenv("VELOX_PANEL");
    if (!run || !waffle_run_valid(run) || !request || strcmp(request, run) ||
        getenv("VELOX_USB") || getenv("VELOX_RETURN") || getenv("VELOX_PMSG"))
        return "reject panel request";
#endif
#ifdef VELOX_PANEL_STOP
    if (pipe2(panel_stop_pipe, O_CLOEXEC|O_NONBLOCK)) return "reject stop pipe";
#ifdef VELOX_GENERIC_PANEL_ID
    panel_checkpoint(log_fd, "dispatch");
#endif
    int stage = guarded_until(panel_worker, PANEL_DONE, 30000, panel_stop_pipe[0]);
    close(panel_stop_pipe[0]);
    close(panel_stop_pipe[1]);
    if (stage == DRIVER_CANCELLED) return "stop volume down";
#else
    int stage = guarded_load(panel_worker, PANEL_DONE, 30000);
#endif
    static const char *const status[] = {
        "reject panel selection", "reject panel modules", "reject panel project",
        "reject panel suppliers",
        "reject panel parameters", "reject panel card", "reject panel frame",
#ifdef VELOX_GENERIC_PANEL_ID
        "reject Iris firmware",
#endif
        "panel committed"
    };
    if (stage == DRIVER_TIMEOUT) return "reject driver timeout";
    return stage < 0 ? "reject panel worker" : status[stage];
}
