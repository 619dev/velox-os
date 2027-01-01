// SPDX-License-Identifier: AGPL-3.0-only
// Module registration controls are restricted to a diskless QEMU guest.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include "rail_check.h"
#include "isolation.h"
#include "insert_lab.h"
#include "stages.h"
#include "rails.h"
#include "combined.h"
#define ELEMENTS(a) (sizeof(a)/sizeof((a)[0]))
#include "board_drivers.h"
#include "adsp_usb.h"

static bool empty(const char *name) {
    DIR *d = opendir(name);
    if (!d) return false;
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { ok = !errno; break; }
        if (strcmp(e->d_name,".") && strcmp(e->d_name,"..")) break;
    }
    closedir(d);
    return ok;
}

static bool load(const char *const paths[], size_t count) {
    for (size_t i=0; i<count; ++i)
        if (!lab() || !isolated() || insert_phy(paths[i])) return false;
    return isolated();
}

static enum usb_sample unexpected(void) {
    dprintf(1, "VXUSB unexpected callback\n");
    return USB_REJECT;
}

static void probe(const char *mode) {
    if (!mode || mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NODEV|MS_NOEXEC|MS_NOSUID, NULL)
        || !lab() || !isolated()) return;
#ifdef VELOX_ADSP_GUARD
    if (strcmp(mode, "guard") || insert_phy("/adsp_guard.ko") || !isolated()) return;
#endif
    if (!strcmp(mode,"guard")) {
        if (adsp_usb_sequence("/sys/class/regulator", 2, load, unexpected)
            == ADSP_SUPPLIERS_MISSING) dprintf(1,"VXUSB suppliers missing\n");
        return;
    }
    if (strcmp(mode,"channel") && strcmp(mode,"register")) return;
    // Separate registration controls. No PJD110 device tree, remote boot or ACM.
    if (!load(files, ELEMENTS(files)) || !load(transport_files, ELEMENTS(transport_files))
        || !empty("/sys/class/remoteproc") || !empty("/sys/class/udc")) return;
    for (size_t i=0; i<ELEMENTS(adsp_links); ++i) {
        const struct link_check *p = &adsp_links[i];
        int fd = open(p->driver, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0 || !same_node(fd, "module", p->owner)) {
            dprintf(1, "VXUSB unregistered %s\n", p->key);
            return;
        }
        close(fd);
    }
    if (adsp_running()) return;
    if (!strcmp(mode,"channel")) {
        dprintf(1,"VXUSB channel missing\n");
        return;
    }
    if (!load(late_files+2, ELEMENTS(late_files)-2)) return;
    for (size_t i=0; i<ELEMENTS(links); ++i) {
        const struct link_check *p = &links[i];
        int fd = open(p->driver, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (fd < 0 || (*p->owner && !same_node(fd, "module", p->owner))) return;
        close(fd);
        if (bound_link(p)) return;
    }
    if (empty("/sys/class/remoteproc") && empty("/sys/class/udc"))
        dprintf(1,"VXUSB registered unbound\n");
}

int main(void) {
    if (getpid()!=1) return 1;
    probe(getenv("CASE"));
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
