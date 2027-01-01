// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. Never request a synthetic mode on a physical display.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <xf86drm.h>
#include <xf86drmMode.h>
#include "isolation.h"
#include "receipt_frame.h"
#include "receipt_handoff.h"

#define CHECK(x) do { if (!(x)) { dprintf(1,"VXFRAME stop %d errno %d\n",__LINE__,errno); return false; } } while (0)
#define CRC "/sys/kernel/debug/dri/0/crtc-0/crc/"

static bool scanout(int fd, struct receipt_route route, uint32_t fb) {
    drmModeCrtc *active = drmModeGetCrtc(fd, route.crtc);
    CHECK(active && active->mode_valid && active->buffer_id == fb &&
          active->width == 1440 && active->height == 3168);
    drmModeFreeCrtc(active);
    uint64_t value;
    CHECK(receipt_property(fd, route.connector, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &value)
          && value == route.crtc);
    CHECK(receipt_property(fd, route.plane, DRM_MODE_OBJECT_PLANE, "FB_ID", &value) && value == fb);
    return true;
}

static bool composed(unsigned *result) {
    int stream = open(CRC "data", O_RDONLY|O_CLOEXEC);
    CHECK(stream >= 0);
    char line[64] = {0};
    unsigned seq, sum;
    CHECK(read(stream, line, sizeof(line)-1) > 0 && sscanf(line, "%x %x", &seq, &sum) == 2);
    CHECK(!close(stream));
    *result = sum;
    return true;
}

static bool frame(int fd, struct receipt_route route, uint32_t blob, uint16_t code,
                  uint32_t *previous, unsigned *crc) {
    struct drm_mode_create_dumb buf = {.width=1440, .height=3168, .bpp=32};
    CHECK(!drmIoctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &buf));
    struct drm_mode_map_dumb map = {.handle=buf.handle};
    CHECK(!drmIoctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map));
    void *mem = mmap(NULL, buf.size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, map.offset);
    CHECK(mem != MAP_FAILED && receipt_frame(mem, buf.size, buf.pitch, code));
    CHECK(!munmap(mem, buf.size));
    uint32_t fb;
    CHECK(!drmModeAddFB(fd, 1440, 3168, 24, 32, buf.pitch, buf.handle, &fb));
    drmModeAtomicReq *req;
    uint32_t flags = DRM_MODE_ATOMIC_ALLOW_MODESET;
    uint32_t current = 0;
    if (*previous) {
        current = receipt_active_mode(fd, route, *previous);
        CHECK(current && !receipt_active_mode(fd, route, fb));
        // VKMS only. A zero source width must fail without disturbing the first frame.
        drmModeAtomicReq *bad = drmModeAtomicAlloc();
        uint32_t width = receipt_property(fd, route.plane, DRM_MODE_OBJECT_PLANE, "SRC_W", NULL);
        uint32_t buffer = receipt_property(fd, route.plane, DRM_MODE_OBJECT_PLANE, "FB_ID", NULL);
        CHECK(bad && width && buffer);
        CHECK(drmModeAtomicAddProperty(bad, route.plane, width, 0) >= 0);
        CHECK(drmModeAtomicAddProperty(bad, route.plane, buffer, fb) >= 0);
        CHECK(drmModeAtomicCommit(fd, bad, DRM_MODE_ATOMIC_TEST_ONLY, NULL) < 0 &&
              (errno == EINVAL || errno == ERANGE));
        drmModeAtomicFree(bad);
        unsigned unchanged;
        CHECK(scanout(fd, route, *previous) && composed(&unchanged) && unchanged == *crc);
        dprintf(1, "VXFRAME invalid rejected %08x\n", unchanged);
        flags = 0;
        req = drmModeAtomicAlloc();
        CHECK(req && drmModeAtomicAddProperty(req, route.plane, buffer, fb) >= 0);
    } else {
        req = receipt_request(fd, route, blob, fb);
    }
    CHECK(req);
    CHECK(!drmModeAtomicCommit(fd, req, flags | DRM_MODE_ATOMIC_TEST_ONLY, NULL));
    CHECK(!drmModeAtomicCommit(fd, req, flags, NULL));
    drmModeAtomicFree(req);
    CHECK(scanout(fd, route, fb) && composed(crc));
    if (*previous) {
        CHECK(current == receipt_active_mode(fd, route, fb));
        dprintf(1, "VXFRAME mode preserved\n");
    }
    dprintf(1, "VXFRAME atomic %04x %08x\n", code, *crc);
    *previous = fb;
    return true;
}

#ifdef EMBED_FRAME
bool virtual_receipt(void) {
#else
static bool run(void) {
    CHECK(!mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL));
#endif
    CHECK(lab() && isolated());
    const char *label = getenv("VELOX_RUN");
    if (!label || strlen(label) != 32 || strspn(label, "0123456789abcdef") != 32 ||
        !memcmp(label+24, label+28, 4)) {
        dprintf(1, "VXFRAME invalid label\n");
        return false;
    }
    uint32_t suffix = (uint32_t)strtoul(label+24, NULL, 16);
    int mod = open("/vkms.ko", O_RDONLY|O_NOFOLLOW);
    CHECK(mod >= 0 && !syscall(SYS_finit_module, mod, "enable_writeback=0 enable_cursor=0", 0));
    CHECK(!close(mod) && isolated());
    CHECK(!mount("debugfs", "/sys/kernel/debug", "debugfs", MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL));
    CHECK(!mknod("/card", S_IFCHR|0600, makedev(226,0)));
    int fd = open("/card", O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    CHECK(fd >= 0);
    drmVersion *v = drmGetVersion(fd);
    CHECK(v && v->name_len == 4 && !memcmp(v->name,"vkms",4));
    drmFreeVersion(v);
    CHECK(!drmSetClientCap(fd, DRM_CLIENT_CAP_ATOMIC, 1));
    drmModeRes *res = drmModeGetResources(fd);
    CHECK(res && res->count_crtcs == 1 && res->count_connectors == 1);
    drmModeConnector *out = drmModeGetConnector(fd, res->connectors[0]);
    CHECK(out && out->connector_type == DRM_MODE_CONNECTOR_VIRTUAL && out->connection == DRM_MODE_CONNECTED);
    int control = open(CRC "control", O_WRONLY|O_CLOEXEC);
    CHECK(control >= 0 && write(control, "auto", 4) == 4 && !close(control));
    drmModeModeInfo mode = {.clock=4851, .hdisplay=1440, .hsync_start=1456, .hsync_end=1488,
        .htotal=1516, .vdisplay=3168, .vsync_start=3172, .vsync_end=3176, .vtotal=3200,
        .type=DRM_MODE_TYPE_USERDEF, .name="1440x3168"};
    struct receipt_route route = {out->connector_id, res->crtcs[0], receipt_primary(fd, 0, res->crtcs[0], false)};
    uint32_t blob, previous = 0;
    unsigned crc = 0;
    CHECK(route.plane && !drmModeCreatePropertyBlob(fd, &mode, sizeof(mode), &blob));
    CHECK(frame(fd, route, blob, (uint16_t)(suffix >> 16), &previous, &crc));
    struct receipt_route rejected;
    uint32_t rejected_mode;
    CHECK(!receipt_handoff(fd, res, &rejected, &rejected_mode));
    CHECK(!rejected.connector && !rejected.crtc && !rejected.plane && !rejected_mode);
    CHECK(!receipt_primary(fd, 0, res->crtcs[0], true));
    dprintf(1, "VXFRAME non-DSI rejected\n");
    CHECK(frame(fd, route, blob, (uint16_t)suffix, &previous, &crc));
    CHECK(!drmModeDestroyPropertyBlob(fd, blob));
    drmModeFreeConnector(out);
    drmModeFreeResources(res);
    return !close(fd) && isolated();
}

#ifndef EMBED_FRAME
int main(void) {
    if (getpid() != 1) return 1;
    dprintf(1, "VXFRAME %s\n", run() ? "done" : "rejected");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
#endif
