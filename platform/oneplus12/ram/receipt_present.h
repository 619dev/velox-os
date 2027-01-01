// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <sys/mman.h>
#include "receipt_frame.h"
#include "receipt_handoff.h"

// One attempt on a dedicated DRM fd. Keep the fd open for scanout. All GEM
// handles and framebuffer IDs created here belong to that fd until close.
static inline uint32_t receipt_buffer(int fd, uint16_t code) {
    struct drm_mode_create_dumb buf = {.width=1440, .height=3168, .bpp=32};
    if (drmIoctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &buf) || !buf.handle ||
        buf.size > 32u*1024*1024 || buf.pitch < 1440*4 || buf.size / buf.pitch < 3168)
        return 0;
    struct drm_mode_map_dumb map = {.handle=buf.handle};
    if (drmIoctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map) || map.offset > INT64_MAX) return 0;
    void *mem = mmap(NULL, buf.size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, map.offset);
    if (mem == MAP_FAILED) return 0;
    bool ok = receipt_frame(mem, buf.size, buf.pitch, code);
    if (munmap(mem, buf.size) || !ok) return 0;
    uint32_t fb = 0;
    if (drmModeAddFB(fd, 1440, 3168, 24, 32, buf.pitch, buf.handle, &fb)) return 0;
    return fb;
}

static inline bool receipt_unchanged(int fd, struct receipt_route route, uint32_t mode, uint32_t previous) {
    if (previous) return receipt_active_mode(fd, route, previous) == mode;
    drmModeRes *res = drmModeGetResources(fd);
    if (!res) return false;
    struct receipt_route now;
    uint32_t current;
    bool ok = receipt_handoff(fd, res, &now, &current) && current == mode &&
              route.connector == now.connector && route.crtc == now.crtc && route.plane == now.plane;
    drmModeFreeResources(res);
    return ok;
}

// previous == 0 requires an unclaimed AA545 splash. Recheck after TEST_ONLY.
// Never retry with ALLOW_MODESET, even when the driver refuses the first flip.
static inline bool receipt_present(int fd, struct receipt_route route, uint32_t mode,
                                   uint32_t fb, uint32_t previous) {
    if (!mode || !fb || fb == previous || !receipt_unchanged(fd, route, mode, previous))
        return false;
    drmModeAtomicReq *req = receipt_request(fd, route, 0, fb);
    if (!req) return false;
    bool ok = !drmModeAtomicCommit(fd, req, DRM_MODE_ATOMIC_TEST_ONLY, NULL) &&
              receipt_unchanged(fd, route, mode, previous) &&
              !drmModeAtomicCommit(fd, req, 0, NULL) &&
              receipt_active_mode(fd, route, fb) == mode;
    drmModeAtomicFree(req);
    return ok;
}

// Caller supplies an exclusive, atomic-enabled fd after board checks.
// A true return confirms DRM state only, never physical visibility.
static inline bool receipt_splash(int fd, uint16_t code) {
    drmVersion *v = drmGetVersion(fd);
    if (!v) return false;
    bool msm = v->name && v->name_len == 7 && !memcmp(v->name, "msm_drm", 7);
    drmFreeVersion(v);
    if (!msm || drmIsMaster(fd) != 1) return false;
    drmModeRes *res = drmModeGetResources(fd);
    if (!res) return false;
    struct receipt_route route;
    uint32_t mode;
    bool ok = receipt_handoff(fd, res, &route, &mode);
    drmModeFreeResources(res);
    if (!ok) return false;
    uint32_t fb = receipt_buffer(fd, code);
    return fb && receipt_present(fd, route, mode, fb, 0);
}
