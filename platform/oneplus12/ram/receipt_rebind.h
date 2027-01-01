// SPDX-License-Identifier: AGPL-3.0-only
// Offline only. A full atomic request may reset the display pipeline.
#pragma once
#if !defined(VELOX_REBIND_LAB) || defined(VELOX_PANEL_CANDIDATE) || defined(VELOX_WAFFLE_PROBE)
#error Only for standalone virtual display tests
#endif
#include "receipt_present.h"

// The SDE duplicate callbacks clear the old connector and plane associations.
// Accept only this specific transition on a previously checked AA545 route.
static bool detached_splash(int fd, struct receipt_route r, uint32_t old) {
    uint64_t active, mode, type;
    if (!receipt_property(fd, r.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &active) || active != 1 ||
        !receipt_property(fd, r.crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", &mode) || mode != old ||
        !receipt_property(fd, r.plane, DRM_MODE_OBJECT_PLANE, "type", &type) ||
        type != DRM_PLANE_TYPE_PRIMARY) return false;
    drmModeRes *res = drmModeGetResources(fd);
    if (!res) return false;
    unsigned mask = 0, primary = 0, secondary = 0;
    bool ok = res->count_crtcs > 0 && res->count_crtcs <= 32;
    for (int i = 0; ok && i < res->count_crtcs; i++) {
        if (res->crtcs[i] != r.crtc) continue;
        if (mask) ok = false;
        mask = 1u << i;
    }
    for (int i = 0; ok && i < res->count_connectors; i++) {
        uint32_t id = res->connectors[i];
        drmModeConnector *c = drmModeGetConnectorCurrent(fd, id);
        if (!c) { ok = false; break; }
        if (c->connector_type == DRM_MODE_CONNECTOR_DSI) {
            struct panel_endpoint e;
            ok = c->connection == DRM_MODE_CONNECTED && receipt_endpoint(fd, id, &e);
            if (ok && e.role == PANEL_PRIMARY) {
                ok = id == r.connector && !e.crtc;
                primary++;
            } else if (ok) {
                ok = id != r.connector && e.role == PANEL_SECONDARY && e.crtc != r.crtc;
                secondary++;
            }
        } else {
            uint64_t crtc;
            ok = receipt_property(fd, id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &crtc) && crtc != r.crtc;
        }
        drmModeFreeConnector(c);
    }
    drmModeFreeResources(res);
    if (!ok || !mask || primary != 1 || secondary != 1) return false;
    drmModePlaneRes *planes = drmModeGetPlaneResources(fd);
    if (!planes) return false;
    unsigned found = 0;
    for (uint32_t i = 0; ok && i < planes->count_planes; ++i) {
        drmModePlane *p = drmModeGetPlane(fd, planes->planes[i]);
        if (!p) { ok = false; break; }
        ok = p->crtc_id != r.crtc;
        if (p->plane_id == r.plane) {
            bool format = false;
            for (uint32_t j = 0; j < p->count_formats; j++)
                if (p->formats[j] == DRM_FORMAT_XRGB8888) format = true;
            ok = !p->crtc_id && !p->fb_id && (p->possible_crtcs & mask) && format;
            found++;
        }
        drmModeFreePlane(p);
    }
    drmModeFreePlaneResources(planes);
    return ok && found == 1;
}

// The original MODE_ID is a no-op in drm_atomic_set_mode_prop_for_crtc.
// Copy its bytes exactly, then verify the new object and route after commit.
static bool receipt_rebind(int fd, struct receipt_route r, uint32_t old, uint32_t fb, uint32_t previous) {
    if (!old || !fb || previous == fb || drmIsMaster(fd) != 1 ||
        !receipt_unchanged(fd, r, old, previous)) return false;
    drmModePropertyBlobRes *b = drmModeGetPropertyBlob(fd, old);
    if (!b) return false;
    uint32_t clone = 0;
    bool created = b->data && b->length == sizeof(drmModeModeInfo) &&
                   !drmModeCreatePropertyBlob(fd, b->data, b->length, &clone);
    drmModeFreePropertyBlob(b);
    if (!created || !clone || clone == old) return false;
    drmModeAtomicReq *req = receipt_request(fd, r, clone, fb);
    uint32_t flags = DRM_MODE_ATOMIC_ALLOW_MODESET;
    bool ok = req && !drmModeAtomicCommit(fd, req, flags | DRM_MODE_ATOMIC_TEST_ONLY, NULL) &&
              drmIsMaster(fd) == 1 && (previous ? receipt_unchanged(fd, r, old, previous)
                                                : detached_splash(fd, r, old)) &&
              !drmModeAtomicCommit(fd, req, flags, NULL) &&
              receipt_active_mode(fd, r, fb) == clone;
    if (req) drmModeAtomicFree(req);
    return !drmModeDestroyPropertyBlob(fd, clone) && ok;
}
