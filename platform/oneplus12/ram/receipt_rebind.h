// SPDX-License-Identifier: AGPL-3.0-only
// A full atomic request may reset the pipeline. Never use as a fallback.
#pragma once
#ifdef VELOX_PANEL_REBIND
#if !defined(VELOX_PANEL_CANDIDATE) || !defined(VELOX_PANEL_STOP) || !defined(VELOX_WAFFLE_PROBE) || !defined(VELOX_BOARD_PANEL_ENTRY) || defined(VELOX_REBIND_LAB)
#error Require the dedicated side-key candidate
#endif
#elif !defined(VELOX_REBIND_LAB) || defined(VELOX_PANEL_CANDIDATE) || defined(VELOX_WAFFLE_PROBE)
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
                ok = id != r.connector && e.role == PANEL_SECONDARY && !e.crtc;
                secondary++;
            }
        } else {
            uint64_t crtc;
            ok = receipt_property(fd, id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &crtc) && !crtc;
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

// This profile issues exactly one full request after checking the splash.
// A failed plane-only request may have already destroyed the original route.
static inline bool receipt_rebind_splash(int fd, uint16_t code) {
    drmVersion *v = drmGetVersion(fd);
    if (!v) return false;
    bool msm = v->name && v->name_len == 7 && !memcmp(v->name, "msm_drm", 7);
    drmFreeVersion(v);
    if (!msm || drmIsMaster(fd) != 1) return false;
    drmModeRes *res = drmModeGetResources(fd);
    if (!res) return false;
    struct receipt_route r;
    uint32_t old;
    bool ok = receipt_handoff(fd, res, &r, &old);
    for (int i = 0; ok && i < res->count_connectors; ++i) {
        uint32_t id = res->connectors[i];
        uint64_t binding;
        if (id != r.connector)
            ok = receipt_property(fd, id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &binding) && !binding;
    }
    drmModeFreeResources(res);
    if (!ok) return false;
    uint32_t fb = receipt_buffer(fd, code);
    return fb && receipt_rebind(fd, r, old, fb, 0);
}
