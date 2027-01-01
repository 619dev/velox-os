// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <xf86drm.h>
#include <xf86drmMode.h>
#include <drm_fourcc.h>

// Never rely on the state left behind by a bootloader splash.
struct receipt_route {
    uint32_t connector, crtc, plane;
};

static uint32_t receipt_property(int fd, uint32_t object, uint32_t type,
                                 const char *name, uint64_t *value) {
    drmModeObjectProperties *props = drmModeObjectGetProperties(fd, object, type);
    if (!props) return 0;
    uint32_t id = 0;
    for (uint32_t i = 0; i < props->count_props; ++i) {
        drmModePropertyRes *prop = drmModeGetProperty(fd, props->props[i]);
        if (!prop) { id = 0; break; }
        bool match = !strcmp(prop->name, name);
        drmModeFreeProperty(prop);
        if (!match) continue;
        if (id) { id = 0; break; }
        id = props->props[i];
        if (value) *value = props->prop_values[i];
    }
    drmModeFreeObjectProperties(props);
    return id;
}

// The caller must supply the CRTC's index in drmModeRes, not its object ID.
static uint32_t receipt_primary(int fd, unsigned index, uint32_t crtc, bool splash) {
    if (index >= 32 || !crtc) return 0;
    drmModePlaneRes *planes = drmModeGetPlaneResources(fd);
    if (!planes) return 0;
    uint32_t selected = 0;
    for (uint32_t i = 0; i < planes->count_planes; ++i) {
        drmModePlane *p = drmModeGetPlane(fd, planes->planes[i]);
        if (!p) { selected = 0; break; }
        // A bootloader-owned plane may have a CRTC but no GEM framebuffer.
        // Reject a live userspace framebuffer or another layer on this CRTC.
        bool bound = p->crtc_id == crtc;
        bool available = (p->possible_crtcs & (1u << index)) &&
                         (splash ? bound && !p->fb_id : !p->crtc_id || bound);
        bool supported = false;
        for (uint32_t j = 0; j < p->count_formats; ++j)
            if (p->formats[j] == DRM_FORMAT_XRGB8888) supported = true;
        uint32_t id = p->plane_id;
        drmModeFreePlane(p);
        if (splash && bound && (!available || !supported)) { selected = 0; break; }
        if (!available || !supported) continue;
        uint64_t type;
        if (!receipt_property(fd, id, DRM_MODE_OBJECT_PLANE, "type", &type)) { selected = 0; break; }
        if (type != DRM_PLANE_TYPE_PRIMARY) {
            if (splash) { selected = 0; break; }
            continue;
        }
        if (selected) { selected = 0; break; }
        selected = id;
    }
    drmModeFreePlaneResources(planes);
    return selected;
}

// A zero mode_blob builds a plane-only request for an already active route.
// The virtual display alone supplies a mode to create its initial route.
static inline drmModeAtomicReq *receipt_request(int fd, struct receipt_route route,
                                         uint32_t mode_blob, uint32_t fb) {
    if (!route.connector || !route.crtc || !route.plane || !fb) return NULL;
    const struct {
        uint32_t object, type;
        const char *name;
        uint64_t value;
    } fields[] = {
        {route.connector, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", route.crtc},
        {route.crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", mode_blob},
        {route.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", 1},
        {route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_ID", route.crtc},
        {route.plane, DRM_MODE_OBJECT_PLANE, "FB_ID", fb},
        {route.plane, DRM_MODE_OBJECT_PLANE, "SRC_X", 0},
        {route.plane, DRM_MODE_OBJECT_PLANE, "SRC_Y", 0},
        {route.plane, DRM_MODE_OBJECT_PLANE, "SRC_W", 1440u << 16},
        {route.plane, DRM_MODE_OBJECT_PLANE, "SRC_H", 3168u << 16},
        {route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_X", 0},
        {route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_Y", 0},
        {route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_W", 1440},
        {route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_H", 3168}
    };
    drmModeAtomicReq *req = drmModeAtomicAlloc();
    if (!req) return NULL;
    for (size_t i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
        if (!mode_blob && fields[i].type != DRM_MODE_OBJECT_PLANE) continue;
        uint32_t id = receipt_property(fd, fields[i].object, fields[i].type, fields[i].name, NULL);
        if (!id || drmModeAtomicAddProperty(req, fields[i].object, id, fields[i].value) < 0) {
            drmModeAtomicFree(req);
            return NULL;
        }
    }
    return req;
}

// For a route that has already completed the first commit. Do not use for
// bootloader handoff, which can lack an ordinary framebuffer on the plane.
static inline uint32_t receipt_active_mode(int fd, struct receipt_route route, uint32_t fb) {
    uint64_t value;
    if (!fb || !receipt_property(fd, route.connector, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &value)
        || value != route.crtc ||
        !receipt_property(fd, route.plane, DRM_MODE_OBJECT_PLANE, "CRTC_ID", &value) ||
        value != route.crtc ||
        !receipt_property(fd, route.plane, DRM_MODE_OBJECT_PLANE, "FB_ID", &value) ||
        value != fb ||
        !receipt_property(fd, route.crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &value) || value != 1 ||
        !receipt_property(fd, route.crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", &value) ||
        !value || value > UINT32_MAX) return 0;
    drmModePropertyBlobRes *blob = drmModeGetPropertyBlob(fd, (uint32_t)value);
    if (!blob) return 0;
    const drmModeModeInfo *mode = blob->data;
    bool valid = mode && blob->length == sizeof(*mode) &&
                 mode->hdisplay == 1440 && mode->vdisplay == 3168;
    drmModeFreePropertyBlob(blob);
    return valid ? (uint32_t)value : 0;
}
