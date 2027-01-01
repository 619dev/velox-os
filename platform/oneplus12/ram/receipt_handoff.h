// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "receipt_atomic.h"
#include "receipt_dsi.h"

// Query an already initialized DRM fd with atomic properties visible. Never
// force connector probing, create a framebuffer, or commit a mode here.
static bool receipt_endpoint(int fd, uint32_t id, struct panel_endpoint *out) {
    uint64_t caps, crtc;
    if (!receipt_property(fd, id, DRM_MODE_OBJECT_CONNECTOR, "capabilities", &caps) ||
        !caps || caps > UINT32_MAX ||
        !receipt_property(fd, id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &crtc) ||
        crtc > UINT32_MAX) return false;
    drmModePropertyBlobRes *blob = drmModeGetPropertyBlob(fd, (uint32_t)caps);
    if (!blob) return false;
    out->role = receipt_role(blob->data, blob->length);
    out->id = id;
    out->crtc = (uint32_t)crtc;
    drmModeFreePropertyBlob(blob);
    return out->role != PANEL_UNKNOWN;
}

static bool receipt_handoff(int fd, const drmModeRes *res, struct receipt_route *route,
                            uint32_t *mode_id) {
    struct panel_endpoint pair[2] = {0};
    unsigned count = 0;
    if (!route || !mode_id) return false;
    *route = (struct receipt_route){0};
    *mode_id = 0;
    if (!res || res->count_crtcs <= 0 || res->count_crtcs > 32) return false;
    for (int i = 0; i < res->count_connectors; ++i) {
        drmModeConnector *conn = drmModeGetConnectorCurrent(fd, res->connectors[i]);
        if (!conn) return false;
        bool dsi = conn->connector_type == DRM_MODE_CONNECTOR_DSI;
        bool valid = !dsi || (count < 2 && conn->connection == DRM_MODE_CONNECTED &&
                     receipt_endpoint(fd, conn->connector_id, &pair[count]));
        drmModeFreeConnector(conn);
        if (!valid) return false;
        if (dsi) ++count;
    }
    const struct panel_endpoint *primary = receipt_pair(pair);
    if (!primary) return false;
    int index = -1;
    for (int i = 0; i < res->count_crtcs; ++i) {
        if (res->crtcs[i] != primary->crtc) continue;
        if (index != -1) return false;
        index = i;
    }
    if (index < 0) return false;
    uint64_t active, mode;
    if (!receipt_property(fd, primary->crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE", &active) ||
        active != 1 || !receipt_property(fd, primary->crtc, DRM_MODE_OBJECT_CRTC, "MODE_ID", &mode) ||
        !mode || mode > UINT32_MAX) return false;
    drmModePropertyBlobRes *blob = drmModeGetPropertyBlob(fd, (uint32_t)mode);
    if (!blob) return false;
    const drmModeModeInfo *m = blob->data;
    bool valid = m && blob->length == sizeof(*m) && m->hdisplay == 1440 && m->vdisplay == 3168 &&
                 (m->vrefresh == 60 || m->vrefresh == 90 || m->vrefresh == 120);
    drmModeFreePropertyBlob(blob);
    if (!valid) return false;
    uint32_t plane = receipt_primary(fd, (unsigned)index, primary->crtc, true);
    if (!plane) return false;
    *route = (struct receipt_route){primary->id, primary->crtc, plane};
    *mode_id = (uint32_t)mode;
    return true;
}
