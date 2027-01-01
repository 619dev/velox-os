// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic DRM objects only. Link without libdrm so any new real I/O fails to link.
#include <assert.h>
#include "receipt_handoff.h"

#define DISPLAY "display config=single display\npanel mode=command\n"
#define PRIMARY "display type=primary\npanel name=AA545 P 3 A0005 dsc cmd mode panel\n"
#define SECONDARY "display type=secondary\npanel name=AA545 P 3 A0005 dsc cmd mode panel 2nd\n"
static char primary[] = PRIMARY DISPLAY "bit_depth=24\n";
static char secondary[] = DISPLAY SECONDARY;
static uint32_t connectors[] = {22, 21};
static uint32_t crtcs[] = {42, 41};
static uint32_t planes[] = {32, 31};
static drmModeRes res = {.count_connectors=2, .connectors=connectors, .count_crtcs=2, .crtcs=crtcs};
static drmModeConnector connector;
static drmModeModeInfo mode = {.hdisplay=1440, .vdisplay=3168, .vrefresh=120};
static uint32_t format = DRM_FORMAT_XRGB8888;
static drmModePlane layer[] = {
    {.plane_id=31, .crtc_id=41, .possible_crtcs=3, .count_formats=1, .formats=&format},
    {.plane_id=32, .possible_crtcs=3, .count_formats=1, .formats=&format}
};
static uint64_t secondary_crtc = 42;
static uint64_t type = DRM_PLANE_TYPE_PRIMARY;

drmModeConnector *drmModeGetConnectorCurrent(int fd, uint32_t id) {
    assert(fd == -1);
    connector = (drmModeConnector){.connector_id=id, .connector_type=DRM_MODE_CONNECTOR_DSI,
                                   .connection=DRM_MODE_CONNECTED};
    return &connector;
}

drmModePlaneRes *drmModeGetPlaneResources(int fd) {
    assert(fd == -1);
    static drmModePlaneRes list = {.count_planes=2, .planes=planes};
    return &list;
}

drmModePlane *drmModeGetPlane(int fd, uint32_t id) {
    assert(fd == -1 && (id == 31 || id == 32));
    return &layer[id-31];
}

drmModeObjectProperties *drmModeObjectGetProperties(int fd, uint32_t id, uint32_t kind) {
    static uint32_t ids[2];
    static uint64_t vals[2];
    static drmModeObjectProperties props = {.props=ids, .prop_values=vals};
    assert(fd == -1);
    props.count_props = 2;
    if (kind == DRM_MODE_OBJECT_CONNECTOR) {
        ids[0]=1; vals[0]=id+100;
        ids[1]=2; vals[1]=id == 21 ? 41 : secondary_crtc;
    } else if (kind == DRM_MODE_OBJECT_CRTC && id == 41) {
        ids[0]=3; vals[0]=1;
        ids[1]=4; vals[1]=141;
    } else if (kind == DRM_MODE_OBJECT_PLANE) {
        props.count_props = 1;
        ids[0]=5; vals[0]=type;
    } else return NULL;
    return &props;
}

drmModePropertyRes *drmModeGetProperty(int fd, uint32_t id) {
    static drmModePropertyRes prop;
    const char *names[] = {"", "capabilities", "CRTC_ID", "ACTIVE", "MODE_ID", "type"};
    assert(fd == -1 && id > 0 && id <= 5);
    strcpy(prop.name, names[id]);
    return &prop;
}

drmModePropertyBlobRes *drmModeGetPropertyBlob(int fd, uint32_t id) {
    static drmModePropertyBlobRes blob;
    assert(fd == -1);
    if (id == 141) { blob.data=&mode; blob.length=sizeof(mode); }
    else if (id == 121) { blob.data=primary; blob.length=sizeof(primary); }
    else if (id == 122) { blob.data=secondary; blob.length=sizeof(secondary); }
    else return NULL;
    return &blob;
}

void drmModeFreeConnector(drmModeConnector *p) { (void)p; }
void drmModeFreeProperty(drmModePropertyRes *p) { (void)p; }
void drmModeFreeObjectProperties(drmModeObjectProperties *p) { (void)p; }
void drmModeFreePropertyBlob(drmModePropertyBlobRes *p) { (void)p; }
void drmModeFreePlane(drmModePlane *p) { (void)p; }
void drmModeFreePlaneResources(drmModePlaneRes *p) { (void)p; }

static void check(bool expected) {
    struct receipt_route route = {1,2,3};
    uint32_t blob = 4;
    assert(receipt_handoff(-1, &res, &route, &blob) == expected);
    if (expected)
        assert(route.connector == 21 && route.crtc == 41 && route.plane == 31 && blob == 141);
    else assert(!route.connector && !route.crtc && !route.plane && !blob);
}

int main(void) {
    check(true);
    connectors[0]=21; connectors[1]=22; check(true);
    connectors[1]=21; check(false); connectors[1]=22;
    secondary_crtc=41; check(false); secondary_crtc=0; check(true);
    mode.vrefresh=1; check(false); mode.vrefresh=60;
    mode.hdisplay=1080; check(false); mode.hdisplay=1440;
    layer[1].crtc_id=41; check(false); layer[1].crtc_id=0;
    layer[0].possible_crtcs=1; check(false); layer[0].possible_crtcs=2;
    layer[0].fb_id=7; check(false); layer[0].fb_id=0;
    layer[0].crtc_id=0; check(false); layer[0].crtc_id=41;
    type=DRM_PLANE_TYPE_OVERLAY; check(false); type=DRM_PLANE_TYPE_PRIMARY;
    format=DRM_FORMAT_RGB565; check(false); format=DRM_FORMAT_XRGB8888;
    check(true);
    assert(receipt_role(primary, sizeof(primary)-1) == PANEL_UNKNOWN);
    assert(receipt_role(primary, 16385) == PANEL_UNKNOWN);
    const char duplicate[] = DISPLAY PRIMARY "display type=primary\n";
    const char hidden[] = DISPLAY PRIMARY "\0display type=secondary\n";
    const char mismatch[] = DISPLAY "display type=primary\npanel name=AA545 P 3 A0005 dsc cmd mode panel 2nd\n";
    assert(!receipt_role(duplicate, sizeof(duplicate)));
    assert(!receipt_role(hidden, sizeof(hidden)));
    assert(!receipt_role(mismatch, sizeof(mismatch)));
    return 0;
}
