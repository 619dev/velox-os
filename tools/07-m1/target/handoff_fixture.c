// SPDX-License-Identifier: AGPL-3.0-only
// Synthetic DRM objects only. Link without libdrm so any new real I/O fails to link.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#define mmap fixture_map
#define munmap fixture_unmap
#include "receipt_present.h"
#ifdef VELOX_REBIND_LAB
#include "receipt_rebind.h"
#endif
#undef mmap
#undef munmap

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
static uint64_t primary_crtc = 41, secondary_crtc = 42;
static uint64_t type = DRM_PLANE_TYPE_PRIMARY;

static unsigned tests, commits, allocations, fields, frees;
static bool master = true, msm = true;
enum fault { NONE, WRONG_PITCH, FAIL_TEST, NEW_OWNER, NEW_MODE, FAIL_COMMIT, LOST_FB };
static enum fault fault;
static unsigned char pixels[6000*3168] __attribute__((aligned(4)));
static uint32_t mode_id = 141;

drmVersion *drmGetVersion(int fd) {
    assert(fd == -1);
    static drmVersion version;
    version.name = msm ? "msm_drm" : "vkms";
    version.name_len = strlen(version.name);
    return &version;
}
void drmFreeVersion(drmVersion *v) { (void)v; }
int drmIsMaster(int fd) { assert(fd == -1); return master; }
drmModeRes *drmModeGetResources(int fd) { assert(fd == -1); return &res; }
void drmModeFreeResources(drmModeRes *p) { assert(p == &res); }

int drmIoctl(int fd, unsigned long op, void *data) {
    assert(fd == -1);
    if (op == DRM_IOCTL_MODE_CREATE_DUMB) {
        struct drm_mode_create_dumb *b = data;
        assert(b->width == 1440 && b->height == 3168 && b->bpp == 32);
        allocations++;
        b->handle=51; b->pitch=fault == WRONG_PITCH ? 5000 : 6000; b->size=sizeof(pixels);
    } else {
        assert(op == DRM_IOCTL_MODE_MAP_DUMB);
        struct drm_mode_map_dumb *map = data;
        assert(map->handle == 51);
        map->offset=4096;
    }
    return 0;
}

void *fixture_map(void *addr, size_t size, int prot, int flags, int fd, off_t offset) {
    assert(!addr && size == sizeof(pixels) && prot == (PROT_READ|PROT_WRITE));
    assert(flags == MAP_SHARED && fd == -1 && offset == 4096);
    return pixels;
}
int fixture_unmap(void *addr, size_t size) {
    assert(addr == pixels && size == sizeof(pixels) && pixels[0] == 0x1b);
    return 0;
}

int drmModeAddFB(int fd, uint32_t w, uint32_t h, uint8_t depth, uint8_t bpp,
                 uint32_t pitch, uint32_t handle, uint32_t *id) {
    assert(fd == -1 && w == 1440 && h == 3168 && depth == 24 && bpp == 32);
    assert(pitch == 6000 && handle == 51);
    *id = 61;
    return 0;
}

#ifdef VELOX_REBIND_LAB
enum transition { STABLE, SDE_PLANE_ONLY, SDE_FULL, PARTIAL, TAKEN, LOST_MASTER, BUSY, STALE, WRONG_RESULT };
static enum transition transition;
static unsigned clones, destroyed;

int drmModeCreatePropertyBlob(int fd, const void *data, size_t size, uint32_t *id) {
    assert(fd == -1 && size == sizeof(mode) && !memcmp(data, &mode, size));
    assert(mode_id == 141 && !clones++);
    *id = 143;
    return 0;
}

int drmModeDestroyPropertyBlob(int fd, uint32_t id) {
    assert(fd == -1 && id == 143 && clones == 1 && !destroyed++);
    return 0;
}
#endif

static int request;
drmModeAtomicReq *drmModeAtomicAlloc(void) {
    fields = 0;
    return (drmModeAtomicReq *)&request;
}
void drmModeAtomicFree(drmModeAtomicReq *req) {
    assert(req == (drmModeAtomicReq *)&request);
    frees++;
}
int drmModeAtomicAddProperty(drmModeAtomicReq *req, uint32_t object, uint32_t key, uint64_t value) {
    static const uint32_t keys[] = {2,6,7,8,9,10,11,12,13,14};
    static const uint64_t values[] = {41,61,0,0,1440u<<16,3168u<<16,0,0,1440,3168};
    unsigned offset = 0;
#ifdef VELOX_REBIND_LAB
    if (transition >= SDE_FULL) {
        const uint32_t objects[] = {21, 41, 41}, ids[] = {2, 4, 3}, props[] = {41, 143, 1};
        if (fields < 3) {
            assert(object == objects[fields] && key == ids[fields] && value == props[fields]);
            return ++fields;
        }
        offset = 3;
    }
#endif
    assert(req == (drmModeAtomicReq *)&request && object == 31 && fields-offset < 10);
    assert(key == keys[fields-offset] && value == values[fields-offset]);
    return ++fields;
}
int drmModeAtomicCommit(int fd, drmModeAtomicReq *req, uint32_t flags, void *user) {
    assert(fd == -1 && req == (drmModeAtomicReq *)&request && !user);
#ifdef VELOX_REBIND_LAB
    if (transition != STABLE) {
        if (flags & DRM_MODE_ATOMIC_TEST_ONLY) {
            assert(++tests == 1 && !commits);
            // SDE mutates current state while copying the first atomic state.
            layer[0].crtc_id = 0;
            if (transition == SDE_PLANE_ONLY) {
                assert(fields == 10 && flags == DRM_MODE_ATOMIC_TEST_ONLY);
                return -1; // CRTC active without enable
            }
            assert(fields == 13 && flags == (DRM_MODE_ATOMIC_TEST_ONLY|DRM_MODE_ATOMIC_ALLOW_MODESET));
            if (transition != PARTIAL) primary_crtc = 0;
            if (transition == TAKEN) layer[0].fb_id = 77;
            if (transition == LOST_MASTER) master = false;
            if (transition == BUSY) layer[1].crtc_id = 41;
            if (transition == STALE) mode_id = 142;
            return fault == FAIL_TEST ? -1 : 0;
        }
        assert(flags == DRM_MODE_ATOMIC_ALLOW_MODESET && tests == 1 && !commits);
        assert(!primary_crtc && !layer[0].crtc_id && !layer[0].fb_id);
        commits++;
        if (fault == FAIL_COMMIT) return -1;
        primary_crtc = layer[0].crtc_id = 41;
        layer[0].fb_id = 61;
        mode_id = transition == WRONG_RESULT ? 141 : 143;
        return 0;
    }
#endif
    assert(fields == 10);
    if (flags == DRM_MODE_ATOMIC_TEST_ONLY) {
        tests++;
        if (fault == NEW_OWNER) layer[0].fb_id = 77;
        if (fault == NEW_MODE) mode_id = 142;
        return fault == FAIL_TEST ? -1 : 0;
    }
    assert(flags == 0 && tests == 1);
    commits++;
    if (fault == FAIL_COMMIT) return -1;
    if (fault != LOST_FB) layer[0].fb_id = 61;
    return 0;
}

static void attempt(enum fault which, unsigned alloc, unsigned test, unsigned commit, bool expected) {
    allocations = tests = commits = frees = 0;
    fault = which;
    assert(receipt_splash(-1, 0x1234) == expected);
    assert(allocations == alloc && tests == test && commits == commit && frees == test);
    layer[0].fb_id = 0;
    mode_id = 141;
}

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
    static uint32_t ids[11];
    static uint64_t vals[11];
    static drmModeObjectProperties props = {.props=ids, .prop_values=vals};
    assert(fd == -1);
    props.count_props = 2;
    if (kind == DRM_MODE_OBJECT_CONNECTOR) {
        ids[0]=1; vals[0]=id+100;
        ids[1]=2; vals[1]=id == 21 ? primary_crtc : secondary_crtc;
    } else if (kind == DRM_MODE_OBJECT_CRTC && id == 41) {
        ids[0]=3; vals[0]=1;
        ids[1]=4; vals[1]=mode_id;
    } else if (kind == DRM_MODE_OBJECT_PLANE) {
        props.count_props = 11;
        ids[1]=2; vals[1]=layer[id-31].crtc_id;
        for (unsigned i=2; i<=10; ++i) { ids[i]=i+4; vals[i]=0; }
        vals[2]=layer[id-31].fb_id;
        ids[0]=5; vals[0]=type;
    } else return NULL;
    return &props;
}

drmModePropertyRes *drmModeGetProperty(int fd, uint32_t id) {
    static drmModePropertyRes prop;
    const char *names[] = {"", "capabilities", "CRTC_ID", "ACTIVE", "MODE_ID", "type",
                           "FB_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H",
                           "CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H"};
    assert(fd == -1 && id > 0 && id <= 14);
    strcpy(prop.name, names[id]);
    return &prop;
}

drmModePropertyBlobRes *drmModeGetPropertyBlob(int fd, uint32_t id) {
    static drmModePropertyBlobRes blob;
    assert(fd == -1);
    if (id == mode_id) { blob.data=&mode; blob.length=sizeof(mode); }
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

#ifdef VELOX_REBIND_LAB
static void rebind_test(enum transition change, enum fault which, unsigned commit, bool success) {
    struct receipt_route r;
    uint32_t original;
    assert(receipt_handoff(-1, &res, &r, &original));
    transition = change;
    fault = which;
    tests = commits = frees = clones = destroyed = 0;
    if (change == SDE_PLANE_ONLY) {
        assert(!receipt_present(-1, r, original, 61, 0));
        assert(!clones && !layer[0].crtc_id);
    } else {
        assert(receipt_rebind(-1, r, original, 61, 0) == success);
        assert(clones == 1 && destroyed == 1);
    }
    assert(tests == 1 && commits == commit && frees == 1);
    transition = STABLE;
    fault = NONE;
    master = true;
    primary_crtc = layer[0].crtc_id = 41;
    layer[0].fb_id = layer[1].crtc_id = 0;
    mode_id = 141;
}
#endif

int main(void) {
#ifdef VELOX_REBIND_LAB
    rebind_test(SDE_PLANE_ONLY, NONE, 0, false);
    rebind_test(SDE_FULL, NONE, 1, true);
    rebind_test(SDE_FULL, FAIL_TEST, 0, false);
    rebind_test(SDE_FULL, FAIL_COMMIT, 1, false);
    rebind_test(WRONG_RESULT, NONE, 1, false);
    rebind_test(PARTIAL, NONE, 0, false);
    rebind_test(TAKEN, NONE, 0, false);
    rebind_test(LOST_MASTER, NONE, 0, false);
    rebind_test(BUSY, NONE, 0, false);
    rebind_test(STALE, NONE, 0, false);
#endif
    check(true);
    msm=false; attempt(NONE,0,0,0,false); msm=true;
    master=false; attempt(NONE,0,0,0,false); master=true;
    layer[0].fb_id=7; attempt(NONE,0,0,0,false);
    attempt(WRONG_PITCH,1,0,0,false);
    attempt(FAIL_TEST,1,1,0,false);
    attempt(NEW_OWNER,1,1,0,false);
    attempt(NEW_MODE,1,1,0,false);
    attempt(FAIL_COMMIT,1,1,1,false);
    attempt(LOST_FB,1,1,1,false);
    attempt(NONE,1,1,1,true);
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
#ifdef PANEL_PIXELS
    // Only the mock mapping exists here. Export the digit strip via an anonymous pipe.
    char id[33] = {0};
    assert(fread(id, 1, 32, stdin) == 32 && getchar() == EOF && !ferror(stdin));
    assert(strspn(id, "0123456789abcdef") == 32);
    allocations = tests = commits = frees = 0;
    memset(pixels, 0, sizeof(pixels));
#ifdef VELOX_REBIND_LAB
    struct receipt_route route;
    uint32_t saved;
    transition = SDE_FULL;
    clones = destroyed = 0;
    assert(receipt_handoff(-1, &res, &route, &saved));
    uint32_t fb = receipt_buffer(-1, (uint16_t)strtoul(id+28, NULL, 16));
    assert(receipt_rebind(-1, route, saved, fb, 0));
    assert(clones == 1 && destroyed == 1);
#else
    assert(receipt_splash(-1, (uint16_t)strtoul(id+28, NULL, 16)));
#endif
    assert(allocations == 1 && tests == 1 && commits == 1 && frees == 1);
    for (size_t y = 1810; y < 2006; ++y)
        assert(fwrite(pixels + y*6000 + 356*4, 4, 728, stdout) == 728);
    assert(!fflush(stdout));
#endif
    return 0;
}
