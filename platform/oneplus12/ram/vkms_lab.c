// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. Never request a synthetic mode on a physical display.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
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

#define CHECK(x) do { if (!(x)) { dprintf(1,"VXFRAME stop %d errno %d\n",__LINE__,errno); return false; } } while (0)
#define CRC "/sys/kernel/debug/dri/0/crtc-0/crc/"

static bool frame(int fd, uint32_t crtc, uint32_t connector, uint16_t code) {
    struct drm_mode_create_dumb buf = {.width=1440, .height=3168, .bpp=32};
    CHECK(!drmIoctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &buf));
    struct drm_mode_map_dumb map = {.handle=buf.handle};
    CHECK(!drmIoctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &map));
    void *mem = mmap(NULL, buf.size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, map.offset);
    CHECK(mem != MAP_FAILED && receipt_frame(mem, buf.size, buf.pitch, code));
    CHECK(!munmap(mem, buf.size));
    uint32_t fb;
    CHECK(!drmModeAddFB(fd, 1440, 3168, 24, 32, buf.pitch, buf.handle, &fb));
    drmModeModeInfo mode = {.clock=4851, .hdisplay=1440, .hsync_start=1456, .hsync_end=1488,
        .htotal=1516, .vdisplay=3168, .vsync_start=3172, .vsync_end=3176, .vtotal=3200,
        .type=DRM_MODE_TYPE_USERDEF, .name="1440x3168"};
    CHECK(!drmModeSetCrtc(fd, crtc, fb, 0, 0, &connector, 1, &mode));
    drmModeCrtc *active = drmModeGetCrtc(fd, crtc);
    CHECK(active && active->mode_valid && active->buffer_id == fb &&
          active->width == 1440 && active->height == 3168);
    drmModeFreeCrtc(active);
    int stream = open(CRC "data", O_RDONLY|O_CLOEXEC);
    CHECK(stream >= 0);
    char line[64] = {0};
    unsigned seq, sum;
    CHECK(read(stream, line, sizeof(line)-1) > 0 && sscanf(line, "%x %x", &seq, &sum) == 2);
    CHECK(!close(stream));
    dprintf(1, "VXFRAME %04x %08x\n", code, sum);
    return true;
}

static bool run(void) {
    CHECK(!mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL));
    CHECK(lab() && isolated());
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
    drmModeRes *res = drmModeGetResources(fd);
    CHECK(res && res->count_crtcs == 1 && res->count_connectors == 1);
    drmModeConnector *out = drmModeGetConnector(fd, res->connectors[0]);
    CHECK(out && out->connector_type == DRM_MODE_CONNECTOR_VIRTUAL && out->connection == DRM_MODE_CONNECTED);
    int control = open(CRC "control", O_WRONLY|O_CLOEXEC);
    CHECK(control >= 0 && write(control, "auto", 4) == 4 && !close(control));
    CHECK(frame(fd, res->crtcs[0], out->connector_id, 0x12ab));
    CHECK(frame(fd, res->crtcs[0], out->connector_id, 0xcdef));
    drmModeFreeConnector(out);
    drmModeFreeResources(res);
    return !close(fd) && isolated();
}

int main(void) {
    if (getpid() != 1) return 1;
    dprintf(1, "VXFRAME %s\n", run() ? "done" : "rejected");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
