// SPDX-License-Identifier: AGPL-3.0-only
// QEMU loop0 or read-only virtual super. Never map a physical device.
#pragma once
#include <linux/dm-ioctl.h>
#include "system_lp.h"

struct request {
    struct dm_ioctl io;
    union {
        struct dm_target_spec alignment;
        char data[1024];
    } table;
};

static void prepare(struct request *r, const char *name) {
    memset(r, 0, sizeof *r);
    r->io.version[0] = DM_VERSION_MAJOR;
    r->io.data_size = sizeof *r;
    r->io.data_start = offsetof(struct request, table);
    strcpy(r->io.name, name);
    r->io.flags = DM_READONLY_FLAG;
}

static int create_linear(const struct vx_map *map, dev_t backing) {
    CHECK(!mknod("/dev/dm-control", S_IFCHR|0600, makedev(10,236)));
    int fd = open("/dev/dm-control", O_RDWR|O_CLOEXEC);
    CHECK(fd >= 0);
    struct request r;
    const char *name = map->updated ? "vx-base" : "system_a";
    prepare(&r, name);
    CHECK(!ioctl(fd, DM_DEV_CREATE, &r));
    dev_t dev = r.io.dev;
    prepare(&r, name);
    r.io.target_count = map->count;
    uint64_t logical = 0;
    size_t pos = 0;
    for (unsigned i = 0; i < map->count; ++i) {
        struct dm_target_spec *spec = (void *)(r.table.data + pos);
        CHECK(pos + sizeof *spec + 32 <= sizeof r.table.data);
        spec->sector_start = logical;
        spec->length = map->parts[i].length;
        logical += spec->length;
        strcpy(spec->target_type,"linear");
        int n = snprintf((char *)(spec+1), 32, "%u:%u %llu", major(backing), minor(backing), (unsigned long long)map->parts[i].start);
        CHECK(n > 0 && n < 32);
        spec->next = (sizeof *spec + n + 8) & ~(size_t)7;
        pos += spec->next;
    }
    CHECK(!ioctl(fd, DM_TABLE_LOAD, &r));
    prepare(&r, name);
    CHECK(!ioctl(fd, DM_DEV_SUSPEND, &r));
    prepare(&r, name);
    CHECK(!ioctl(fd, DM_DEV_STATUS, &r) && r.io.dev == dev &&
          (r.io.flags & DM_READONLY_FLAG) && (r.io.flags & DM_ACTIVE_PRESENT_FLAG));
    close(fd);
    CHECK(!mknod(map->updated ? "/dev/vx-base" : "/dev/system_a", S_IFBLK|0600, dev));
    dprintf(1,"VXROOT system_a linear ready\n");
    return 0;
}
