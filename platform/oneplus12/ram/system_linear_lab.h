// SPDX-License-Identifier: AGPL-3.0-only
// Two extents of the RAM-only loop0 image. Never map a physical device.
#pragma once
#include <linux/dm-ioctl.h>

struct request {
    struct dm_ioctl io;
    union {
        struct dm_target_spec alignment;
        char data[512];
    } table;
};

static void prepare(struct request *r) {
    memset(r, 0, sizeof *r);
    r->io.version[0] = DM_VERSION_MAJOR;
    r->io.data_size = sizeof *r;
    r->io.data_start = offsetof(struct request, table);
    strcpy(r->io.name, "system_a");
    r->io.flags = DM_READONLY_FLAG;
}

static int create_linear(void) {
    CHECK(!mknod("/dev/dm-control", S_IFCHR|0600, makedev(10,236)));
    int fd = open("/dev/dm-control", O_RDWR|O_CLOEXEC);
    CHECK(fd >= 0);
    struct request r;
    prepare(&r);
    CHECK(!ioctl(fd, DM_DEV_CREATE, &r));
    dev_t dev = r.io.dev;
    prepare(&r);
    r.io.target_count = 2;
    // Stored as 1 MiB padding, logical tail (68 MiB), gap, logical head (64 MiB).
    const unsigned sectors = 2048;
    const unsigned start[] = {0,64}, length[] = {64,68}, backing[] = {70,1};
    size_t pos = 0;
    for (int i = 0; i < 2; ++i) {
        struct dm_target_spec *spec = (void *)(r.table.data + pos);
        CHECK(pos + sizeof *spec + 32 <= sizeof r.table.data);
        spec->sector_start = start[i]*sectors;
        spec->length = length[i]*sectors;
        strcpy(spec->target_type,"linear");
        int n = snprintf((char *)(spec+1), 32, "7:0 %u", backing[i]*sectors);
        CHECK(n > 0 && n < 32);
        spec->next = (sizeof *spec + n + 8) & ~(size_t)7;
        pos += spec->next;
    }
    CHECK(!ioctl(fd, DM_TABLE_LOAD, &r));
    prepare(&r);
    CHECK(!ioctl(fd, DM_DEV_SUSPEND, &r));
    prepare(&r);
    CHECK(!ioctl(fd, DM_DEV_STATUS, &r) && r.io.dev == dev &&
          (r.io.flags & DM_READONLY_FLAG) && (r.io.flags & DM_ACTIVE_PRESENT_FLAG));
    close(fd);
    CHECK(!mknod("/dev/system_a", S_IFBLK|0600, dev));
    dprintf(1,"VXROOT system_a linear ready\n");
    return 0;
}
