// SPDX-License-Identifier: AGPL-3.0-only
// The persistent target needs a writable COW device. Use only a throwaway
// copy from initramfs. The exposed snapshot must itself be read-only.
#pragma once
static int kernel_snapshot_lab(void) {
    int file=open("/lib/system.cow",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    struct stat st;
    uint32_t header[4];
    CHECK(file>=0 && !fstat(file,&st) && S_ISREG(st.st_mode) &&
          st.st_size>0 && st.st_size<=(256u<<20) &&
          read(file,header,sizeof header)==sizeof header &&
          header[0]==0x70416e53 && header[1]==1 && header[2]==1 && header[3]==8);
    CHECK(!mknod("/dev/loop1",S_IFBLK|0600,makedev(7,1)));
    int cow=open("/dev/loop1",O_RDWR|O_CLOEXEC);
    struct loop_config cfg={.fd=file,.info.lo_flags=LO_FLAGS_AUTOCLEAR};
    CHECK(cow>=0 && !ioctl(cow,LOOP_CONFIGURE,&cfg));
    close(file);
    int fd=open("/dev/dm-control",O_RDWR|O_CLOEXEC);
    struct request r;
    prepare(&r,"system_a");
    CHECK(fd>=0 && !ioctl(fd,DM_DEV_CREATE,&r));
    dev_t dev=r.io.dev;
    prepare(&r,"system_a");
    r.io.target_count=1;
    struct dm_target_spec *spec=(void *)r.table.data;
    spec->length=132u<<11;
    strcpy(spec->target_type,"snapshot");
    static const char params[]="/dev/vx-base 7:1 P 8";
    memcpy(spec+1,params,sizeof params);
    spec->next=(sizeof *spec+sizeof params+7)&~7u;
    CHECK(!ioctl(fd,DM_TABLE_LOAD,&r));
    prepare(&r,"system_a");
    CHECK(!ioctl(fd,DM_DEV_SUSPEND,&r));
    prepare(&r,"system_a");
    CHECK(!ioctl(fd,DM_DEV_STATUS,&r) && r.io.dev==dev &&
          (r.io.flags&DM_READONLY_FLAG) && (r.io.flags&DM_ACTIVE_PRESENT_FLAG));
    close(fd);
    close(cow);
    CHECK(!mknod("/dev/system_a",S_IFBLK|0600,dev));
    dprintf(1,"VXROOT kernel snapshot active\n");
    return 0;
}
