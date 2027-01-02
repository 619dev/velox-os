// SPDX-License-Identifier: AGPL-3.0-only
// QEMU-only dm-user read server. A single synthetic replacement block, never a merge.
#pragma once
struct vx_msg { uint64_t seq, type, flags, sector, len; };

static int serve_snapshot(int ctl, int base, int replacement, int early) {
    static struct { struct vx_msg h; unsigned char data[2u<<20]; } packet;
    int notified=0;
    for (;;) {
        struct vx_msg *h=&packet.h;
        CHECK(read(ctl,h,sizeof *h)==sizeof *h && h->type==0 && h->len &&
              h->len<=sizeof packet.data && h->sector<(132u<<11));
        uint64_t pos=h->sector*512;
        CHECK(h->len<=(132u<<20)-pos && pread(base,packet.data,h->len,pos)==(ssize_t)h->len);
        if (pos<4096) {
            size_t len=h->len<4096-pos ? h->len : 4096-pos;
            CHECK(pread(replacement,packet.data,len,pos)==(ssize_t)len);
            if (!notified++) dprintf(1,early ? "VXROOT early block served\n" :
                                      "VXROOT replacement served\n");
        }
        size_t total=sizeof *h+h->len;
        CHECK(write(ctl,&packet,total)==(ssize_t)total);
        if (early) return 0;
    }
}

static int snapshot_lab(void) {
    int replacement=open("/lib/replace.bin",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if (replacement<0) { dprintf(1,"VXROOT snapshot unavailable\n"); return -1; }
    struct stat st;
    CHECK(!fstat(replacement,&st) && S_ISREG(st.st_mode) && st.st_size==4096);
    int base=open("/dev/vx-base",O_RDONLY|O_CLOEXEC);
    int fd=open("/dev/dm-control",O_RDWR|O_CLOEXEC);
    CHECK(base>=0 && fd>=0);
    struct request r;
    prepare(&r, "system_a");
    CHECK(!ioctl(fd,DM_DEV_CREATE,&r));
    dev_t dev=r.io.dev;
    prepare(&r, "system_a");
    r.io.target_count=1;
    struct dm_target_spec *spec=(void *)r.table.data;
    spec->length=132u<<11;
    strcpy(spec->target_type,"user");
    strcpy((char *)(spec+1),"0 0 vx-system");
    spec->next=(sizeof *spec+sizeof "0 0 vx-system"+7)&~7u;
    CHECK(!ioctl(fd,DM_TABLE_LOAD,&r));
    CHECK((!mkdir("/proc",0555) || errno==EEXIST) && !mount("proc","/proc","proc",MS_RDONLY,NULL));
    FILE *misc=fopen("/proc/misc","r");
    CHECK(misc);
    unsigned minor_id;
    char name[128];
    do { CHECK(fscanf(misc,"%u %127s",&minor_id,name)==2); } while (strcmp(name,"dm-user/vx-system"));
    fclose(misc);
    CHECK(!mknod("/dev/vx-user",S_IFCHR|0600,makedev(10,minor_id)));
    int ctl=open("/dev/vx-user",O_RDWR|O_CLOEXEC);
    CHECK(ctl>=0);
    pid_t server=fork();
    CHECK(server>=0);
    if (!server) {
        close(fd);
        _exit(serve_snapshot(ctl,base,replacement,1)!=0);
    }
    // Keep the same dm-user channel open in PID 1 across both workers.
    prepare(&r, "system_a");
    CHECK(!ioctl(fd,DM_DEV_SUSPEND,&r));
    prepare(&r, "system_a");
    CHECK(!ioctl(fd,DM_DEV_STATUS,&r) && r.io.dev==dev && (r.io.flags&DM_READONLY_FLAG)
          && (r.io.flags&DM_ACTIVE_PRESENT_FLAG));
    close(fd);
    CHECK(!mknod("/dev/system_a",S_IFBLK|0600,dev));
    dprintf(1,"VXROOT snapshot ready\n");
    // One direct read drains the early worker without populating the page cache.
    // No other reader is allowed until the second process is ready.
    static unsigned char probe[4096] __attribute__((aligned(4096)));
    unsigned char expected[4096];
    int system=open("/dev/system_a",O_RDONLY|O_CLOEXEC|O_DIRECT);
    CHECK(system>=0 && pread(system,probe,sizeof probe,0)==sizeof probe);
    close(system);
    int status;
    CHECK(waitpid(server,&status,0)==server && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(pread(replacement,expected,sizeof expected,0)==sizeof expected &&
          !memcmp(probe,expected,sizeof expected));
    int ready[2];
    CHECK(!pipe2(ready,O_CLOEXEC));
    server=fork();
    CHECK(server>=0);
    if (!server) {
        close(ready[0]);
        if (!access("/lib/no-handoff",F_OK)) _exit(2);
        if (write(ready[1],"R",1)!=1) _exit(3);
        close(ready[1]);
        serve_snapshot(ctl,base,replacement,0);
        _exit(1);
    }
    close(ready[1]);
    close(ctl); close(base); close(replacement);
    char ack;
    ssize_t n=read(ready[0],&ack,1);
    close(ready[0]);
    if (n!=1 || ack!='R') {
        dprintf(1,"VXROOT handoff rejected\n");
        return -1;
    }
    dprintf(1,"VXROOT handoff ready\n");
    return 0;
}
