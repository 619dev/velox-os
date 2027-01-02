// SPDX-License-Identifier: AGPL-3.0-only
// QEMU only. No access to UFS. Loop backing file comes from the test initramfs.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/fs.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { dprintf(1,"VXROOT failure line=%d errno=%d\n",__LINE__,errno); return -1; } } while (0)

#define OPENSSL_API_COMPAT 0x10100000L
#include "system_linear_lab.h"
#include "system_snapshot_lab.h"
#include "system_kernel_cow_lab.h"

#ifdef VX_DESKTOP
#include "system_desktop_lab.h"
static int keyboard;
#endif

static int session(void) {
    CHECK(!mount("tmpfs", "/run", "tmpfs", MS_NOSUID|MS_NODEV|MS_NOEXEC, "size=1m"));
    CHECK(!mkdir("/run/velox",0700));
    int notify = socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_path="/run/notify"};
    struct timeval timeout = {.tv_sec=6};
    CHECK(notify >= 0 && !bind(notify,(void *)&addr,sizeof addr));
    CHECK(!setsockopt(notify,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout));
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char *env[] = {"NOTIFY_SOCKET=/run/notify",NULL};
        execle("/usr/lib/velox/velox-sessiond","velox-sessiond",NULL,env);
        _exit(127);
    }
    char msg[128] = {0};
    CHECK(recv(notify,msg,sizeof msg,0) >= 8 && !memcmp(msg,"READY=1\n",8));
    CHECK(recv(notify,msg,sizeof msg,0) == 10 && !memcmp(msg,"WATCHDOG=1",10));
    pid_t ctl = fork();
    CHECK(ctl >= 0);
    if (!ctl) {
        execl("/usr/lib/velox/veloxctl","veloxctl","status",NULL);
        _exit(127);
    }
    int status;
    CHECK(waitpid(ctl,&status,0)==ctl && WIFEXITED(status) && !WEXITSTATUS(status));
#ifdef VX_DESKTOP
    CHECK(!desktop(keyboard,notify));
#endif
    CHECK(!kill(pid,SIGTERM) && waitpid(pid,&status,0)==pid);
    close(notify);
    dprintf(1,"VXROOT session verified\n");
    return 0;
}



static int verify_mapping(void) {
    static const unsigned char expected[] = {
#include "system_digest.inc"
    };
    _Static_assert(sizeof expected == SHA256_DIGEST_LENGTH, "invalid system pin");
    SHA256_CTX ctx;
    unsigned char buf[65536], hash[SHA256_DIGEST_LENGTH];
    int fd = open("/dev/system_a", O_RDONLY|O_CLOEXEC);
    CHECK(fd >= 0 && SHA256_Init(&ctx));
    for (unsigned i = 0; i < (132u << 20) / sizeof buf; i++) {
        CHECK(read(fd,buf,sizeof buf) == sizeof buf && SHA256_Update(&ctx,buf,sizeof buf));
    }
    CHECK(read(fd,buf,1) == 0 && !close(fd) && SHA256_Final(hash,&ctx));
    if (memcmp(hash,expected,sizeof hash)) {
        dprintf(1,"VXROOT digest rejected\n");
        return -1;
    }
    return 0;
}

static int run(void) {
    CHECK(getpid()==1 && !mount("sysfs","/sys","sysfs",MS_RDONLY,NULL));
    char model[32]={0};
    int fd=open("/sys/firmware/devicetree/base/model",O_RDONLY);
    CHECK(fd>=0 && read(fd,model,sizeof model)==sizeof "linux,dummy-virt" &&
          !memcmp(model,"linux,dummy-virt",sizeof "linux,dummy-virt"));
    close(fd);
#ifdef VX_REPLAY
    struct stat view;
    CHECK(!lstat("/lib/system.img",&view) && S_ISREG(view.st_mode) && view.st_size==(140u<<20));
    CHECK(!truncate("/lib/system.img",16ULL<<30));
#endif
#ifdef VX_PRIVATE_SUPER
    const char *modules[]={"/lib/virtio_mmio.ko","/lib/virtio_blk.ko"};
    for (unsigned i=0;i<2;i++) {
        int mod=open(modules[i],O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
        CHECK(mod>=0 && !syscall(SYS_finit_module,mod,"",0));
        close(mod);
    }
    for (unsigned i=0;i<100 && access("/sys/block/vda/dev",F_OK);i++) usleep(50000);
    FILE *number=fopen("/sys/block/vda/dev","r");
    unsigned maj,min;
    CHECK(number && fscanf(number,"%u:%u",&maj,&min)==2);
    fclose(number);
    dev_t backing=makedev(maj,min);
    CHECK(!mknod("/dev/vda",S_IFBLK|0400,backing));
    int image=open("/dev/vda",O_RDONLY|O_CLOEXEC|O_NOFOLLOW), ro=0;
    uint64_t bytes=0;
    CHECK(image>=0 && !ioctl(image,BLKROGET,&ro) && ro==1 &&
          !ioctl(image,BLKGETSIZE64,&bytes) && bytes==(16ULL<<30));
#else
    int image=open("/lib/system.img",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;
    CHECK(image>=0 && !fstat(image,&st) && S_ISREG(st.st_mode));
    CHECK(!mknod("/dev/loop0",S_IFBLK|0600,makedev(7,0)));
    int loop=open("/dev/loop0",O_RDONLY|O_CLOEXEC);
    struct loop_config cfg={.fd=image,.info.lo_flags=LO_FLAGS_READ_ONLY|LO_FLAGS_AUTOCLEAR};
    CHECK(loop>=0 && !ioctl(loop,LOOP_CONFIGURE,&cfg));
    dev_t backing=makedev(7,0);
    uint64_t bytes=st.st_size;
#endif
    struct vx_map map;
    if (system_lp(image, bytes, 132u<<20, &map)) {
        dprintf(1,"VXROOT LP rejected\n");
        return -1;
    }
#ifdef VX_PRIVATE_SUPER
    CHECK(!map.updated && access("/lib/system.cow",F_OK)<0 && errno==ENOENT);
    dprintf(1,"VXROOT private super read-only\n");
#endif
    CHECK(!create_linear(&map,backing));
    if (map.updated) {
        if (access("/lib/system.cow",F_OK)==0) {
            if (kernel_snapshot_lab()) return -1;
        } else if (snapshot_lab()) return -1;
    }
    if (verify_mapping()) return -1;
    CHECK(!mkdir("/system",0755));
    if (mount("/dev/system_a","/system","ext4",MS_RDONLY|MS_NODEV|MS_NOSUID,"noload")) {
        dprintf(1,"VXROOT mount rejected errno=%d\n",errno);
        return -1;
    }
#ifndef VX_PRIVATE_SUPER
    close(loop);
#endif
    close(image);
#ifdef VX_DESKTOP
    keyboard=portrait();
    CHECK(keyboard>=0);
#endif
    CHECK(!chdir("/system") && !chroot(".") && !chdir("/"));
    CHECK(open("/etc/os-release",O_WRONLY|O_CLOEXEC)==-1 && errno==EROFS);
    dprintf(1,"VXROOT read-only system\n");
    return session();
}

int main(void) {
    run();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
