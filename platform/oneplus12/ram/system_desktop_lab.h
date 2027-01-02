// SPDX-License-Identifier: AGPL-3.0-only
// QEMU-only portrait display + synthetic input. No device passthrough.
#pragma once
#include <linux/uinput.h>
#include <sys/syscall.h>

static int virtual_input(const char *name, int code) {
    int fd=open("/dev/uinput",O_WRONLY|O_CLOEXEC);
    struct uinput_setup cfg={.id.bustype=BUS_VIRTUAL};
    strcpy(cfg.name,name);
    CHECK(fd>=0 && !ioctl(fd,UI_SET_EVBIT,EV_KEY) && !ioctl(fd,UI_SET_KEYBIT,code));
    CHECK(!ioctl(fd,UI_DEV_SETUP,&cfg) && !ioctl(fd,UI_DEV_CREATE));
    return fd;
}

static int node(const char *path,const char *device, int mode) {
    FILE *f=fopen(path,"r");
    unsigned a,b;
    CHECK(f && fscanf(f,"%u:%u",&a,&b)==2);
    fclose(f);
    CHECK(!mknod(device,S_IFCHR|mode,makedev(a,b)));
    return 0;
}

static int portrait(void) {
    int fd=open("/lib/portrait.ko",O_RDONLY|O_CLOEXEC);
    CHECK(fd>=0 && !syscall(SYS_finit_module,fd,"",0));
    close(fd);
    CHECK(!mount("tmpfs","/system/dev","tmpfs",MS_NOSUID,"size=1m"));
    CHECK(!mount("proc","/system/proc","proc",MS_RDONLY|MS_NODEV|MS_NOSUID,NULL));
    CHECK(!mkdir("/system/dev/input",0755) && !mkdir("/system/dev/dri",0755));
    CHECK(!node("/sys/class/drm/card0/dev","/system/dev/dri/card0",0600));
    CHECK(!node("/sys/class/misc/uinput/dev","/dev/uinput",0600));
    int keyboard=virtual_input("QEMU Virtio Keyboard",KEY_ENTER);
    CHECK(keyboard>=0 && virtual_input("QEMU Virtio Tablet",BTN_LEFT)>=0);
    unsigned found=0;
    for (int i=0;i<32;i++) {
        char path[96],name[64],dest[64];
        snprintf(path,sizeof path,"/sys/class/input/event%d/device/name",i);
        FILE *f=fopen(path,"r");
        if (!f) continue;
        CHECK(fgets(name,sizeof name,f));
        fclose(f);
        if (strcmp(name,"QEMU Virtio Keyboard\n") && strcmp(name,"QEMU Virtio Tablet\n")) continue;
        snprintf(path,sizeof path,"/sys/class/input/event%d/dev",i);
        snprintf(dest,sizeof dest,"/system/dev/input/event%d",i);
        CHECK(!node(path,dest,0600));
        found++;
    }
    CHECK(found==2);
    CHECK(!mknod("/system/dev/null",S_IFCHR|0600,makedev(1,3)));
    return keyboard;
}

static pid_t launch(const char *app) {
    pid_t pid=fork();
    if (!pid) {
        execl(app,app,NULL);
        _exit(127);
    }
    return pid;
}

static int desktop(int keyboard, int notify) {
    CHECK(!mkdir("/run/velox-display",0700) && !mkdir("/run/velox-ui",0700));
    pid_t display=launch("/usr/lib/velox/compositor");
    CHECK(display>0);
    pid_t shell=launch("/usr/lib/velox/desktop");
    CHECK(shell>0);
    for (int i=0;i<150;i++) {
        char heartbeat[32];
        ssize_t n=recv(notify,heartbeat,sizeof heartbeat,MSG_DONTWAIT);
        CHECK((n<0 && errno==EAGAIN) || (n==10 && !memcmp(heartbeat,"WATCHDOG=1",10)));
        CHECK(waitpid(display,NULL,WNOHANG)==0 && waitpid(shell,NULL,WNOHANG)==0);
        if (i==80) {
            struct input_event events[2]={{.type=EV_KEY,.code=KEY_ENTER},{.type=EV_SYN,.code=SYN_REPORT}};
            for (int value=1;value>=0;value--) {
                events[0].value=value;
                CHECK(write(keyboard,events,sizeof events)==sizeof events);
                usleep(90000);
            }
        }
        usleep(100000);
    }
    dprintf(1,"VXROOT desktop alive\n");
    CHECK(!kill(shell,SIGTERM) && !kill(display,SIGTERM));
    return 0;
}
