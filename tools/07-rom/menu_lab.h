// SPDX-License-Identifier: AGPL-3.0-only
// Compiled only inside the diskless guest lab.
#include <linux/uinput.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>

static int keys(int k) {
    FILE *f = fopen("/sys/class/misc/uinput/dev", "r");
    unsigned a, b;
    if (!f || fscanf(f, "%u:%u", &a, &b) != 2) return -1;
    fclose(f);
    if (mknod("/dev/vx-input", S_IFCHR|0600, makedev(a,b))) return -1;
    int fd = open("/dev/vx-input", O_WRONLY|O_NOFOLLOW);
    struct uinput_setup u = {.id.bustype=BUS_VIRTUAL, .name="Velox guest keys"};
    if (fd<0 || ioctl(fd,UI_SET_EVBIT,EV_KEY) || ioctl(fd,UI_SET_KEYBIT,KEY_POWER)
        || ioctl(fd,UI_SET_KEYBIT,KEY_VOLUMEUP) || ioctl(fd,UI_SET_KEYBIT,KEY_VOLUMEDOWN)
        || ioctl(fd,UI_DEV_SETUP,&u) || ioctl(fd,UI_DEV_CREATE)) return -1;
    dprintf(k,"<5>VXMENU input\n");
    close(open("/dev/vx-ready", O_CREAT|O_EXCL|O_WRONLY, 0600));
    return fd;
}

static int press(int fd, int code) {
    struct input_event events[2]={{.type=EV_KEY,.code=code},{.type=EV_SYN,.code=SYN_REPORT}};
    for (int value=1; value>=0; --value) {
        events[0].value=value;
        if (write(fd,events,sizeof events)!=sizeof events) return -1;
        usleep(80000);
    }
    return 0;
}
