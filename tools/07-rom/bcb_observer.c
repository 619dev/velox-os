// SPDX-License-Identifier: AGPL-3.0-only
// Virtual fixture only. The observer never opens a block device.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "menu_lab.h"
#include "usb_lab.h"

int main(void) {
    if (getpid() == 1) {
        execl("/init", "/init", (char *)NULL);
        return 1;
    }
    int k = open("/dev/kmsg", O_WRONLY);
    if (k < 0) return 2;
    char buf[2048], log[131073];
    static const char empty[2048], once[2048] = "bootonce-bootloader";
    char update[2048]="boot-recovery";
    strcpy(update+64,"recovery\n--reason=update_in_progress\n");
    int prev = -1, seen = 0, active = 0;
    int display = access("/vx-vkms.ko", F_OK) == 0;
    int menu = access("/vx-usb.ko", F_OK) == 0;
    int input = menu ? keys(k) : -1, clear = -1;
    if (menu && input < 0) return 4;
    for (int i = 0; i < (menu ? 500 : display ? 400 : 160); ++i) {
        int fd = open("/vx-misc", O_RDONLY|O_NOFOLLOW);
        struct stat st;
        if (fd < 0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || read(fd,buf,sizeof buf)!=sizeof buf) return 3;
        close(fd);
        int state = !memcmp(buf, empty, sizeof buf) ? 0 :
                    !memcmp(buf, once, sizeof buf) ? 1 :
                    !memcmp(buf, update, sizeof buf) ? 3 : 2;
        if (state != prev) {
            dprintf(k,"<5>VXBCB state=%d\n",state);
            prev=state;
        }
        fd=open("/tmp/recovery.log",O_RDONLY|O_NOFOLLOW);
        if (fd>=0) {
            ssize_t n=read(fd,log,sizeof log-1);
            close(fd);
            if (n>0) {
                log[n]=0;
                const char *markers[]={"Boot command: bootonce-bootloader","Starting recovery",
                    "Failed to find/open a drm device","Failed to initialize","--wipe_data",
                    "--sideload","--fastboot","--rescue","Command:", "Supported API:",
                    "Failed to write bootloader message","recovery_ui","Failed to mount",
                    "Failed to drmModeSetCrtc","cannot open any framebuffer","Failed to drmModePageFlip"};
                const char *labels[]={"boot_once","starting","drm_missing","init_failed",
                    "wipe","sideload","fastboot","rescue","command","api","write_failed",
                    "ui","mount_failed","set_failed","fb_missing","flip_failed"};
                _Static_assert(sizeof markers == sizeof labels, "marker count");
                for (unsigned j=0; j<sizeof markers/sizeof markers[0];j++)
                    if ((display || j < 13) && !(seen&(1<<j)) && strstr(log,markers[j])) {
                        seen |= 1<<j;
                        dprintf(k,"<5>VXBCB marker=%s\n",labels[j]);
                    }
            }
        }
        if (display && !active) {
            fd = open("/sys/class/drm/card0-Virtual-1/enabled", O_RDONLY);
            if (fd >= 0) {
                if (read(fd, buf, sizeof buf) == 8 && !memcmp(buf, "enabled\n", 8)) {
                    active = 1;
                    dprintf(k, "<5>VXBCB marker=enabled\n");
                }
                close(fd);
            }
        }
        if (menu && (state == 0 || clear >= 0) && active) {
            if (clear < 0) clear = i;
            int dt = i-clear;
            if (state==2) return 6;
            if (dt==125) {
                if (state!=3) return 7;
                int result=probe_usb(k);
                if (result) return 8;
                usleep(1500000);
                dprintf(k,"<5>VXMENU cancel\n");
                if (press(input,KEY_POWER)) return 9;
            }
            if (dt==25 || dt==45 || dt==80) {
                if (state != (dt==80 ? 3 : 0)) return 10;
                if (press(input,dt==25 ? KEY_VOLUMEDOWN : KEY_POWER)) return 5;
                dprintf(k,"<5>VXMENU key=%d\n",dt);
            }
        }
        usleep(100000);
    }
    dprintf(k,"<5>VXBCB done\n");
    return 0;
}
