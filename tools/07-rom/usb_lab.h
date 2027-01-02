// SPDX-License-Identifier: AGPL-3.0-only
// USB host side of the diskless dummy_hcd loop. Only VX_USB_PACKAGE sends data.
#include <stdint.h>
#include <linux/usbdevice_fs.h>

static int bulk(int fd, unsigned ep, void *data, unsigned len) {
    // Recovery can spend tens of seconds preparing the update between reads.
#ifdef VX_USB_PACKAGE
    const unsigned timeout=180000;
#else
    const unsigned timeout=3000;
#endif
    struct usbdevfs_bulktransfer req = {.ep=ep,.len=len,.timeout=timeout,.data=data};
    return ioctl(fd, USBDEVFS_BULK, &req);
}

#ifdef VX_USB_PACKAGE
#include "usb_package.h"
#endif

static int handshake(int fd, int k) {
    unsigned char desc[512];
    ssize_t n = read(fd, desc, sizeof desc);
    unsigned in=0, out=0, iface=0;
    int adb=0;
    for (int i=0; i+2<=n; i+=desc[i]) {
        int len=desc[i];
        if (len<2 || i+len>n) return -1;
        if (desc[i+1]==4 && len>=9) {
            adb=desc[i+5]==255 && desc[i+6]==66 && desc[i+7]==1;
            if (adb) iface=desc[i+2];
        }
        if (adb && desc[i+1]==5 && len>=7 && desc[i+3]==2) {
            if (desc[i+2]&128) in=desc[i+2];
            else out=desc[i+2];
        }
    }
    if (!in || !out || ioctl(fd,USBDEVFS_CLAIMINTERFACE,&iface)) return -1;
    dprintf(k,"<5>VXMENU interface\n");
    char banner[]="host::";
    const uint32_t cnxn=0x4e584e43;
#ifdef VX_STORAGE
    const unsigned window=65536;
#else
    const unsigned window=4096;
#endif
    uint32_t h[]={cnxn,0x01000000,window,sizeof banner,0,~cnxn};
    for (unsigned i=0; i<sizeof banner; i++) h[4]+=banner[i];
    if (bulk(fd,out,h,sizeof h)!=sizeof h || bulk(fd,out,banner,sizeof banner)!=sizeof banner)
        return -2;
    unsigned char body[4096];
    if (bulk(fd,in,h,sizeof h)!=sizeof h || h[0]!=cnxn || h[5]!=~cnxn ||
        h[3]<10 || h[3]>sizeof body || bulk(fd,in,body,h[3])!=(int)h[3]) return -3;
    uint32_t sum=0;
    for (unsigned i=0;i<h[3];i++) sum+=body[i];
    if (sum!=h[4] || memcmp(body,"sideload::",10)) return -4;
    dprintf(k,"<5>VXMENU sideload_banner\n");
#ifdef VX_USB_PACKAGE
    return virtual_transfer(fd,in,out,h[2]<window ? h[2] : window,k);
#else
    return 0;
#endif
}

static int probe_usb(int k) {
    char path[256];
    ssize_t n=readlink("/sys/bus/usb/devices/1-1",path,sizeof path-1);
    if (n<=0) return 1;
    path[n]=0;
    if (!strstr(path,"/dummy_hcd.0/usb1/1-1")) return -5;
    FILE *f=fopen("/sys/bus/usb/devices/1-1/dev","r");
    unsigned a,b;
    if (!f) return 1;
    int rc=fscanf(f,"%u:%u",&a,&b);
    fclose(f);
    if (rc!=2 || a!=189 || b>=128) return -6;
    if (mknod("/dev/vx-host", S_IFCHR|0600, makedev(a,b))) return -7;
    int fd=open("/dev/vx-host", O_RDWR|O_NOFOLLOW);
    if (fd<0) return -8;
    rc=handshake(fd,k);
    close(fd);
    return rc;
}
