// SPDX-License-Identifier: AGPL-3.0-only
// Virtual fixture only. Only VX_PACKAGE seeds a simulated misc on RAM disk 15.
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <sys/wait.h>
#include <sys/mount.h>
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

    int prev = -1, active = 0;
#ifndef VX_PACKAGE
    int seen = 0;
#endif
    int display = access("/vx-vkms.ko", F_OK) == 0;
#ifdef VX_PACKAGE
    const int package = 1;
    size_t scanned = 0;
    if (package) {
        int model = open("/sys/firmware/devicetree/base/model", O_RDONLY);
        static const char virt[] = "linux,dummy-virt";
        if (model < 0 || read(model, buf, sizeof buf) != sizeof virt ||
            memcmp(buf, virt, sizeof virt)) return 10;
        close(model);
        const char *target="/dev/block/ram15";
        int src=open("/vx-misc",O_RDONLY|O_NOFOLLOW);
        if (src<0 || read(src,buf,sizeof buf)!=sizeof buf) return 11;
        close(src);
        int dst=open(target,O_WRONLY|O_NOFOLLOW);
        struct stat disk;
        if (dst<0 || fstat(dst,&disk) || !S_ISBLK(disk.st_mode) || disk.st_rdev!=makedev(1,15) || write(dst,buf,sizeof buf)!=sizeof buf) return 12;
        close(dst);
#ifdef VX_STORAGE
        FILE *part=fopen("/sys/block/vda/vda2/size","r");
        unsigned sectors;
        if (!part || fscanf(part,"%u",&sectors)!=1 || sectors!=262144 ||
            access("/sys/block/vda/device/driver",F_OK)) return 15;
        fclose(part);
        pid_t mk=fork();
        if (!mk) {
            execl("/system/bin/make_f2fs","make_f2fs","-f","/dev/block/vda2",NULL);
            _exit(127);
        }
        int status=-1;
        if (mk<0 || waitpid(mk,&status,0)!=mk || status ||
            mount("/dev/block/vda2","/metadata","f2fs",MS_NOSUID|MS_NODEV|MS_NOATIME,NULL)) {
            dprintf(k,"<5>VXSTORE failed format=%d mount=%d\n",status,errno);
            return 16;
        }
        if (mkdir("/metadata/ota",0700) || mkdir("/metadata/ota/snapshots",0700)) {
            dprintf(k,"<5>VXSTORE failed mkdir\n");
            return 17;
        }
        dprintf(k,"<5>VXSTORE mounted\n");
#endif
        close(open("/dev/vx-media-ready",O_CREAT|O_EXCL|O_WRONLY,0600));
    }
#else
    const int package = 0;
#endif
    int menu = access("/vx-usb.ko", F_OK) == 0;
    int input = menu ? keys(k) : -1, clear = -1;
    if (menu && input < 0) return 4;
    // Storage installs are bounded by the outer guest deadline. The old
    // 800-second observation window ended in the middle of larger updates.
#ifdef VX_STORAGE
    const int samples=72000;
#ifdef VX_USB_PACKAGE
    int finish=-1, prompt=0, published=-1;
#endif
#else
    const int samples=package ? 8000 : menu ? 500 : display ? 400 : 160;
#endif
    for (int i = 0; i < samples; ++i) {
        int fd = open(package ? "/dev/block/ram15" : "/vx-misc", O_RDONLY|O_NOFOLLOW);
        struct stat st;
        if (fd < 0 || fstat(fd,&st) ||
            (package ? (!S_ISBLK(st.st_mode) || st.st_rdev!=makedev(1,15)) : !S_ISREG(st.st_mode)) ||
            read(fd,buf,sizeof buf)!=sizeof buf) return 3;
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
#ifdef VX_PACKAGE
            if (lseek(fd, scanned, SEEK_SET) < 0) return 13;
            ssize_t n = read(fd, log, sizeof log - 1);
            close(fd);
            if (n < 0) return 14;
            log[n] = 0;
            char *line = log, *end;
            while ((end = strchr(line, '\n'))) {
                *end = 0;
#ifdef VX_STORAGE
                if (strstr(line,"Update failed") || strstr(line,"Installation aborted") ||
                    strstr(line,"Update attempt failed"))
                    dprintf(k,"<5>VXSTORE finished failure\n");
                if (strstr(line,"Update successfully applied") || strstr(line,"Update successful"))
                {
                    dprintf(k,"<5>VXSTORE finished success\n");
#ifdef VX_USB_PACKAGE
                    if (finish<0) finish=i;
#endif
                }
                if (strstr(line,"Do you want to reboot to recovery now?"))
                {
#ifdef VX_USB_PACKAGE
                    prompt=1;
#endif
                    dprintf(k,"<5>VXSTORE prompt\n");
                }
                if (strstr(line,"ErrorCode::kUpdatedButNotActive"))
                    dprintf(k,"<5>VXSTORE inactive\n");
                if (strstr(line,"Install from ADB complete (status: 0)") ||
                    strstr(line,"Install completed with status 0."))
                    dprintf(k,"<5>VXSTORE status_zero\n");
                const char *stage=strstr(line,"VXCOMPACT ");
                if (stage) dprintf(k,"<5>%.60s\n",stage);
#ifdef VX_USB_PACKAGE
                if (stage && !strcmp(stage,"VXCOMPACT published") && published<0)
                    published=i;
#endif
                if (strstr(line,"Install from ADB complete"))
                    dprintf(k,"<5>VXSTORE adb_complete\n");
                if (strstr(line,"Using legacy Virtual A/B (dm-snapshot)"))
                    dprintf(k,"<5>VXSTORE kernel_snapshots\n");
                if (strstr(line," as snapshot device at "))
                    dprintf(k,"<5>VXSTORE mapped\n");
                if (strstr(line,"Failed to submit transaction in checkpointing"))
                    dprintf(k,"<5>VXSTORE checkpoint_failure\n");
                if (strstr(line,"finished DownloadAction with code ErrorCode::kSuccess"))
                    dprintf(k,"<5>VXSTORE downloaded\n");
                if (strstr(line,"finished FilesystemVerifierAction with code ErrorCode::kSuccess"))
                    dprintf(k,"<5>VXSTORE verified\n");
#endif
                static const struct { const char *match, *label; } events[] = {
                    {"ro.boot.slot_suffix=_b", "boot_b"},
                    {"I:Installing package /tmp/ota/rom.zip with fuse", "local_fuse"},
                    {"Starting a new update file:///sideload/package.zip", "engine"},
                    {"Verifying using certificates: /system/etc/security/otacerts.zip", "certs"},
                    {"Detected a 'full' payload.", "full"},
                    {"ExpectMetadataMounted() failed", "metadata_missing"},
                    {"PrepareSnapshotPartitionsForUpdate failed in recovery. Attempt to overwrite", "fallback"},
                    {"No metadata slot B in /dev/block/bootdevice/by-name/super", "source_b_missing"},
                    {"Unable to initialize partition metadata for slot A", "target_a"},
                    {"Unable to initialize partition metadata for slot B", "target_b"},
                    {"whole-file signature verified against", "zip_verified"},
                    {"Payload signature verification skipped", "payload_skipped"},
                    {"No public keys found for verification.", "no_keys"},
                    {"failed to verify whole-file signature", "bad_zip"},
                    {"Failed to validate metadata signature", "bad_metadata"},
                    {"Ignoring metadata signature validation failures", "ignored"},
                    {"Mandatory metadata signature validation failed", "mandatory"},
                    {"finished DownloadAction with code ErrorCode::kDownloadMetadataSignature", "bad_signature"},
                    {"finished DownloadAction with code ErrorCode::kDownloadInvalidMetadataSignature", "bad_signature"},
                    {"finished DownloadAction with code ErrorCode::kInstallDeviceOpenError", "stopped"},
                };
                for (size_t j = 0; j < sizeof events / sizeof events[0]; j++)
                    if (strstr(line, events[j].match))
                        dprintf(k, "<5>VXPKG %s\n", events[j].label);
                line = end + 1;
            }
            scanned += line - log;
#if defined(VX_USB_PACKAGE) && defined(VX_STORAGE)
            // Disposable QEMU only: test the default post-install menu selection once.
            int confirm=prompt && finish>=0 && i==finish+120;
            if (published>=0) confirm=i==published+120;
            if (confirm && state==3 && !menu && input>=0) {
                dprintf(k,"<5>VXSTORE post_install_key\n");
                if (press(input,KEY_POWER)) return 18;
            }
#endif
            if (!menu) { usleep(100000); continue; }
#else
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
#endif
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
#ifdef VX_USB_PACKAGE
                pid_t host=fork();
                if (host<0) return 8;
                if (!host) {
                    int rc=probe_usb(k);
                    if (rc) dprintf(k,"<5>VXUSB error=%d\n",rc);
                    _exit(rc!=0);
                }
                menu=0;
#else
                int result=probe_usb(k);
                if (result) return 8;
                usleep(1500000);
                dprintf(k,"<5>VXMENU cancel\n");
                if (press(input,KEY_POWER)) return 9;
#endif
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
