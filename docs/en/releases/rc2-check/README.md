# 0.3.0-rc.2 standalone startup

[中文](../../../releases/rc2-check/README.md) · [Documentation](../../README.md)

2026-12-19. Linux ARM64, Debian 13, QEMU 10.0.13, virt-9.2, TCG with 2 cores, 3072 MiB storage, no network connection. GTK uses X11/Xvfb at 1280×1800 resolution; the menu bar has a height of 25 pixels. The input file is the final system.tar.gz file. Details and logs of each step of the process can be found in the [verification report](../../../releases/rc2-check/checks.txt). The container only mounts the archive, test directories, and independent output directories; no repositories or pre-configured data disks are used.

## Fixes and results

[rc.1 Default window](../rc1-check/README.md) does not support the 720×1440 mode required by the compositor. rc.2 passes `video=Virtual-1:720x1440@60e` to Virtual-1, and GTK uses `zoom-to-fit=on`. The display area is automatically scaled; no changes have been made to the compositor, kernel files, initrd, root partition, or SDK. Both rounds of GTK directly execute the unpacked launcher. There is no change in window size, nor are any guest services replaced.

| Method | Enter Home (Guest Seconds) | Power Down (Guest Seconds) | Results |
| --- | ---: | ---: | --- |
| GTK Start | 41.617 | 51.512 | 640×505, press Enter to unlock, menu mode for shutdown |
| GTK Persistent Disk Restart | 40.991 | 50.897 | Same window size, volume identifier, and test files remain the same |
| No window opened initially | 40.096 | 44.866 | QMP unlock and shutdown |
| Restart of persistent disk without window | 39.870 | 44.744 | Successful restart of the same volume |

<img src="../../../releases/rc2-check/gtk-1.png" width="47%" alt="First desktop session in the default GTK window"> <img src="../../../releases/rc2-check/gtk-2.png" width="47%" alt="Desktop after rebooting with persistent storage">

All four wheels were checked for lock screen, desktop settings, normal exit procedures, and shutdown markings using e2fsck -fn. No missing display modes, layout timeouts, system service reboots, kernel panics, or ext4 errors were detected. After the first shutdown using GTK, the host wrote data to a dedicated test file. After the second shutdown, the contents of the file were compared with the volume markings. This verifies that the launcher retains persistent storage, and does not replace application-related tests.

## How to repeat the tests

- The [GTK driver](../../../../tools/03-m7/check-gtk) is used when running in Linux containers with GTK enabled. It requires xdotool, Xvfb, xauth, libgdk-3, and Python 3. The archive and script are mounted as specified in the script; an empty writable directory /proof is also mounted. The menu coordinates are based on the default theme for Debian. The script does not send any window adjustment events.
- [No window driver](../../../../tools/03-m7/check-system) within the container only replaces the display parameters of the extraction script and adds a local QMP socket, while keeping the same kernel command line. Place the system packages in out/rc2, set M7_OUT=rc2 and M7_BUILDER to the ID of the locally verified ARM64 builder image. Then execute tools/03-m7/check-system headless. The output directory must not exist.
- This is the launch and delivery phase of the regression process. All M7 long-term tests, mobile device inputs, and external signatures have been rerun. No coverage was provided for Wayland, any GTK themes, or other QEMU versions. The old version history is provided for reference only.
