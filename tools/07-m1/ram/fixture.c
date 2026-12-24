// SPDX-License-Identifier: AGPL-3.0-only
// Only present in the QEMU fixture. No physical USB or disk passthrough.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <termios.h>
#include <unistd.h>

static void fail(const char *msg) {
    perror(msg);
    reboot(RB_POWER_OFF);
    _exit(1);
}

#include "callbacks.h"

static void load(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0 || syscall(SYS_finit_module, fd, "", 0)) fail(path);
    close(fd);
}

static void peer(int fd, const char *mode) {
    if (!strcmp(mode, "silent")) { sleep(10); _exit(1); }
    struct termios t;
    if (tcgetattr(fd, &t)) fail("host tty");
    cfmakeraw(&t);
    if (tcsetattr(fd, TCSANOW, &t)) fail("host raw");
    usleep(300000);
    if (!strcmp(mode, "invalid")) {
        write(fd, "PING ../../xx\n", 14);
        sleep(10);
        _exit(1);
    }
    if (!strcmp(mode, "callbacks")) callback_trial(fd);
    else if (write(fd, "PIN", 3) != 3) fail("fragment");
    usleep(40000);
    if (write(fd, "G 6af8b231\n", 11) != 11) fail("request");
    char expected[] = "VELOX07 waffle ram-only 6af8b231\n";
    char buf[sizeof expected - 1];
    size_t n = 0;
    while (n < sizeof buf) {
        ssize_t r = read(fd, buf + n, sizeof buf - n);
        if (r <= 0) fail("host read");
        n += r;
    }
    if (memcmp(buf, expected, sizeof buf)) fail("unexpected frame");
    puts("HOST ttyACM0 verified 6af8b231");
    fflush(stdout);
    if (write(fd, !strcmp(mode, "badack") ? "NOK\n" : "ACK\n", 4) != 4) fail("ack");
    sleep(10);
    _exit(0);
}

int main(void) {
    if (getpid() != 1) return 1;
    const char *mode = getenv("CASE");
    if (!mode) fail("mode");
    if (!strcmp(mode, "disk")) {
        load("/virtio_mmio.ko");
        load("/virtio_blk.ko");
        usleep(500000);
    }
    {
        const char *mods[] = {"/usb-common.ko", "/usbcore.ko", "/udc-core.ko", "/configfs.ko",
            "/libcomposite.ko", "/u_serial.ko", "/usb_f_acm.ko", "/cdc-acm.ko",
            "/dummy_hcd.ko", "/g_serial.ko", NULL};
        for (int i = 0; mods[i]; i++) load(mods[i]);
        int fd = -1;
        for (int i = 0; i < 100 && fd < 0; i++) {
            usleep(50000);
            fd = open("/dev/ttyACM0", O_RDWR|O_NOCTTY|O_NONBLOCK);
        }
        if (fd < 0 || fcntl(fd, F_SETFL, 0)) fail("ttyACM0");
        pid_t child = fork();
        if (child < 0) fail("fork");
        if (!child) peer(fd, mode);
        close(fd);
    }
    execl("/probe", "/probe", NULL);
    fail("exec");
}
