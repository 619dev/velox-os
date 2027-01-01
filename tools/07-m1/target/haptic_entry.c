// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. The receiver is a uinput device created by this PID 1.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include "isolation.h"

#define NAME "Velox virtual FF"
#define CHECK(x) do { if (!(x)) { dprintf(1, "VXFF fail %d %d\n", __LINE__, errno); return 1; } } while (0)

static int send_pattern(int fd, int number, bool reject) {
    char name[64] = {0};
    struct input_id id;
    CHECK(ioctl(fd, EVIOCGNAME(sizeof name), name) > 0 && !strcmp(name, NAME));
    CHECK(!ioctl(fd, EVIOCGID, &id) && id.bustype == BUS_VIRTUAL);
    for (int group = 0; group < 2; group++) {
        int count = 1 + (group ? number % 3 : number / 3);
        for (int i = 0; i < count; i++) {
            struct ff_effect effect = {.type = FF_CONSTANT, .id = -1, .replay.length = 90,
                                       .u.constant.level = 4096};
            int rc = ioctl(fd, EVIOCSFF, &effect);
            if (reject) return rc < 0 && errno == EIO ? 0 : 1;
            CHECK(rc == 0 && effect.id == 0);
            struct input_event ev = {.type = EV_FF, .code = effect.id, .value = 1};
            CHECK(write(fd, &ev, sizeof ev) == sizeof ev);
            usleep(90000);
            ev.value = 0;
            CHECK(write(fd, &ev, sizeof ev) == sizeof ev);
            CHECK(!ioctl(fd, EVIOCRMFF, (int)effect.id));
            if (i+1 < count) usleep(180000);
        }
        if (!group) usleep(850000);
    }
    return 0;
}

static int receive(int u, pid_t child, int number) {
    bool reject = number < 0;
    int remaining = 2 + number/3 + number%3;
    int stage = 0;
    for (;;) {
        struct pollfd p = {.fd=u, .events=POLLIN};
        CHECK(poll(&p, 1, 3000) == 1 && (p.revents & POLLIN));
        struct input_event ev;
        CHECK(read(u, &ev, sizeof ev) == sizeof ev);
        if (ev.type == EV_UINPUT && ev.code == UI_FF_UPLOAD) {
            struct uinput_ff_upload up = {.request_id=ev.value};
            CHECK(stage == 0 && !ioctl(u, UI_BEGIN_FF_UPLOAD, &up));
            CHECK(up.effect.type == FF_CONSTANT && up.effect.id == 0 &&
                  up.effect.u.constant.level == 4096 && up.effect.replay.length == 90);
            up.retval = reject ? -EIO : 0;
            CHECK(!ioctl(u, UI_END_FF_UPLOAD, &up));
            if (reject) { dprintf(1,"VXFF rejected\n"); break; }
            stage = 1;
        } else if (ev.type == EV_FF && ev.code == 0) {
            // ff-core issues a second stop just before erase.
            if (stage == 3 && ev.value == 0) { stage++; continue; }
            CHECK((stage == 1 && ev.value == 1) || (stage == 2 && ev.value == 0));
            dprintf(1, "VXFF %d %lld\n", ev.value,
                    (long long)ev.time.tv_sec*1000000 + ev.time.tv_usec);
            stage++;
        } else if (ev.type == EV_UINPUT && ev.code == UI_FF_ERASE) {
            struct uinput_ff_erase erase = {.request_id=ev.value};
            CHECK(stage == 4 && !ioctl(u, UI_BEGIN_FF_ERASE, &erase) && erase.effect_id == 0);
            erase.retval = 0;
            CHECK(!ioctl(u, UI_END_FF_ERASE, &erase));
            stage = 0;
            if (!--remaining) break;
        } else CHECK(false);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    return 0;
}

static int exercise(void) {
    CHECK(!mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NODEV|MS_NOSUID|MS_NOEXEC, NULL));
    CHECK(lab() && isolated() && !mkdir("/run", 0700));
    CHECK(!mknod("/run/ui", S_IFCHR|0600, makedev(10,223)));
    int u = open("/run/ui", O_RDWR|O_NONBLOCK);
    CHECK(u >= 0 && !ioctl(u, UI_SET_EVBIT, EV_FF) && !ioctl(u, UI_SET_FFBIT, FF_CONSTANT));
    struct uinput_setup setup = {.id.bustype = BUS_VIRTUAL, .name = NAME, .ff_effects_max = 1};
    CHECK(!ioctl(u, UI_DEV_SETUP, &setup) && !ioctl(u, UI_DEV_CREATE));
    char input[64]={0}, path[192];
    CHECK(ioctl(u, UI_GET_SYSNAME(sizeof input), input) > 0 && numbered(input, "input"));
    snprintf(path, sizeof path, "/sys/devices/virtual/input/%s", input);
    DIR *dir = opendir(path);
    CHECK(dir);
    int fd = -1;
    for (struct dirent *e; (e = readdir(dir)); ) {
        if (!numbered(e->d_name, "event")) continue;
        CHECK(fd < 0 && strlen(e->d_name) < 24);
        snprintf(path, sizeof path, "/sys/devices/virtual/input/%s/%.24s/dev", input, e->d_name);
        FILE *fp = fopen(path, "r");
        unsigned major, minor;
        CHECK(fp && fscanf(fp,"%u:%u", &major, &minor)==2 && !fclose(fp) && major==13);
        CHECK(!mknod("/run/ff", S_IFCHR|0600, makedev(major, minor)));
        fd = open("/run/ff", O_RDWR|O_NONBLOCK);
        CHECK(fd >= 0);
    }
    CHECK(!closedir(dir) && fd >= 0);
    const char *token = getenv("VELOX_RUN");
    CHECK(token && strlen(token) == 32 && strspn(token, "0123456789abcdef") == 32);
    unsigned code = 0;
    for (unsigned i=0; i<32; i++) {
        unsigned digit = token[i] <= '9' ? token[i]-'0' : token[i]-'a'+10;
        code = (16*code+digit)%9;
    }
    // Exercise all encodings, then a fresh challenge whose number is not logged.
    for (int trial = -1; trial <= 9; trial++) {
        int n = trial == 9 ? (int)code : trial;
        pid_t child = fork();
        CHECK(child >= 0);
        if (!child) _exit(send_pattern(fd, n, n < 0));
        CHECK(!receive(u, child, n));
        dprintf(1, "VXFF done %d\n", trial);
    }
    CHECK(!close(fd) && !ioctl(u, UI_DEV_DESTROY) && !close(u));
    return 0;
}

int main(void) {
    if (getpid()!=1) return 1;
    if (!exercise()) dprintf(1, "VXFF complete\n");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
