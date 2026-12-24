// SPDX-License-Identifier: AGPL-3.0-only
// Lab-only ARM64 PID 1. No devtmpfs, shell, module loader or writable disk.
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static bool numbered(const char *name, const char *prefix) {
    size_t n = strlen(prefix);
    return !strncmp(name, prefix, n) && name[n] &&
           strspn(name + n, "0123456789") == strlen(name + n);
}

static bool isolated(void) {
    struct stat st;
    if (!stat("/sys/module/ufs_qcom", &st) || errno != ENOENT) return false;
    DIR *dir = opendir("/sys/block");
    if (!dir) return false;
    bool safe = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { safe = !errno; break; }
        const char *s = e->d_name;
        if (!strcmp(s, ".") || !strcmp(s, "..") || numbered(s, "ram")) continue;
        if (!numbered(s, "loop")) break;
        char path[300];
        snprintf(path, sizeof path, "/sys/block/%s/size", s);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) break;
        char size[8];
        ssize_t len = read(fd, size, sizeof size);
        close(fd);
        if (len != 2 || memcmp(size, "0\n", 2)) break;
    }
    closedir(dir);
    return safe;
}

static bool lab(void) {
    char buf[64];
    static const char expected[] = "linux,dummy-virt";
    int fd = open("/sys/firmware/devicetree/base/compatible", O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == sizeof expected && !memcmp(buf, expected, sizeof expected);
}

static int gadget(void) {
    // Only the dummy controller set up in the QEMU fixture can reach this path.
    if (access("/sys/class/udc/dummy_udc.0", F_OK)) return -1;
    FILE *f = fopen("/sys/class/tty/ttyGS0/dev", "r");
    if (!f) return -1;
    unsigned maj, min;
    int count = fscanf(f, "%u:%u", &maj, &min);
    fclose(f);
    if (count != 2 || !maj || mknod("/dev/ttyGS0", S_IFCHR | 0600, makedev(maj, min))) return -1;
    int fd = open("/dev/ttyGS0", O_RDWR | O_NONBLOCK | O_NOCTTY | O_NOFOLLOW);
    struct termios t;
    if (fd < 0 || tcgetattr(fd, &t)) return -1;
    cfmakeraw(&t);
    return tcsetattr(fd, TCSANOW, &t) ? -1 : fd;
}

#define ALLOW(call) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_##call, 0, 1), \
                    BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW)
static bool seal(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
        ALLOW(read), ALLOW(write), ALLOW(ppoll), ALLOW(clock_gettime), ALLOW(reboot),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO | EPERM)
    };
    struct sock_fprog prog = { .len = sizeof code / sizeof code[0], .filter = code };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) return false;
    // Check the filter on a harmless path before receiving untrusted bytes.
    return open("/sys", O_RDONLY) < 0 && errno == EPERM;
}

static long millis(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool receive(int fd, char *buf, size_t size, long end) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (size) {
        long now = millis();
        if (now < 0 || now >= end || poll(&p, 1, end - now) != 1 || !(p.revents & POLLIN)) return false;
        ssize_t n = read(fd, buf, size);
        if (n <= 0) return false;
        size -= n;
        buf += n;
    }
    return true;
}

static const char *probe(void) {
    if (mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NODEV|MS_NOSUID|MS_NOEXEC, NULL))
        return "reject sysfs";
    if (!isolated()) return "reject storage";
    if (!lab()) return "reject non-lab";
    int fd = gadget();
    if (fd < 0) return "reject no-acm";
    if (!isolated()) return "reject storage";
    if (!seal()) return "reject sandbox";
    char request[14]; // PING + space + eight lowercase hex digits + LF
    long end = millis() + 4000;
    if (!receive(fd, request, sizeof request, end)) return "reject timeout";
    if (memcmp(request, "PING ", 5) || request[13] != '\n') return "reject request";
    for (int i = 5; i < 13; ++i)
        if (!isdigit((unsigned char)request[i]) && (request[i] < 'a' || request[i] > 'f'))
            return "reject request";
    char reply[] = "VELOX07 waffle ram-only 00000000\n";
    memcpy(reply + sizeof reply - 10, request + 5, 8);
    if (write(fd, reply, sizeof reply - 1) != sizeof reply - 1) return "reject send";
    char ack[4];
    if (!receive(fd, ack, sizeof ack, end) || memcmp(ack, "ACK\n", 4)) return "reject ack";
    return "acm roundtrip ok";
}

int main(void) {
    if (getpid() != 1) return 1;
    const char *result = probe();
    write(1, "VELOX07 ", 8);
    write(1, result, strlen(result));
    write(1, "\n", 1);
    reboot(RB_POWER_OFF);
    for (;;) {}
}
