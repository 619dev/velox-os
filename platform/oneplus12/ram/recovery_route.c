// SPDX-License-Identifier: AGPL-3.0-only
// Experimental B-slot generic entry. No Android first stage on the normal path.
#define main velox_main
#include "start.c"
#undef main
#ifndef VELOX_GENERIC_PANEL_ID
#error Requires the B-slot generic panel build
#endif
#define OPENSSL_API_COMPAT 0x10100000L
#include <openssl/sha.h>

static const struct pinned {
    const char *path;
    mode_t mode;
    off_t size;
    unsigned char digest[SHA256_DIGEST_LENGTH];
} route_pins[] = {
#include "route_files.inc"
};

static bool matches(const struct pinned *p) {
    int fd = open(p->path, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    SHA256_CTX ctx;
    unsigned char buf[16384], digest[SHA256_DIGEST_LENGTH];
    bool ok = !fstat(fd, &st) && st.st_mode == p->mode && !st.st_uid && !st.st_gid &&
              st.st_nlink == 1 && st.st_size == p->size && SHA256_Init(&ctx);
    off_t left = p->size;
    while (ok && left) {
        ssize_t n = read(fd, buf, sizeof buf);
        ok = n > 0 && n <= left && SHA256_Update(&ctx, buf, n);
        if (ok) left -= n;
    }
    return !close(fd) && ok && SHA256_Final(digest, &ctx) && !memcmp(digest, p->digest, sizeof digest);
}

static bool recovery_board(void) {
    const unsigned long flags = MS_NODEV|MS_NOSUID|MS_NOEXEC;
    if (getenv("CASE") || getenv("VELOX_RUN") || getenv("VELOX_PANEL") || getenv("VELOX_USB") ||
        getenv("VELOX_PMSG") || getenv("VELOX_RETURN") || split_inputs(flags, true) ||
        mount("sysfs", "/sys", "sysfs", flags|MS_RDONLY, NULL)) return false;
    bool ok = pineapple_v2() && isolated();
    return !umount("/sys") && ok;
}

int main(int argc, char **argv) {
    if (getpid() != 1) return velox_main(argc, argv);
    if (argc != 1 || strcmp(argv[0], "/init")) goto reject;
    size_t present = 0;
    for (size_t i = 0; i < RECOVERY_ONLY; ++i) {
        struct stat st;
        if (!lstat(route_pins[i].path, &st)) ++present;
        else if (errno != ENOENT) goto reject;
    }
    if (!present) return velox_main(argc, argv);
    if (present != RECOVERY_ONLY || !recovery_board()) goto reject;
    for (size_t i = 0; i < sizeof route_pins / sizeof *route_pins; ++i)
        if (!matches(&route_pins[i])) goto reject;
    dprintf(1, "VXRECOVERY stock first stage requested\n");
    execv("/orig", argv);
reject:
    dprintf(1, "VXRECOVERY rejected\n");
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
