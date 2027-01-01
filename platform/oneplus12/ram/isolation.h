// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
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

#ifndef VELOX_PANEL_CANDIDATE
static bool lab(void) {
    char buf[64];
    static const char expected[] = "linux,dummy-virt";
    int fd = open("/sys/firmware/devicetree/base/compatible", O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == sizeof expected && !memcmp(buf, expected, sizeof expected);
}
#endif
