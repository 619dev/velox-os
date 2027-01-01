// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"

#ifndef ADSP_SYS
#define ADSP_SYS "/sys"
#endif

#define ADSP_BASE ADSP_SYS "/firmware/devicetree/base/soc/remoteproc-adsp@03000000"
static const struct link_check adsp_links[] = {
    {"adsp", ADSP_SYS "/bus/platform/drivers/qcom_q6v5_pas", ADSP_BASE,
     ADSP_SYS "/module/qcom_q6v5_pas"},
    {"loader", ADSP_SYS "/bus/platform/drivers/adsp-loader",
     ADSP_SYS "/firmware/devicetree/base/soc/qcom,msm-adsp-loader", ADSP_SYS "/module/adsp_loader_dlkm"},
    {"channel", ADSP_SYS "/bus/rpmsg/drivers/pmic_glink_rpmsg",
     ADSP_BASE "/glink-edge/qcom,pmic_glink_rpmsg", ADSP_SYS "/module/pmic_glink"}
};

static bool adsp_value(int fd, const char *key, const char *value) {
    int attr = openat(fd, key, O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (attr < 0) return false;
    char buf[32];
    ssize_t n = read(attr, buf, sizeof buf);
    return !close(attr) && n > 0 && (size_t)n == strlen(value) && !memcmp(buf, value, n);
}

static bool adsp_running(void) {
    const char *root = ADSP_SYS "/class/remoteproc";
    for (size_t i = 0; i < sizeof adsp_links/sizeof *adsp_links; i++)
        if (!bound_link(&adsp_links[i])) return false;
    DIR *dir = opendir(root);
    if (!dir) return false;
    bool found = false, ok = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { ok = !errno && found; break; }
        if (strncmp(e->d_name, "remoteproc", 10)) continue;
        if (!e->d_name[10] || strspn(e->d_name+10, "0123456789") != strlen(e->d_name+10)) break;
        int fd = openat(dirfd(dir), e->d_name, O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        if (fd < 0) break;
        if (!same_node(fd, "device/of_node", ADSP_BASE)) { close(fd); continue; }
        int parent = openat(fd, "device", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        int children = openat(parent, "remoteproc", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        struct stat actual, back;
        bool valid = !found && parent >= 0 && children >= 0 &&
                     !fstat(fd, &actual) && !fstatat(children, e->d_name, &back, 0) &&
                     actual.st_dev == back.st_dev && actual.st_ino == back.st_ino &&
                     bound_device(&adsp_links[0], parent)
                     && same_node(fd, "subsystem", root)
                     && adsp_value(fd, "state", "running\n")
                     && adsp_value(fd, "firmware", "adsp.mdt\n")
                     && adsp_value(fd, "state", "running\n");
        if (children >= 0) close(children);
        if (parent >= 0) close(parent);
        close(fd);
        if (!valid) break;
        found = true;
    }
    closedir(dir);
    return ok;
}
