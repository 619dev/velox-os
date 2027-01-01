// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "remote_value.h"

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

// The message channel can appear only after the remote processor starts.
static int adsp_open(const char *state, bool channel) {
    const char *root = ADSP_SYS "/class/remoteproc";
    for (size_t i = 0; i < (channel ? 3U : 2U); i++)
        if (!bound_link(&adsp_links[i])) return -1;
    DIR *dir = opendir(root);
    if (!dir) return -1;
    int selected = -1;
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { ok = !errno && selected >= 0; break; }
        if (strncmp(e->d_name, "remoteproc", 10)) continue;
        if (!e->d_name[10] || strspn(e->d_name+10, "0123456789") != strlen(e->d_name+10)) break;
        int fd = openat(dirfd(dir), e->d_name, O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        if (fd < 0) break;
        if (!same_node(fd, "device/of_node", ADSP_BASE)) { close(fd); continue; }
        int parent = openat(fd, "device", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        int children = openat(parent, "remoteproc", O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        struct stat actual, back;
        bool valid = selected < 0 && parent >= 0 && children >= 0 &&
                     !fstat(fd, &actual) && !fstatat(children, e->d_name, &back, 0) &&
                     actual.st_dev == back.st_dev && actual.st_ino == back.st_ino &&
                     bound_device(&adsp_links[0], parent)
                     && same_node(fd, "subsystem", root)
                     && adsp_value(fd, "state", state)
                     && adsp_value(fd, "firmware", "adsp.mdt\n")
                     && adsp_value(fd, "state", state);
        if (children >= 0) close(children);
        if (parent >= 0) close(parent);
        if (!valid) { close(fd); break; }
        selected = fd;
    }
    closedir(dir);
    if (!ok && selected >= 0) close(selected);
    return ok ? selected : -1;
}

static bool adsp_matches(int fd, const char *state, bool channel) {
    int current = adsp_open(state, channel);
    if (current < 0) return false;
    struct stat a, b;
    bool ok = fd < 0 || (!fstat(current, &a) && !fstat(fd, &b) &&
                         a.st_dev == b.st_dev && a.st_ino == b.st_ino);
    close(current);
    return ok;
}

static bool adsp_processor(int fd, const char *state) {
    return fd >= 0 && adsp_matches(fd, state, false);
}

static inline bool adsp_running(void) {
    return adsp_matches(-1, "running\n", true);
}
