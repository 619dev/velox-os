// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"

#ifndef CARD_SYS
#define CARD_SYS "/sys"
#endif

// Inspect only sysfs until the primary node, device number, driver, module
// and unique reverse link all agree. Ignore connector and render nodes.
static bool board_card(void) {
    static const struct link_check mdp = {
        "mdp", CARD_SYS "/bus/platform/drivers/msm_drm",
        CARD_SYS "/firmware/devicetree/base/soc/qcom,mdss_mdp@ae00000",
        CARD_SYS "/module/msm_drm"
    };
    DIR *dir = opendir(CARD_SYS "/class/drm");
    if (!dir) return false;
    bool ok = false, found = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { ok = !errno && found; break; }
        const char *s = e->d_name;
        if (strncmp(s, "card", 4) || !s[4] || strspn(s+4, "0123456789") != strlen(s+4)) continue;
        if (found || strcmp(s, "card0") || e->d_type != DT_LNK) break;
        found = true;
    }
    if (closedir(dir) || !ok) return false;
    int card = open(CARD_SYS "/class/drm/card0", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (card < 0) return false;
    ok = same_node(card, ".", CARD_SYS "/dev/char/226:0");
    int attr = openat(card, "dev", O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    char value[7];
    if (attr < 0 || read(attr, value, sizeof value) != 6 || memcmp(value, "226:0\n", 6)) ok = false;
    if (attr >= 0 && close(attr)) ok = false;
    int parent = openat(card, "device", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (parent < 0 || !bound_device(&mdp, parent)) ok = false;
    if (parent >= 0 && close(parent)) ok = false;
    return !close(card) && ok;
}
