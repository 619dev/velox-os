// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <string.h>

// Exact approved selection only. Do not forward arbitrary command-line text to finit_module.
static bool panel_selection(char *line, const char *expected) {
    static const char prefix[] = "msm_drm.dsi_display0=";
    bool found = false;
    char *state = NULL;
    if (!strchr(expected, ':') || strpbrk(expected, " \t\r\n\"'")) return false;
    for (char *arg = strtok_r(line, " \t\r\n", &state); arg; arg = strtok_r(NULL, " \t\r\n", &state)) {
        if (!strcmp(arg, "--")) break;
        if (!strncmp(arg, "msm-drm.dsi_display0", sizeof(prefix)-2)) return false;
        if (strncmp(arg, prefix, sizeof(prefix)-1)) continue;
        if (found || strcmp(arg + sizeof(prefix)-1, expected)) return false;
        found = true;
    }
    return found;
}
