// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <string.h>

// Accept the compiled pair exactly once. The module gets only compiled values.
static bool panel_selection(char *line, const char *primary, const char *secondary) {
    const char *expected[] = {primary, secondary};
    static const char prefix[] = "msm_drm.dsi_display";
    unsigned seen = 0;
    char *state = NULL;
    for (unsigned i = 0; i < 2; ++i)
        if (!strchr(expected[i], ':') || strpbrk(expected[i], " \t\r\n\"'") ||
            strlen(expected[i]) >= 512) return false;
    for (char *arg = strtok_r(line, " \t\r\n", &state); arg; arg = strtok_r(NULL, " \t\r\n", &state)) {
        if (!strcmp(arg, "--")) break;
        // A quoted token can change how the kernel groups the following options.
        if (strchr(arg, '"')) return false;
        size_t i = 0;
        while (prefix[i] && (arg[i] == prefix[i] || (prefix[i] == '_' && arg[i] == '-'))) ++i;
        if (prefix[i]) continue;
        if (memcmp(arg, prefix, i) || (arg[i] != '0' && arg[i] != '1') || arg[i+1] != '=') return false;
        unsigned port = arg[i] - '0';
        if ((seen & (1u << port)) || strcmp(arg+i+2, expected[port])) return false;
        seen |= 1u << port;
    }
    return seen == 3;
}
