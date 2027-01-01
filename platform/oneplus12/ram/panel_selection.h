// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <string.h>

// Only accept fixed-width hex fields in reviewed templates.
// Never forward arbitrary boot arguments to finit_module.
static bool panel_port(const char *pattern, const char *value, char *output) {
    size_t length = strlen(pattern);
    if (length >= 512 || strlen(value) != length) return false;
    for (size_t i = 0; i < length;) {
        if (pattern[i] != '#') {
            if (pattern[i] != value[i]) return false;
            ++i;
            continue;
        }
        size_t width = strspn(pattern+i, "#");
        if (!output || i < 10 ||
            !((width == 8 && !memcmp(pattern+i-10, "PanelID-0x", 10)) ||
              (width == 16 && !memcmp(pattern+i-10, "PanelSN-0x", 10))) ||
            strspn(value+i, "0123456789abcdefABCDEF") != width) return false;
        i += width;
    }
    if (output) memcpy(output, value, length+1);
    return true;
}

static bool panel_pair(char *line, const char *primary, const char *secondary, char values[2][512]) {
    const char *expected[] = {primary, secondary};
    static const char prefix[] = "msm_drm.dsi_display";
    unsigned seen = 0;
    char *state = NULL;
    bool single = !*secondary;
    if (single && values) values[1][0] = 0;
    for (unsigned i = 0; i < (single ? 1u : 2u); ++i)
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
        if ((single && port) || (seen & (1u << port)) || !panel_port(expected[port], arg+i+2, values ? values[port] : NULL)) return false;
        seen |= 1u << port;
    }
    return seen == (single ? 1u : 3u);
}

static inline bool panel_selection(char *line, const char *primary, const char *secondary) {
    return panel_pair(line, primary, secondary, NULL);
}
