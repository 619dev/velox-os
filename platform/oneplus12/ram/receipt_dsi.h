// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum panel_role { PANEL_UNKNOWN, PANEL_PRIMARY, PANEL_SECONDARY };

// sde_kms_info_add_keystr emits newline-terminated records. The property length
// includes the final NUL. Never log the blob or treat its contents as commands.
static enum panel_role receipt_role(const char *data, size_t len) {
    if (!data || len < 2 || len > 16384 || data[len-1] || data[len-2] != '\n' ||
        memchr(data, 0, len-1)) return PANEL_UNKNOWN;
    const char *fields[] = {"display type=", "panel name=", "panel mode=", "display config="};
    const char *values[][2] = {
        {"primary", "secondary"},
        {"AA545 P 3 A0005 dsc cmd mode panel", "AA545 P 3 A0005 dsc cmd mode panel 2nd"},
        {"command", "command"}, {"single display", "single display"}
    };
    unsigned roles = 3, seen = 0;
    const char *end = data+len-1;
    for (const char *line = data; line < end;) {
        const char *nl = memchr(line, '\n', (size_t)(end-line));
        if (!nl) return PANEL_UNKNOWN;
        size_t size = (size_t)(nl-line);
        for (unsigned i = 0; i < 4; ++i) {
            size_t key = strlen(fields[i]);
            if (size < key || memcmp(line, fields[i], key)) continue;
            if (seen & (1u << i)) return PANEL_UNKNOWN;
            seen |= 1u << i;
            for (unsigned j = 0; j < 2; ++j)
                if (size-key != strlen(values[i][j]) || memcmp(line+key, values[i][j], size-key))
                    roles &= ~(1u << j);
        }
        line = nl+1;
    }
    if (seen != 15) return PANEL_UNKNOWN;
    return roles == 1 ? PANEL_PRIMARY : roles == 2 ? PANEL_SECONDARY : PANEL_UNKNOWN;
}

struct panel_endpoint {
    enum panel_role role;
    uint32_t id, crtc;
};

static const struct panel_endpoint *receipt_pair(const struct panel_endpoint pair[2]) {
    const struct panel_endpoint *p = pair, *s = pair+1;
    if (s->role == PANEL_PRIMARY) { p = pair+1; s = pair; }
    if (p->role != PANEL_PRIMARY || s->role != PANEL_SECONDARY ||
        !p->id || !s->id || p->id == s->id || !p->crtc || p->crtc == s->crtc) return NULL;
    return p;
}
