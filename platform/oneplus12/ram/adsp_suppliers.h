// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "rail_check.h"

// This is only a prerequisite check. Never request firmware or a remote boot here.
static bool adsp_suppliers_ready(const char *root, const struct link_check *providers,
                                 size_t count, const struct rail_check *rails, size_t nrails) {
    if (count != 24 || nrails != 2) return false;
    for (size_t i = 0; i < count; i++)
        if (!bound_link(&providers[i])) return false;
    return rail_count(root, rails, nrails) == 2;
}
