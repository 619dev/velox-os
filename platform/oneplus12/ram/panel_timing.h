// SPDX-License-Identifier: AGPL-3.0-only
#pragma once

// Called after reading cell-index (or falling back to the child index).
static inline bool velox_panel_timing(int requested, unsigned int cell, int *topology)
{
    if (requested >= 0 && (unsigned int)requested == cell)
        return true;
    *topology = -1;  // Use this timing's own default topology.
    return false;
}
