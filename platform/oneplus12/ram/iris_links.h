// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include "bound_link.h"

// The QUP wrapper and controller must exist before msm_drm is inserted.
// The two clients and platform driver are registered by msm_drm itself.
static unsigned iris_missing(const struct link_check links[5], bool after_drm) {
    unsigned missing = 0;
    for (unsigned i = 0; i < (after_drm ? 5u : 2u); ++i)
        if (!bound_link(&links[i])) missing |= 1u << i;
    return missing;
}
