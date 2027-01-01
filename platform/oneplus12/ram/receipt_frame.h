// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

// XRGB8888 in a caller-owned scanout buffer. Keep the run code visible without a font service.
static bool receipt_frame(void *mem, size_t bytes, unsigned pitch, uint16_t code) {
    if (!mem || (uintptr_t)mem % 4 || pitch % 4 || pitch < 1440*4 || bytes / pitch < 3168) return false;
    static const uint8_t hex[16][7] = {
        {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},{30,1,1,14,1,1,30},
        {2,6,10,18,31,2,2},{31,16,16,30,1,1,30},{14,16,16,30,17,17,14},{31,1,2,4,8,8,8},
        {14,17,17,14,17,17,14},{14,17,17,15,1,1,14},{14,17,17,31,17,17,17},{30,17,17,30,17,17,30},
        {15,16,16,16,16,16,15},{30,17,17,17,17,17,30},{31,16,16,30,16,16,31},{31,16,16,30,16,16,16}
    };
    for (int y = 0; y < 3168; ++y) {
        uint32_t *row = (uint32_t *)((uint8_t *)mem + (size_t)y*pitch);
        for (int x = 0; x < 1440; ++x) {
            uint32_t rgb = 0x080e1b;
            int dx = x < 720 ? 719-x : x-720;
            if (y >= 1110 && y < 1610 && dx < 336-(y-1110)/2 && dx >= 166-(y-1110)/2)
                rgb = x < 720 ? 0x33e5ce : 0x73a8ff;
            if (y >= 1810 && y < 2006 && x >= 356 && x < 1084) {
                int col = (x-356)/28;
                unsigned digit = (code >> (12-4*(col/7))) & 15;
                if (col%7 < 5 && (hex[digit][(y-1810)/28] & (16 >> (col%7)))) rgb = 0xf0f6ff;
            }
            row[x] = rgb;
        }
    }
    return true;
}
