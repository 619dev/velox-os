// SPDX-License-Identifier: AGPL-3.0-only
// Userspace glue for the kernel tree's public-domain single-call XZ decoder.
#pragma once
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <linux/xz.h>
#define XZ_DEC_SINGLE
#define kmalloc(size, flags) malloc(size)
#define kfree free
#define vmalloc malloc
#define vfree free
#define memeq(a,b,n) (memcmp(a,b,n)==0)
#define memzero(p,n) memset(p,0,n)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define fallthrough __attribute__((fallthrough))
static inline uint32_t get_le32(const void *p) {
    uint32_t n;
    memcpy(&n,p,sizeof n);
    return n;
}
#define min(a,b) ((a)<(b)?(a):(b))
