// SPDX-License-Identifier: GPL-2.0-only
// Included only in the PJD110 diagnostic kernel, after initramfs unpack.
#include <crypto/sha2.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>

struct velox_input {
    const char *path;
    size_t size;
    u8 digest[SHA256_DIGEST_SIZE];
};

static const struct velox_input velox_inputs[] = {
    /* GENERATED_INPUTS */
};

static bool velox_matches(const struct velox_input *input, u8 *buffer)
{
    struct sha256_state state;
    u8 digest[SHA256_DIGEST_SIZE];
    struct file *file;
    struct path path;
    struct inode *inode;
    loff_t pos = 0;
    bool ok = false;

    // Resolve without following symlinks. Never open a replacement device or FIFO.
    if (kern_path(input->path, LOOKUP_NO_SYMLINKS, &path))
        return false;
    inode = d_inode(path.dentry);
    if (!S_ISREG(inode->i_mode) || i_size_read(inode) != input->size)
        goto out;
    file = dentry_open(&path, O_RDONLY, current_cred());
    if (IS_ERR(file))
        goto out;
    sha256_init(&state);
    while (pos < input->size) {
        size_t n = min_t(size_t, PAGE_SIZE, input->size - pos);

        if (kernel_read(file, buffer, n, &pos) != n)
            goto close_file;
        sha256_update(&state, buffer, n);
    }
    sha256_final(&state, digest);
    ok = !memcmp(digest, input->digest, sizeof(digest));
close_file:
    fput(file);
out:
    path_put(&path);
    return ok;
}

static bool velox_inputs_valid(void)
{
    u8 *buffer = kmalloc(PAGE_SIZE, GFP_KERNEL);
    size_t i;

    if (!buffer)
        return false;
    for (i = 0; i < ARRAY_SIZE(velox_inputs); i++) {
        if (!velox_matches(&velox_inputs[i], buffer)) {
            pr_err("VXFILES reject %zu\n", i);
            kfree(buffer);
            return false;
        }
    }
    kfree(buffer);
    pr_notice("VXFILES matched %zu\n", i);
    return true;
}
