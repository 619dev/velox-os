// SPDX-License-Identifier: AGPL-3.0-only
// Diskless virt only. No remote processor boot or USB connection.
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include "adsp_suppliers.h"
#include "isolation.h"
#include "insert_lab.h"
#include "suppliers.h"

static void probe(void) {
    if (mount("sysfs", "/sys", "sysfs", MS_RDONLY|MS_NODEV|MS_NOEXEC|MS_NOSUID, NULL)
        || !lab() || !isolated()) return;
    for (size_t i=0; i<sizeof files/sizeof *files; i++)
        if (insert_phy(files[i])) return;
    if (!isolated()) return;
    if (adsp_suppliers_ready("/sys/class/regulator", providers, sizeof providers/sizeof *providers,
                             rails, sizeof rails/sizeof *rails)) {
        dprintf(1,"VXPRE unexpected hardware\n");
        return;
    }
    unsigned missing = 0;
    for (size_t i=0; i<sizeof providers/sizeof *providers; i++) {
        const struct link_check *p = &providers[i];
        int fd = open(p->driver, O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        bool registered = fd >= 0 && same_node(fd, "module", p->owner);
        if (fd >= 0) close(fd);
        if (!registered) dprintf(1,"VXPRE unregistered %s\n",p->key);
        if (!bound_link(p)) {
            dprintf(1,"VXPRE missing %s\n",p->key);
            missing++;
        }
    }
    int matched = rail_count("/sys/class/regulator", rails, sizeof rails/sizeof *rails);
    dprintf(1,"VXPRE rails %d\n",matched);
    if (missing || matched != 2) dprintf(1,"VXPRE stop\n");
}

int main(void) {
    if (getpid() != 1) return 1;
    probe();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
