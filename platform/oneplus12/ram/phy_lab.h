// SPDX-License-Identifier: AGPL-3.0-only
// Test original OTA modules in a diskless virt guest, never on a phone.
#pragma once
#include <sys/syscall.h>
#if defined(VELOX_WAFFLE_PROBE) || defined(VELOX_ACM_TEST)
#error PHY load tests require a dedicated virtual machine
#endif

static int insert_phy(const char *file) {
    int fd = open(file, O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return -1;
    int error = syscall(SYS_finit_module, fd, "", 0) ? errno : 0;
    close(fd);
    dprintf(1, "PHY %s errno=%d\n", file, error);
    return error;
}

static bool registered(const char *name) {
    char path[128];
    snprintf(path, sizeof path, "/sys/module/%s/drivers", name);
    DIR *dir = opendir(path);
    if (!dir) return false;
    struct dirent *e;
    unsigned found = 0;
    while ((e = readdir(dir))) {
        if (strncmp(e->d_name, "platform:", 9)) continue;
        dprintf(1, "PHY %s %s\n", name, e->d_name);
        ++found;
    }
    closedir(dir);
    return found == 1;
}

static const char *phy_lab(const char *mode) {
    static const char repeater[] = "/lib/modules/repeater-qti-pmic-eusb2.ko";
    if (!lab() || !isolated()) return "reject phy platform";
    if (!strcmp(mode, "no-pmic")) {
        int err = insert_phy("/lib/modules/ucsi_glink.ko");
        return err == ENOENT && access("/sys/module/ucsi_glink", F_OK)
               && errno == ENOENT && isolated() ? "role dependency rejected" : "reject control";
    }
    if (!strcmp(mode, "orphan")) {
        int err = insert_phy(repeater);
        return err == ENOENT && access("/sys/module/repeater_qti_pmic_eusb2", F_OK)
               && errno == ENOENT && isolated() ? "phy dependency rejected" : "reject control";
    }
    if (strcmp(mode, "phy") && strcmp(mode, "providers")) return "reject phy mode";
    if (insert_phy("/lib/modules/phy-msm-ssusb-qmp.ko") || !registered("phy_msm_ssusb_qmp"))
        return "reject superspeed";
    if (insert_phy("/lib/modules/repeater.ko") || insert_phy(repeater) ||
        !registered("repeater_qti_pmic_eusb2")) return "reject repeater";
    static const char *const hs[] = {
        "/lib/modules/gh_arm_drv.ko", "/lib/modules/gh_dbl.ko", "/lib/modules/gh_msgq.ko",
        "/lib/modules/gh_rm_drv.ko", "/lib/modules/qcom-scm.ko",
        "/lib/modules/phy-msm-snps-eusb2.ko"
    };
    for (size_t i = 0; i < sizeof hs / sizeof hs[0]; ++i)
        if (insert_phy(hs[i])) return "reject high-speed dependency";
    if (!registered("phy_msm_snps_eusb2")) return "reject high-speed";
    if (!strcmp(mode, "providers")) {
        static const char *const providers[] = {
            "redriver", "debug_symbol", "qcom_hwspinlock", "smem", "secure_buffer",
            "gh_mem_notifier", "mem_buf_dev", "msm_dma_iommu_mapping", "qcom_dma_heaps",
            "minidump", "qcom_ipc_logging", "crm", "proxy-consumer", "debug-regulator",
            "gdsc-regulator", "clk-qcom",
            "qcom_aoss", "qcom_glink", "qcom_glink_smem", "qcom_smd", "rproc_qcom_common",
            "qmi_helpers", "pdr_interface", "pmic_glink", "ucsi_glink", "qti-regmap-debugfs",
            "oplus_mm_kevent", "oplus_mm_kevent_fb",
            "oplusboot", "oplus_ftm_mode", "oplus_charger_present", "boot_mode"
        };
        for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i) {
            char file[96];
            snprintf(file, sizeof file, "/lib/modules/%s.ko", providers[i]);
            if (insert_phy(file)) return "reject provider";
        }
        if (!registered("pmic_glink") || !registered("ucsi_glink")) return "reject role drivers";
    }
    DIR *dir = opendir("/sys/kernel/btf");
    if (!dir) return "reject btf inventory";
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (e->d_name[0] != '.') dprintf(1, "BTF_FILE %s\n", e->d_name);
    }
    closedir(dir);
    return isolated() ? "phy drivers registered" : "reject storage";
}
