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
        if (strncmp(e->d_name, "platform:", 9) && strncmp(e->d_name, "i2c:", 4)) continue;
        dprintf(1, "PHY %s %s\n", name, e->d_name);
        ++found;
    }
    closedir(dir);
    return found == 1;
}

// Driver registration on virt must not be mistaken for a device binding.
static bool no_device(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) return false;
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(dir);
        if (!e) { ok = !errno; break; }
        const char *name = e->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, "module") ||
            !strcmp(name, "uevent") || !strcmp(name, "bind") || !strcmp(name, "unbind")) continue;
        dprintf(1, "unexpected sysfs entry %s/%s\n", path, name);
        break;
    }
    closedir(dir);
    return ok;
}

#include "stages_lab.h"

static const char *phy_lab(const char *mode) {
    static const char repeater[] = "/lib/modules/repeater-qti-pmic-eusb2.ko";
    if (!lab() || !isolated()) return "reject phy platform";
    if (!strcmp(mode, "staged") || !strcmp(mode, "wait-board"))
        return staged_lab(!strcmp(mode, "wait-board"));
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
    bool resources = !strcmp(mode, "resources");
    bool full = resources || !strcmp(mode, "controller");
    bool blocked = !strcmp(mode, "no-charger");
    if (!full && !blocked && strcmp(mode, "phy") && strcmp(mode, "providers")) return "reject phy mode";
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
    if (full || blocked || !strcmp(mode, "providers")) {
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
    if (blocked) {
        if (insert_phy("/lib/modules/wcd_usbss_i2c.ko") != ENOENT ||
            !access("/sys/module/wcd_usbss_i2c", F_OK) || errno != ENOENT ||
            insert_phy("/lib/modules/dwc3-msm.ko") != ENOENT ||
            !access("/sys/module/dwc3_msm", F_OK) || errno != ENOENT ||
            !isolated()) return "reject dependency control";
        return "controller dependency rejected";
    }
    if (resources) {
        static const char *const suppliers[] = {
            "cmd-db", "gcc-pineapple", "icc-debug", "iommu-logger", "msm_gpi", "qcom_iommu_util",
            "qcom-spmi-pmic", "qnoc-qos", "socinfo", "spmi-pmic-arb", "tcsrcc-pineapple",
            "arm_smmu", "i2c-msm-geni", "qcom_rpmh", "clk-rpmh", "icc-bcm-voter",
            "rpmh-regulator", "icc-rpmh", "qnoc-pineapple"
        };
        for (size_t i = 0; i < sizeof suppliers / sizeof suppliers[0]; ++i) {
            char file[96];
            snprintf(file, sizeof file, "/lib/modules/%s.ko", suppliers[i]);
            if (!lab() || !isolated() || insert_phy(file)) return "reject resource provider";
        }
    }
    if (full) {
        static const char *const extra[] = {
            "buildvariant", "oplus_bsp_boot_projectinfo", "device_info", "kernel_fb", "olc",
            "panel_event_notifier", "test-kit", "ufcs_class", "oplus_bsp_fw_update",
            "oplus_chg_v2", "wcd_usbss_i2c", "dwc3-msm"
        };
        for (size_t i = 0; i < sizeof extra / sizeof extra[0]; ++i) {
            if (!lab() || !isolated()) return "reject controller platform";
            char file[96];
            snprintf(file, sizeof file, "/lib/modules/%s.ko", extra[i]);
            if (insert_phy(file)) return "reject controller dependency";
        }
        if (!registered("wcd_usbss_i2c") || !registered("dwc3_msm"))
            return "reject controller registration";
        if (!no_device("/sys/bus/i2c/drivers/wcd-usbss-i2c-driver") ||
            !no_device("/sys/bus/platform/drivers/msm-dwc3") ||
            !no_device("/sys/class/udc")) return "reject unexpected hardware";
        dprintf(1, "PHY unbound no-udc\n");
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
