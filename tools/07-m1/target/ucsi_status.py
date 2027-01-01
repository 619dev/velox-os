# SPDX-License-Identifier: AGPL-3.0-only
"""Build the diagnostic UCSI driver against the pinned vendor and strict kernel."""
import hashlib
import json
from pathlib import Path
import shutil
import sys

from device import require
from rehearse import record
from target import pmic_drain
from target.interfaces import inventory, inspect_module, compare, kernel_exports

SOURCE = "f256c7975c7fb854b5f6499d4f05b5ce4bfc03f004b045ff59463c1cc90da565"
DRIVER = "ucsi_glink"
STATUS = "velox_ucsi_status"


def patch(raw):
    require(hashlib.sha256(raw).hexdigest() == SOURCE, "unexpected UCSI source")
    code = raw.decode()

    def replace(old, new):
        nonlocal code
        require(code.count(old) == 1, "ambiguous UCSI patch")
        code = code.replace(old, new)

    replace("struct ucsi_dev {", """#include <linux/delay.h>
extern int velox_pmic_sync_state(struct pmic_glink_client *client);
extern void velox_ucsi_finish(int result);

struct ucsi_dev {
    bool velox_stopping;
    bool velox_removing;
    bool velox_delay_ack;
    bool velox_received;
    bool velox_attempted;
    atomic_t velox_transitions;
    int velox_result;""")
    replace("\tatomic_set(&udev->state, state);", """    atomic_inc(&udev->velox_transitions);
    if (udev->velox_stopping) {
        mutex_unlock(&udev->state_lock);
        return;
    }
    atomic_set(&udev->state, state);""")
    replace("\tatomic_set(&udev->state, PMIC_GLINK_STATE_UP);", """    atomic_set(&udev->velox_transitions, 0);
    atomic_set(&udev->state, PMIC_GLINK_STATE_UP);""")
    # Only the branch following a successful wait counts. The stock down-state
    # shortcut also returns zero but skips both transmission and the wait.
    replace("\n\tif (sync) {\n\t\trc = wait_for_completion_timeout", """
    if (current->pid == 1 && udev->velox_removing && !sync)
        udev->velox_received = true;

    if (sync) {
        rc = wait_for_completion_timeout""")
    replace("\treturn ucsi_qti_glink_write(udev, offset, val, val_len, false);", """
    if (current->pid == 1 && udev->velox_removing) {
        u64 disable = UCSI_SET_NOTIFICATION_ENABLE;
        int result;

        udev->velox_received = false;
        result = ucsi_qti_glink_write(udev, offset, val, val_len, false);
        if (udev->velox_attempted || offset != UCSI_CONTROL ||
            val_len != sizeof(disable) || memcmp(val, &disable, sizeof(disable)))
            udev->velox_result = -EPROTO;
        else if (result < 0)
            udev->velox_result = result;
        else
            udev->velox_result = udev->velox_received ? 0 : -ENOMSG;
        udev->velox_attempted = true;
        return result;
    }
    return ucsi_qti_glink_write(udev, offset, val, val_len, false);""")
    replace("\tcon_num = UCSI_CCI_CONNECTOR(cci);", """
    if (udev->velox_stopping) {
        mutex_unlock(&udev->state_lock);
        return 0;
    }
    con_num = UCSI_CCI_CONNECTOR(cci);""")
    replace("\treinit_completion(&udev->write_ack);", """
    reinit_completion(&udev->write_ack);
#ifdef VELOX_UCSI_DELAY_TEST
    WRITE_ONCE(udev->velox_delay_ack, current->pid == 1 && !sync && udev->velox_removing);
#endif""")
    replace("\tmutex_unlock(&udev->write_lock);", """
#ifdef VELOX_UCSI_DELAY_TEST
    WRITE_ONCE(udev->velox_delay_ack, false);
#endif
    mutex_unlock(&udev->write_lock);""")
    replace("\tcomplete(&udev->write_ack);", r"""
#ifdef VELOX_UCSI_DELAY_TEST
    if (READ_ONCE(udev->velox_delay_ack)) {
        pr_info("VXRX callback begin\n");
        complete(&udev->write_ack);
        msleep(250);
        pr_info("VXRX callback end\n");
        return 0;
    }
#endif
    complete(&udev->write_ack);""")
    begin = code.index("\tcancel_work_sync(&udev->notify_work);", code.index("static int ucsi_remove("))
    end = code.index("\tif (rc < 0)", begin)
    code = code[:begin] + """
    int transitions = atomic_read(&udev->velox_transitions);
    int state_rc;

    mutex_lock(&udev->state_lock);
    udev->velox_stopping = true;
    mutex_unlock(&udev->state_lock);
    /* Never nest client_lock inside state_lock. Earlier callbacks can still
     * schedule work after releasing state_lock, so synchronize first. */
    state_rc = velox_pmic_sync_state(udev->client);
    cancel_work_sync(&udev->setup_work);
    cancel_work_sync(&udev->unregister_work);
    cancel_work_sync(&udev->notify_work);
    udev->velox_attempted = false;
    udev->velox_result = -EINPROGRESS;
    if (udev->ucsi) {
        WRITE_ONCE(udev->velox_removing, true);
        ucsi_unregister(udev->ucsi);
        WRITE_ONCE(udev->velox_removing, false);
    }
    rc = pmic_glink_unregister_client(udev->client);
    cancel_work_sync(&udev->notify_work);
    ucsi_qti_clean_notification(udev);
    if (udev->ucsi) {
        ucsi_destroy(udev->ucsi);
    }
""" + code[end:]
    replace("\treturn rc;\n}\n\nstatic const struct of_device_id ucsi_match_table", """
    if (transitions != atomic_read(&udev->velox_transitions))
        udev->velox_result = -ESTALE;
    velox_ucsi_finish(rc || state_rc ? -EIO : udev->velox_result);
    return rc;
}

static const struct of_device_id ucsi_match_table""")
    return code


def prepare(delay=True):
    source = Path("/work/linux/drivers/usb/typec/ucsi")
    build = Path("observer")
    build.mkdir()
    (build/"ucsi_glink.c").write_text(patch((source/"ucsi_glink.c").read_bytes()))
    pmic = Path("/work/linux/drivers/soc/qcom/pmic_glink.c")
    (build/"pmic_glink.c").write_text(pmic_drain.patch(pmic.read_bytes()))
    shutil.copy(source/"ucsi.h", build)
    shutil.copy(Path(__file__).with_name(STATUS+".c"), build)
    flags = "ccflags-y += -DVELOX_UCSI_DELAY_TEST\n" if delay else ""
    (build/"Makefile").write_text(flags+"obj-m := pmic_glink.o velox_ucsi_status.o ucsi_glink.o\n")
    modules, _ = inventory(Path("/vendor_boot.img").read_bytes())
    names = [k.replace("-", "_") for k in record("adsp-usb")["order"]]
    peers = {k: modules[k] for k in names}
    Path("baseline.json").write_text(json.dumps(peers))
    with Path("peers.symvers").open("w") as out:
        for name, info in peers.items():
            if name not in (DRIVER, "pmic_glink"):
                for symbol, crc in info["exported"].items():
                    print(f"0x{crc:08x}", symbol, "vendor/"+name, "EXPORT_SYMBOL_GPL", "", sep="\t", file=out)


def verify():
    modules = json.loads(Path("baseline.json").read_text())
    core = kernel_exports(Path("/strict/vmlinux.symvers").read_text())
    original = modules[DRIVER]
    exports = modules["pmic_glink"]["exported"]
    for name in ("pmic_glink", STATUS, DRIVER):
        modules[name] = inspect_module(Path(name+".ko"))
        require(modules[name]["vermagic"].split() == [record("strict-target")["release"],
                *original["vermagic"].split()[1:]], "different module version")
    require(modules[DRIVER]["exported"] == original["exported"] and
            set(modules[STATUS]["exported"]) == {"velox_ucsi_finish", "velox_ucsi_disconnect"} and
            "velox_ucsi_disconnect" in modules["pmic_glink"]["required"] and
            "velox_ucsi_finish" in modules[DRIVER]["required"], "incompatible observer")
    actual = dict(modules["pmic_glink"]["exported"])
    require(actual.pop("velox_pmic_sync_state", None) is not None and actual == exports and
            "velox_pmic_sync_state" in modules[DRIVER]["required"], "incompatible PMIC driver")
    loaded = set()
    for name in modules:
        if name == "pmic_glink":
            loaded.add(STATUS)
            require(not compare(core, modules, loaded)["errors"], "status dependency missing")
        loaded.add(name)
        require(not compare(core, modules, loaded)["errors"], "invalid module dependencies at "+name)


if __name__ == "__main__":
    {"stage": prepare, "embedded": lambda: prepare(False), "check": verify}[sys.argv[1]]()
