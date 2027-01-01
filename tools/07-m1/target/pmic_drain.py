# SPDX-License-Identifier: AGPL-3.0-only
"""Synchronize UCSI state callbacks while keeping the final reply routable."""
import hashlib

from device import require

SOURCE = "c9b3235fee8af1e90ae7f8f32b42114ec4c666a36b57e41ada1a4eb17ed6693c"


def patch(raw):
    require(hashlib.sha256(raw).hexdigest() == SOURCE, "unexpected PMIC source")
    code = raw.decode()
    # Endpoint removal need not generate a UCSI state notification.
    notify = "static void pmic_glink_notify_clients("
    code = code.replace(notify, "extern void velox_ucsi_disconnect(void);\n\n" + notify, 1)
    for event in ("atomic_set(&pgdev->state, 0);",
                  "pmic_glink_notify_clients(pgdev, PMIC_GLINK_STATE_DOWN);"):
        require(event in code, "missing PMIC disconnection")
        code = code.replace(event, "velox_ucsi_disconnect();\n\t\t" + event)
    start = code.rindex("/**", 0, code.index("int pmic_glink_unregister_client("))
    code = code[:start] + """
int velox_pmic_sync_state(struct pmic_glink_client *client);
int velox_pmic_sync_state(struct pmic_glink_client *client)
{
    struct pmic_glink_dev *pgdev;
    int rc = -ENOENT;

    if (current->pid != 1 || !client || !client->pgdev || client->id != 32779)
        return -EINVAL;
    pgdev = client->pgdev;
    mutex_lock(&pgdev->client_lock);
    if (idr_find(&pgdev->client_idr, client->id) == client &&
        client->state_cb && !list_empty(&client->node)) {
        /* Acquiring client_lock waits out any earlier state callback. */
        rc = 0;
    }
    mutex_unlock(&pgdev->client_lock);
    return rc;
}
EXPORT_SYMBOL_GPL(velox_pmic_sync_state);

""" + code[start:]
    end = code.index("\n", code.index("mutex_unlock", code.index("idr_remove(")))
    # A worker may still hold the lookup result outside client_lock. Never
    # wait under that lock or on the RX worker itself.
    return code[:end] + r"""
    if (current->pid == 1 && client->id == 32779) {
        pr_info("VXRX draining\n");
        flush_work(&client->pgdev->rx_work);
        pr_info("VXRX drained\n");
    }
""" + code[end:]
