# SPDX-License-Identifier: AGPL-3.0-only
"""Check a witnessed USB transition without opening any ADB service or sending a ZIP."""
from recovery_witness import require


def transition(before, after):
    require(before.serial == after.serial and before.port == after.port,
            "USB phone or physical port changed")
    require(before.instance != after.instance and before.token != after.token,
            "missing new USB instance or transport")


def observe(recovery, read, pause):
    first, mode = read()
    require(mode == "sideload", "not in sideload")
    transition(recovery, first)
    pause(2)
    require(read() == (first, mode), "unstable sideload connection")
    return first


def returned(recovery, sideload, current, mode):
    require(mode == "recovery", "not back in Recovery")
    transition(recovery, sideload)
    transition(sideload, current)
    transition(recovery, current)
    return dict(sideload_transport_verified=True, recovery_reconnected=True,
                package_transfer_verified=False, installation_verified=False)
