# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only checks bracketing a future init_boot_b rescue. No state transitions."""
import re

from cold_return import endpoint, verify_return
from device import adb, require
from entry import run
from fastboot_rejoin import identify, query
from init_restore import PROFILES, QUERIES, SIZE
from return_audit import observe
from usb_watch import registry


def value(key, response):
    require(key in QUERIES, "unreviewed query")
    text = response.stdout + "\n" + response.stderr
    lines = re.findall("^"+re.escape(key)+r":[ \t]*([^\r\n]*)", text, re.M)
    if response.returncode:
        require(key.split(":")[0] in ("has-slot", "is-logical") and not lines and
                response.returncode == 1 and "variable not found" in text.lower()
                and "timeout" not in text.lower(), "required Fastboot query failed")
        return None
    require(len(lines) == 1 and "FAILED" not in text, "ambiguous Fastboot value")
    raw = lines[0].strip()
    if key.startswith(("has-slot:", "is-logical:")):
        require(raw == "no", "unexpected slot or logical mapping")
        return raw
    require(re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}|[1-9][0-9]{0,19}", raw),
            "malformed capacity")
    number = int(raw, 0)
    require(number == (SIZE if key.startswith("partition-size:") else 805306368),
            "unexpected Fastboot capacity")
    return number


def preflight(identity, command=run, scan=registry):
    # identity comes from the same in-memory Fastboot session, never a saved USB ID.
    def sample():
        query(command, scan, identity)
        result = {}
        for key in QUERIES:
            require(identify(command, scan) == identity, "Fastboot device changed")
            observed = value(key, command("-s", identity[0], "getvar", key))
            require(result.setdefault(key, observed) == observed, "unstable SDK response")
        return result

    first = sample()
    require(sample() == first, "Fastboot variables changed")
    query(command, scan, identity)
    missing = tuple(k.split(":")[0] for k, v in first.items() if v is None)
    require(missing in PROFILES, "untested Fastboot variables")
    return dict(target="init_boot_b", capacity=SIZE, missing=list(missing), rounds=2,
                write_verified=False, restore_verified=False)


def after_return(before, snapshots, manifest, read=adb, scan=registry):
    # A host-side OKAY does not participate in this decision.
    after = endpoint(read, scan)
    verify_return(before, read, scan)
    require(endpoint(read, scan) == after, "Android changed on return")

    def pinned(*args):
        if args == ("devices", "-l"):
            listing = read(*args)
            rows = [row.split() for row in listing.splitlines() if "usb:" in row]
            require(len(rows) == 1 and rows[0][:2] == [after.serial, "device"]
                    and after.token in rows[0], "different Android transport")
            return listing
        require(args[:3] == ("-t", after.token.split(":")[1], "shell"), "unexpected Android target")
        return read(*args)

    result = observe(snapshots, manifest, pinned)
    require(endpoint(read, scan) == after, "Android changed during readback")
    require(result["state"] == "baseline" and result["gpt_exact"] and result["b_checks_passed"],
            "B state differs from the original backup")
    return dict(result, same_android_device=True, new_android_transport=True,
                original_b_state_verified=True)
