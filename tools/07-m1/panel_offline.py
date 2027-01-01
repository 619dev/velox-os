# SPDX-License-Identifier: AGPL-3.0-only
"""Verify a pinned PJD110 panel payload and rehearse the six local backups. No phone I/O."""
import gzip
import json
import re
from pathlib import Path
import secrets
import subprocess
import sys

import gpt_backup
import vendor_backup
from boot_backup import private_file, rehearse
from boot_overlay import check
from builtin.check import digest
from device import require
from fastboot_loopback import CLIENT, capture
from rehearse import record
from target import download
from target.cmdline import vendor_args
from target.image_v4 import decode, trial_args, trial_payload
from target.panel_candidate import key_check, profile as candidate_profile, replay_check


def verify(payload, report, header, prefix, token, *, key=False, rebind=False, retained=False):
    require(retained == (report.get("retain_splash") is True) and (not retained or rebind),
            "wrong splash release profile")
    transport = report["transport"]
    if key:
        key_check(report)
        require(report["physical_key_verified"] is False, "unexpected physical key claim")
    profile = "PJD110-panel-key" if key else "PJD110-panel"
    if rebind:
        require(key and report.get("allow_modeset") is True and report.get("physical_handoff_verified") is False,
                "invalid rebind profile")
        profile = "PJD110-panel-retained" if retained else "PJD110-panel-rebind"
    else:
        require("allow_modeset" not in report, "unexpected modeset capability")
    require(report["profile"] == profile and report["request_present"] is False and
            report["flashable"] is False and report["physical_recovery_verified"] is False and
            len(payload) == transport["payload_bytes"] and digest(payload) == transport["untagged_sha256"]
            and not any(payload[44:1580]), "not the pinned untagged diagnostic")
    image = decode(payload, header, report["kernel_sha256"], transport["limit_bytes"])
    info = report["embedded"]
    start, size = info["kernel_offset"], info["compressed_bytes"]
    require(0 < start < start+size <= len(image) == report["kernel_bytes"] and
            digest(gzip.decompress(image[start:start+size])) == info["archive_sha256"],
            "missing verified display archive")
    tagged = trial_payload(payload, token, panel_id=token)
    require(tagged[:44] == payload[:44] and tagged[1580:] == payload[1580:] and
            trial_args(tagged, payload, token, prefix, panel_id=token) ==
            f"{prefix} VELOX_RUN={token} VELOX_PANEL={token}", "unexpected in-memory request")
    return tagged


def sdk_line(tagged):
    # ABL supplies vendor_boot arguments. Never give the merged kernel line to the SDK.
    raw = tagged[44:1580]
    line, nul, padding = raw.partition(b"\0")
    require(len(raw) == 1536 and nul and not any(padding) and
            re.fullmatch(rb"VELOX_RUN=([0-9a-f]{32}) VELOX_PANEL=\1", line),
            "expected only the matched v4 panel request")
    return line.decode("ascii")


def loopback(path, tagged, abl):
    version = subprocess.check_output([CLIENT, "--version"], text=True, timeout=5).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK version")
    line = sdk_line(tagged)
    for response in ("download_failed", "boot_failed", "accepted"):
        received, code = capture(path, len(tagged), line, response)
        require(received == tagged and (code == 0) == (response == "accepted"), "unexpected SDK response")
    result = download.check(abl.read_bytes(), received, record("fastboot"))
    return dict(client=version, loopback_cases=3, payload_bytes=len(received),
                slot_metadata_update_possible=result["slot_metadata_update_possible"])


def audit(folder, backup, gpt, vendor_block, abl, *, key=False, rebind=False, retained=False):
    base, name = candidate_profile(key, rebind, retained)
    report = record(base+"-candidate")
    replay_check(report, record("panel-board"))
    path = folder/name
    require(private_file(path) == report["transport"]["payload_bytes"], "unexpected payload size")
    require(rehearse(backup) == record("boot-backup") and check(backup, panel=True) == record("boot-overlay"),
            "backup replay changed")
    script = Path(__file__).resolve().parent/"target/panel-audit"
    flags = ["--retained"] if retained else ["--rebind"] if rebind else ["--key"] if key else []
    modules = json.loads(subprocess.check_output([script, folder.absolute(), backup.absolute()] + flags,
                                                cwd=script.parents[3], timeout=90))
    require(modules == record(base+"-modules") and modules["kernel_sha256"] == report["kernel_sha256"],
            "different display module audit")
    with (backup/"boot.img").open("rb") as boot, (backup/"vendor_boot.img").open("rb") as vendor:
        tagged = verify(path.read_bytes(), report, boot.read(4096), vendor_args(vendor.read(4096)), secrets.token_hex(16), key=key, rebind=rebind, retained=retained)
    tables = gpt_backup.replay(gpt)
    block = vendor_backup.rehearse(vendor_block)
    require(tables["units"] == 6 and tables["primary_and_backup_verified"] and tables["local_replay_verified"]
            and block["backup_verified"] and block["local_restore_verified"] and
            not block["historical_rollback_allowed"], "incomplete private recovery set")
    result = dict(loopback(path, tagged, abl), untagged_verified=True, request_in_memory_only=True,
                module_table_verified=modules["module_table_verified"], audited_modules=modules["modules"],
                persistent_write_ruled_out=False, bounded_shutdown_verified=False,
                phone_contacted=False, backup_files_replayed=6, gpt_units_replayed=6,
                vendor_backup_replayed=True, historical_rollback_allowed=False,
                device_restore_verified=False, native_boot_verified=False, flashable=False)
    if key:
        result.update(profile=report["profile"], kernel_sha256=report["kernel_sha256"],
                      physical_key_verified=False)
    if rebind:
        result.update(allow_modeset=True, physical_handoff_verified=False)
    return result


if __name__ == "__main__":
    retained = sys.argv[6:] == ["--retained"]
    rebind = retained or sys.argv[6:] == ["--rebind"]
    key = rebind or sys.argv[6:] == ["--key"]
    require(len(sys.argv) == 6 or key, "expected candidate, boot backups, GPT, vendor backup and ABL")
    print(json.dumps(audit(*(Path(p).absolute() for p in sys.argv[1:6]), key=key, rebind=rebind, retained=retained), indent=2))
