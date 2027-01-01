"""Cross-check a single completed strict OTA replay against the pinned build."""
import argparse
import hashlib
import json
from pathlib import Path

from device import require
from rehearse import record


def summarize(folder):
    def read(name):
        return json.loads((folder / (name + ".json")).read_text())

    report = read("report")
    candidate = record("strict-v4")
    kernel = hashlib.sha256((folder / "Image").read_bytes()).hexdigest()
    require(kernel == report["kernel_sha256"] == candidate["kernel_sha256"] ==
            record("strict-target")["kernel_sha256"], "kernel changed")
    download = read("download")
    require(report["payload_sha256"] == candidate["payload_sha256"] == download["payload_sha256"]
            and report["payload_bytes"] == candidate["payload_bytes"] == download["download_bytes"]
            and report["ota_payload_roundtrip"] and not report["flashable_image_exported"]
            and not report["native_boot_verified"], "different payload or scope")
    require(download["slot_metadata_update_possible"] and not download["bootloader_acceptance_verified"],
            "unexpected firmware assumptions")
    for name in ("slot-guard", "placement", "window"):
        require(read(name) == record(name), "firmware model changed: " + name)
    edges = read("placement-replay")
    modified = read("modified-replay")
    identity = modified["identity"]
    require(edges["kernel_gap_bytes"] > 0 and edges["larger_tree_gap_bytes"] > 0
            and edges["fdt_bytes"] == record("boot-placement")["fdt_bytes"]
            and modified["synthetic_init_bytes"] == record("modified-init")["init_bytes"]
            and not modified["external_init_executed"] and identity["silent"]["run_id_matched"]
            and modified["wrong_size"]["pid1_status"] == "reject split inputs", "bad placement replay")
    ports = identity["return_probe"]
    expected = {"serial": "guest-reset", "matched": "guest-reset", "mismatch": "guest-shutdown",
                "storage": "guest-shutdown", "default": "guest-shutdown"}
    require({k: v["qmp_reason"] for k, v in ports.items()} == expected
            and all(v["terminal_psci_smc"] and v["panic_timeout"] == 0 for v in ports.values()),
            "wrong return behavior")
    pair = identity["ready_pair"]
    require(pair["first_ready_restart"] and pair["second_ready_poweroff"] and pair["stale_labels_rejected"]
            and not pair["android_return_verified"], "bad reset pair")
    pmsg = identity["pmsg"]["ota_export"]
    retrieval = {k: pmsg[k]["current"] for k in ("shared", "cleared", "relocated")}
    require(retrieval == dict(shared="match", cleared="missing", relocated="missing"),
            "unexpected virtual persistence")
    faults = read("root-fault")
    reentry = read("reentry")
    require(set(faults) == {"serial", "silent", "silent-default"} and
            set(reentry) == {"board", "missing-init"}, "incomplete stop controls")
    require(all(case["explicit_timeout"] == (name != "silent-default") for name, case in faults.items()),
            "wrong timeout controls")
    for key, status in (("board", "root-ro worker-ready"), ("missing-init", "missing external init")):
        case = reentry[key]
        require(case["separate_guests"] and not case["android_return_verified"]
                and case["following"]["pid1_status"] == status and case["following"]["run_id_matched"],
                "unverified independent follow-up")
    for case in [*faults.values(), *(v["first"] for v in reentry.values())]:
        require(case["fallback_refused"] and not case["pid1_started"] and
                case["poweroff"] == dict(terminal_psci_smc=True, qmp_reason="guest-shutdown"),
                "unverified strict stop")
    return dict(kernel_sha256=kernel, payload_sha256=report["payload_sha256"],
                payload_bytes=report["payload_bytes"], kernel_gap_bytes=edges["kernel_gap_bytes"],
                larger_tree_gap_bytes=edges["larger_tree_gap_bytes"], return_events=expected,
                strict_stops=faults, independent_starts=reentry, ready_pair=pair, virtual_pmsg=retrieval,
                slot_metadata_update_possible=True, native_boot_verified=False,
                physical_placement_verified=False, android_return_verified=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(summarize(parser.parse_args().folder), indent=2, sort_keys=True))
