"""Check the standard candidate, interrupted publication and M11 boot records."""
import csv
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys

from compare import validate
from report import STEPS, require
from manifest import receipt


def verify(root):
    docs = root / "docs"
    lab = docs / "06-m11"
    policy = docs / "05-review/policy-cut.txt"
    normal = (docs / "05-review/policy-cycle.txt").read_text().splitlines()
    require(policy.read_text().splitlines() == [
        normal[0], "P05 2 standard UNTRUSTED_SIGNER, no read, forced stop",
        "P05 3 journal replay complete", normal[2]], "legacy cut")
    require((lab / "standard.txt").read_text().splitlines() == [
        "M611 standard root verified, empty policies and no Notes fixtures",
        "M611 1 standard signer denied fsck and data OK",
        "M611 2 trusted read and closed fsck and data OK",
        "M611 3 standard signer denied fsck and data OK"], "standard root")
    require((lab / "nv.txt").read_text().splitlines() ==
            (docs / "06-m10/swtpm.txt").read_text().splitlines() + [
                "M611 saved restoring", "M611 replaced restoring", "M611 published consumed",
                "M611 generation 2 verified after abrupt simulator restart"], "NV restart")
    with (lab / "diagnostics.csv").open(newline="") as stream:
        validate(list(csv.reader(stream)))
    require((lab / "results.txt").read_text().splitlines() == STEPS, "signed recovery")
    binaries = {}
    for file in ("root.sha256", "binaries.sha256"):
        for line in (lab / file).read_text().splitlines():
            digest, name = line.split()
            require(re.fullmatch("[a-f0-9]{64}", digest) and name not in binaries, "digest")
            binaries[name] = digest
    require(set(binaries) == {"standard.raw", "web-host", "power-view"}, "candidate hashes")
    return binaries, [*sorted(lab.iterdir()), policy, docs / "06-m11.md", docs / "en/06-m11.md"]


if __name__ == "__main__":
    root = Path.cwd()
    binaries, paths = verify(root)
    versions = {"receipt": 11, **{f"m{i}": i for i in range(12, 23)}}
    if len(sys.argv) == 2 and sys.argv[1] in versions:
        milestone = versions[sys.argv[1]]
        verify_m10 = runpy.run_path(str(root / "tools/06-m10/kit.py"))["verify"]
        summary, _, _ = verify_m10(root)
        result = receipt(root.parent)
        result.update(kind="velox-0.6-m11-source-review", fault_campaign=summary,
                      fault_campaign_version="M10", tested_web_host_sha256=binaries["web-host"],
                      tested_power_view_sha256=binaries["power-view"], included_power_view=False,
                      standard_root_sha256=binaries["standard.raw"], included_standard_root=False,
                      trusted_storage="swtpm only", physical_power_cut="pending")
        if milestone >= 12:
            check = runpy.run_path(str(root / "tools/06-m12/release.py"))["check"]
            check(root)
            result.update(kind="velox-0.6-m12-source-review", regression_boot_count=10,
                          trusted_storage="swtpm digest and counter only", standard_policy="empty",
                          physical_board="pending", independent_approval="pending")
        if milestone >= 13:
            evidence = runpy.run_path(str(root / "tools/06-m13/records.py"))
            _, root_hash, campaign, shutdowns = evidence["check"](root)
            result.update(kind="velox-0.6-m13-source-review", standard_root_sha256=root_hash,
                          fault_campaign=campaign, fault_campaign_version="M13",
                          standard_boot_campaign=shutdowns, service_startup="ordered after logind",
                          trusted_storage="swtpm alternating digests and counter only")
        if milestone >= 14:
            gate = runpy.run_path(str(root / "tools/06-m14/evidence.py"))
            waits, _ = gate["validate"](root)
            result.update(kind="velox-0.6-m14-source-review", standard_root_version="M13",
                          tpm_lockout_wait_seconds=waits, physical_reset_validation="pending",
                          regression_version="M14", permission_turns=5)
        if milestone >= 15:
            validate = runpy.run_path(str(root / "tools/06-m15/preflight.py"))["validate"]
            _, boots, workers, recovery = validate(root)
            result.update(kind="velox-0.6-m15-source-review", standard_boot_campaign=boots,
                          fault_campaign=workers, fault_campaign_version="M15",
                          swtpm_recovery=recovery)
        if milestone >= 16:
            validate = runpy.run_path(str(root / "tools/06-m16/records16.py"))["validate"]
            _, digest, reboot = validate(root)
            result.update(kind="velox-0.6-m16-source-review", standard_root_sha256=digest,
                          standard_root_version="M16", regression_version="M16",
                          fault_campaign_root="M13", guest_reboot=reboot)
        if milestone >= 17:
            validate = runpy.run_path(str(root / "tools/06-m17/records17.py"))["validate"]
            _, cases = validate(root)
            result.update(kind="velox-0.6-m17-source-review", synthetic_reboot_matrix=cases)
        if milestone >= 18:
            validate = runpy.run_path(str(root / "tools/06-m18/records18.py"))["validate"]
            _, boots = validate(root)
            result.update(kind="velox-0.6-m18-source-review", synthetic_warm_boots=boots)
        if milestone >= 19:
            validate = runpy.run_path(str(root / "tools/06-m19/records19.py"))["validate"]
            _, proxy = validate(root)
            result.update(kind="velox-0.6-m19-source-review", vtpm_proxy=proxy,
                          proxy_image_included=False)
        if milestone >= 20:
            validate = runpy.run_path(str(root / "tools/06-m20/records20.py"))["validate"]
            _, nv = validate(root)
            result.update(kind="velox-0.6-m20-source-review", guest_nv_disk=nv,
                          nv_check_in_standard_root=False)
        if milestone >= 21:
            validate = runpy.run_path(str(root / "tools/06-m21/records21.py"))["validate"]
            _, rows = validate(root)
            result.update(kind="velox-0.6-m21-source-review", tpm_startup_timing=rows)
        if milestone >= 22:
            validate = runpy.run_path(str(root / "tools/06-m22/records22.py"))["validate"]
            _, rows = validate(root)
            result.update(kind="velox-0.6-m22-source-review", gated_disk_trials=rows)
        print(json.dumps(result, indent=2))
    else:
        for path in paths:
            print(hashlib.sha256(path.read_bytes()).hexdigest(), " " + str(path.relative_to(root)))
