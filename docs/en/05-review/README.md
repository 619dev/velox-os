# 0.5 independent review kit

[中文](../../05-review/README.md) · [Plan](../plan-0.5.md) · [Local report](../05-m7.md) · [Signatures](../05-m7/review.md)

**All 18 cases await independent review or approval.** The [seven-file manifest](../../05-review/inputs.sha256) covers the local M7 batch including its evidence archive. That snapshot predates this kit. Review changes and establish a new baseline after repackaging. Checksums alone cannot establish authorship.

1. Independently verify the manifest and source revision through a trusted channel. Copy the [bilingual worksheet](../../05-review/cases.csv) into a separate workspace. Record host, tools, provenance, batch and UTC. Attach observations, deviations and redacted evidence paths per case. Keep failures and retest under fresh IDs.
2. From the repository root run `python3 tools/05-m7/review.py out/05m7` with Python 3.11+ and the actual delivery directory. This checks the blank template, manifest, seven digests and archive paths. Then follow the [offline guide](../05-m7-offline.md) for D01–D06 in clean directories with separate standard and diagnostic disks. Use uninterrupted load. Combined idle PSS for the three services and bus must stay within 80 MiB with growth at most 10 MiB.
3. Permission and key reviewers run P01–P04 and K01–K03 respectively. Record denials, invalidation and disposal evidence and sign separately. Never transfer private keys or reuse author identities.
4. H01–H02 require separate owner consent per experiment. Follow the [phone procedure](../tools/05-m6/README.md). Record gaps if consent is absent. Test revocation, client exit, lock and USB loss. Remove temporary apps and forwarding. Retain redacted counts only. Exclude raw media, image hashes and device logs.
5. A01–A03 separately record risk review, freeze and publication decisions. Stop for missing evidence, unauthorized access, unconfirmed delivery, data loss or digest discrepancies. Retest after remediation. The worksheet cannot replace independent signatures.

## Local rerun on 2026-12-21 UTC

We tested the original local M7 artifacts in a separate directory on an Apple M1. The artifacts and independent review worksheet remain unchanged. Guest tests ran in Docker with external networking disabled, using ARM64 QEMU 10.0.13.

| Scope | Procedure | Result |
| --- | --- | --- |
| Inputs | Check the delivery against the repository manifest, inspect archive paths and validate the evidence snapshot | All seven digests matched. All 1,080 local references across 91 archived documents resolved. |
| Contracts | Generate and compile contracts and run the tests in two isolated environments | Both file manifests matched each other and the [original record](../../05-m7/contracts.txt). |
| SDK | Build the motion and media examples offline with cached dependencies | All six VAPP signatures verified. |
| Diagnostic image | Run the media regression once from the extracted distribution | React installation and upgrade, denial of undeclared access, React and Vue media operations, lock, reclamation and shutdown checks passed. |
| Standard image | [42 boots](../../05-review/local-cycles.csv) covering 15 GTK and 15 headless cold boots, one disk initialization, 10 persistent restarts and one backup restore | All passed lock screen, Home, Settings, shutdown and filesystem checks. The marker survived each restart and restore. |

To reproduce the CSV, run `python3 -B tools/05-m7/boot_summary.py out/recheck05/out/05m7/cycles` with the local run directory. The exporter checks the driver’s PASS records against the sequence of serial events. The driver checks the filesystem and marker. Raw logs stay local. The [0.6 inventory](../plan-0.6.md) matched the original run.

**Review of existing records.** From the repository root run `python3 -B tools/05-m7/check_records.py`. Optionally append the extracted `docs/05-m7` path. Both sets of records passed checks covering the original 42 boots, 20 legacy app rounds, 12 key policy cases, 30 concurrent scenarios, 80 fault recoveries and 60 phone faults. The original load test ran for 7,222.68 uninterrupted seconds over 163 cycles. Median combined idle PSS rose from 7,225 to 9,489 KiB. We did not repeat the two-hour load, restore legacy notes and attachments or rerun phone experiments. Permissions, keys and release decisions still require independent sign-off.
