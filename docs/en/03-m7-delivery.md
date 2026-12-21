# 0.3 M7 · Candidate delivery checks

[中文](../03-m7-delivery.md) · [Documentation](README.md)

[Implementation plan](03-review/README.md) · [Key Lifecycle](03-review/keys.md) · [26 Acceptance Items](03-review/cases.csv) · [Conclusion Report](03-review/decision.md)

On 2026-12-18 and 19 the team tested ba8f16a with the layout fix. **Automation and live input from the OnePlus 12 passed. Freeze and release are pending.** The [release criteria](plan-0.3.md) require independent developer verification and key management review. Keep the 0.2 rollback package and prevent older systems from writing to the 0.3 data disk.

[Event details, log digests, and restart counts](../03-m7-delivery.jsonl) · [Archive digests, matrices, failure and power outage records](../03-m7-delivery.txt) · [External verification tables](03-m7-review.md)

## Release checks

| Item | Status | Verification Basis |
| --- | --- | --- |
| Local Technical Re-test | Passed | 85 records per round, along with individual failure, packet inspection, power outage, and pressure test results |
| 03-F Independent Developers' Verification | To be completed | Developers who did not participate in the implementation process should complete the installation and updates of React, as well as the execution of Vue in a clean environment. They should also record details such as package digests, environment settings, duration, any encountered issues, and conclusions. Self-verification by the author is not counted towards this requirement. |
| Key Management Review | To be completed | Record the reviewer, applicable builds, and identities responsible for testing and releasing. Ensure key storage and access permissions are properly managed, as well as implement rotation and revocation procedures. Only record public fingerprints; do not submit actual keys. |

The main branch stores the candidate source code, verification tools, and anonymized evidence. The following digest is used to identify the local candidate package. It is not included as an attachment in the GitHub release file. The official release version is still v0.2.0.

| Local Products | SHA-256 |
| --- | --- |
| system.tar.gz | `8773831d11ad994d4366e7065044cec14820070a4aabc1368bc5fb1969a10277` |
| developer.tar.gz | `7a78b91a431f5f0fa5e1983d8029c43e786f0201f39a38cf34621b50c02c33be` |

## Build and reproduction

The old builder is no longer available after it was restored at Docker. After connecting to the network to retrieve the Debian base image specified by tools/m0/base.lock, the system was rebuilt using the local debs.lock dependencies and tools/m0/m0 build to bypass network restrictions. verify verified that installed.lock was functioning properly, and then ARM64 was used to start the probe. The original tools/m6/builder.id remained unchanged. This time, the M7_BUILDER points to a new image ID listed in line 3 of the report; this image is only applicable to the local system. Both systems were subjected to independent network restrictions during container construction. The frontend was also subjected to two rounds of sandbox restrictions at macOS, using the same local testing identity. Both frontends have identical lists of components. The system's kernel, initrd, package list, Velox, and Chromium components are consistent. ext4 UUID, creation time, and directory hash seeds differ; therefore, it cannot be guaranteed that every byte of the disk is identical. The delivery package was taken from a, and the diagnostic version lab was built separately.

Following the [construction instructions](03-m7.md), this new batch sets empty output trees for M7_OUT and M7_LAB=lab. First, execute frontend, system lab lab, system a normal, system b normal, and audit. Then perform pair-media pair, kit, check-kit, package, and check-system unpack. Use run live lab live 3 for the mobile device. The remaining core commands are executed from the root directory of the repository.

```sh
tools/03-m7/recheck check lab prepare
tools/03-m7/load burst check lab pair
python3 tools/03-m7/layout-report.py check burst
tools/03-m7/run cold archive cold 30
tools/03-m7/regress m7delivery
tools/03-m7/serial serial lab check pair
tools/03-m7/development a dev
tools/03-m7/run absent dev absent 1
tools/03-m7/corpus a corpus
out/03m3/venv/bin/python -IB tools/03-m7/corpus.py "out/$M7_OUT/corpus"
tools/03-m7/recovery
tools/03-m7/permissions
python3 tools/03-m7/evidence.py lab check serial pair a dev cold absent
python3 tools/03-m7/report.py >"out/$M7_OUT/events.jsonl"
python3 tools/03-m7/delivery.py "out/$M7_OUT" <"out/$M7_OUT/events.jsonl"
```

## Acceptance scope

- Configure the settings immediately during rotation. Only submit one occlusion frame during the new layout process to avoid redundant rendering. The desktop wallpaper fast path is implemented through pixel comparison. Maintain a maximum timeout of 2 seconds. Replace the M2 fixtures with a new compositor, desktop, and task service, and ensure proper verification during readback operations. Conduct concurrent operations with two guests, each performing 5 rounds. Window events should occur during the associated application activities. The layout duration should be within 214516 microseconds, with a maximum of 255580 microseconds. Perform additional rounds of 10 in serial mode, with each round involving 20 crossings. After the 3th round of fault injection, restore applications, displays, sessions, and the desktop. Subsequently, implement throttling measures.
- Two boots from a standalone extraction produced matching data volume digests. The distribution archive completed 30 cold boots and clean shutdowns without unexpected service restarts. Diagnostic offline Notes passed 10 consecutive rounds and an 11th readback. OnePlus 12 browser touches were forwarded over ADB for 3 rounds of 5 steps. The phone was never flashed.
- The 100 mixed tasks included 20 overlaps. Denial, backgrounding, locking and mid-capture revocation ran 10 times each. Consent could be granted again after revocation. All 10 trials on the camera-free development copy withheld grants. Serial and two concurrent dual-app batches each included a seed, 10 rounds per direction and 21 injected package service restarts. The host verified 58 packages and the guest repeated verification 3 times. Each of 8 update and uninstall interruption points ran 5 times. All 80 recovery and reboot checks agreed.
- 100 section notes: Initial setup for a single row, opening to the first frame in 16.749 seconds. No failures were reported in the subsequent 30 groups. QEMU TCG: Cold start, recovery, and switching times for P95 are respectively 34.599, 3.331, and 4.697 seconds. Performance on actual devices has not been tested. 0.2: Base line and smoke tests passed; instances Chromium 1, 3, and 5 all passed after 3 rounds of testing.
- Early issues such as insufficient disk space, Docker interruptions, and missing images were not counted as successes. The first set of tests was rerun after correcting the incorrect tar parameters. The original serial queue was interrupted during the screen-locking phase; the container exited with a status of 0, but the batch logs were incomplete. These cases are still recorded under the "interrupted" category. Re-running the "run serial-locks lab locks 1" command resulted in a successful verification. The 85 records only count those from the "run" batch; other tests are counted separately. Original logs, mobile device tokens, and test private keys are not included in the report.
