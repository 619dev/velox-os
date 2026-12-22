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

## Second local batch · 2026-12-21 UTC

### Standard image and delivery inspection (P01, K03)

Run `python3 -B tools/05-m7/inspect_delivery.py out/recheck05/out/05m7` to verify each digest and scan archive filenames and PEM headers. The [scan](../../05-review/inspection.txt) exited with code 2, requesting manual inspection. The standard kernel, initrd, root and launcher matched the baseline. The standard image contained zero entries in both keys and installed in `/etc/developer.json`. Its launcher disables networking and the monitor by default. An explicit `VELOX_TEST_QMP=1` enables a local QMP control socket.

Each root image contained 11 PEM headers. Read-only `debugfs icheck` and `ncheck` mapped every reported 4 KiB block to the two Debian libraries below. Each library matched its local dpkg inventory and had the same SHA-256 digest on both disks.

| File | inode | SHA-256 |
| --- | --- | --- |
| libgnutls.so.30.40.3 | 1810 | `560c04722d04d0331b0eeda8a249491139ba46bf0e294897ebceb04993380596` |
| libmbedcrypto.so.3.6.6 | 1992 | `56f934d75fb16ee6bd1370ab1a3b6547616050e1d8aeea756316348cd52211d3` |

The other five deliverables had no hits. The scan skips recursive decompression and cannot exclude other key formats. On-disk manifests establish internal consistency only. Independent reviewers still need to check upstream provenance, the purpose of embedded markers, trust policy and fallback behavior. Keep key material out of reports.

### Continuous load and compatibility (D03, D06, K02)

**The second local run passed.** Batch `m7rerun` completed [154 cycles](../../05-review/m7rerun/load.csv) in 7,202.38 uninterrupted seconds on one diagnostic guest, with 30 screen locks, no interrupted captures and no activation retries. Before the timed phase, the guest completed 30 concurrent scenarios and 80 service recoveries. The [events](../../05-review/m7rerun/service-events.txt) show 20 recoveries each for audio and networking and 40 for the camera. The guest shut down cleanly and the data disk passed a read-only filesystem check.

For each idle phase we summed PSS across the three services and the bus at each of five sample points and took the median. [Combined PSS](../../05-review/m7rerun/stress.txt) rose from 7,216 to 9,506 KiB. The total and the 2,290 KiB increase stayed below the 80 MiB and 10 MiB limits respectively. QEMU reported that the audio input backend was unavailable at startup. This run covered playback only.

[Compatibility checks](../../05-review/m7rerun/compat.csv) used a copy of the supplied powered-off synthetic disk. Ten rounds verified legacy note bodies and JPEG attachments. Another ten covered React and Vue motion permissions, freezing and resumption. All [12 installation policy cases](../../05-review/m7rerun/keys.txt) passed. Independent sign-off and phone tests remain open.

From the repository root, run `python3 -B tools/05-m7/check_records.py --rerun docs/05-review/m7rerun` to check the archive. With local logs available, use `python3 -B tools/05-m7/rerun.py out/recheck05 m7rerun out/m7-export` to export to a new directory.

## Additional permission checks · 2026-12-21 UTC (P02–P04)

The [local record](../../05-review/permissions.txt) covers an offline ARM64 container and diagnostic guest. Seven verifier tests and eight device tests per build passed for standard and diagnostic builds. Service cases cover cross-owner access, expiry, disconnects and stale requests. SDK checks verified zero outbound requests for 12 unsupported operations, suppression of late callbacks, idempotent cancellation and a single release after aborting a read.

Batch `m7privacy` requested audio playback, network observation, HTTPS reads and camera capture from a React package without declarations. All four returned NOT_DECLARED without a native prompt. After upgrading the app, the driver cancelled once during Vivid preview and once during photo review. No successful attachment read, storage commit or JPEG completion appeared before explicit sharing on the third attempt. Sharing produced exactly one successful read and one commit. Shutdown and filesystem checks passed.

See the [rerun instructions](../tools/05-m7/README.md). Coverage is limited to the tested interfaces. End-to-end app provenance, independent key custody checks, authorized phone testing and approval remain open. The 18-case independent worksheet is unchanged.

## Debian component inventory · 2026-12-21 UTC (A01)

The [inventory](../../05-review/debian.csv) lists binary packages, architectures, source package identifiers and versions, resolved copyright paths and SHA-256 digests. We verified both root images and exported their dpkg status and documentation directories read-only. The standard and diagnostic inventories matched each other and all 444 entries in the [M7 package list](../../05-m7/packages.txt). They cover 301 distinct source package and version pairs. Every package resolved to a nonempty notice. Nine shared another package’s notice, leaving 435 distinct paths.

From the repository root run `bash tools/05-m7/inventory > out/debian-check.csv` and compare with `cmp out/debian-check.csv docs/05-review/debian.csv`. This requires local A and lab images, the M6 builder and Docker. The tool executes no programs from the images. Coverage is limited to Debian installation records. Retrieving corresponding sources, checking additional integrated components and completing license review remain open.

## Lock during photo review · 2026-12-21 UTC (P03, P04)

[Fresh batch m7lockreview2](../../05-review/lock-review.txt) locked the desktop after capturing a Vivid test card and before sharing. The system cleared task generation 2. Unlocking returned to Home. The app entered the foreground as generation 3 and then closed. From photo review through shutdown, the trace showed zero successful decisions, attachment reads, storage commits or JPEG completion events. The guest shut down cleanly and the data disk passed its filesystem check. Coverage is limited to this diagnostic guest and the observed interfaces.

The first batch, m7lockreview, failed a driver assertion that counted opening the camera and pressing the shutter as a single decision. That run is excluded. The corrected driver requires two decisions before review and zero delivery afterward. Follow the [permission test instructions](../tools/05-m7/README.md), also copying the current lock-review.py and phone from tools/05-m7. Run `bash tools/05-m7/phone m7lockreview2 lock-review` with a fresh ID each time. Independent review, phone tests and release decisions still await sign-off.

## Two-app isolation and restart · 2026-12-21 UTC (P02, P04)

The [local guest record](../../05-review/pair.txt) covers signed clients in A, B, A order. Each turn checked app origin, cross-origin restrictions and private directories, shared a Vivid test card through native camera confirmation and terminated the package service after saving. After all three restarts the previous temporary handle returned EXPIRED and each app could read its JPEG through its own persistent attachment ID. On the last two turns the previous session returned NOT_FOREGROUND and foreign attachment requests returned EXPIRED. Both private indexes, distinct attachment IDs, content digests and the filesystem passed checks after shutdown.

Run `bash tools/05-m7/pair-review` with local out/03m7/pair2 signed examples, the out/05m7/lab diagnostic disk and the M6 builder. The [driver](../../../tools/05-m7/pair-review) injects the sample public policy and observer into a disposable copy only. Coverage is limited to the two clients and observed paths. Independent witnessing, authorized phone tests, key and license reviews, freeze and publication remain open.

## Temporary signing identities · 2026-12-21 UTC (K01–K03)

[Five guest runs](../../05-review/rotation.csv) used one fresh pair of test identities, K1 and K2. The tool verified the original public fixtures, retained their resources, updated signer IDs and signed them again. Only public policies and signed packages entered the guests. Private keys stayed in the signing process until it exited. No independent custodian witnessed the run or verified memory erasure.

| Input | Observation |
| --- | --- |
| Empty disk trusting K1 | K1 version 1 installed and launched |
| Copy of the first disk trusting K1 | Same-signer upgrade to version 2 launched |
| Copy of the first disk trusting both keys | K2 replacement returned SIGNER_MISMATCH. K1 version 1 still launched |
| Copy of the first disk with K1 revoked | Upgrade preview and installed app launch returned UNTRUSTED_SIGNER. The installation record remained on disk |
| Empty disk trusting only K2 | K2 version 2 installed and launched |

Run `bash tools/05-m7/keys fresh` from the checkout with the local 0.5 diagnostic image, M6 builder, out/sim04/public and out/03m3/venv. Run `python3 -B tools/05-m7/rotation_report.py <batch-directory>` to check policies, signers, powered-off installation records, UI and serial outcomes. Each run used its own disk. The last four cases did not inherit the preceding case’s state. A clean install cannot establish safe signer migration with existing data. Production custody, protection against policy rollback, independent verification, phone tests and approval remain open.

## Standard root audit · 2026-12-22 UTC (P01)

Run `bash tools/05-m7/root-review`. An offline container reads out/05m7/a without modifying it, checks the kernel, initrd and root disk, then extracts files from ext4. All 61 components in the [record](../../05-review/root-review.txt) match the repository manifest. Both developer.json and release.json contain empty key lists and installation maps. The audit found no velox-notes-test, velox-test.jpg or velox/audit. The first extraction omitted the Chromium directory and missed 18 files. A full rerun including that directory passed. Coverage is limited to the manifest and named paths.

With the same standard root and a synthetic 0.3 volume, [M6](../06-m6.md) reported `seq=1 dev=true apps=1` at the package service. The original empty-volume boot reported `seq=0 dev=false apps=0`. Review persisted developer mode separately from root trust policy. This boot stopped at the lock screen and did not test launching the legacy app. Independent review and release sign-off remain open.

## Developer mode on a legacy volume and launch authorization · 2026-12-22 UTC (P01, K02)

The [standard build test](../../05-review/legacy.txt) used an unmodified 0.5 standard root and a copy of the synthetic 0.3 volume. The package service reported `dev=true apps=1`. After unlock, selecting the installed Notes app returned `UNTRUSTED_SIGNER`. The desktop also reported an untrusted signer. From boot to shutdown the logs showed no application frame, handshake or successful record or attachment read. After clean shutdown the filesystem check passed and ten notes and their JPEG references matched the source.

Run `bash tools/05-m7/legacy` at the repository root with the offline ARM64 Docker builder in out/05m6/builder.id, out/05m7/a and out/03m7/serial1-journey/data.raw. Persisted developer mode did not grant trust to this sample signer on the standard build. Coverage is limited to this policy and fixture. Independent verification, authorized hardware tests and release sign-off remain open.

## Same-volume restart · 2026-12-22 UTC (P01, K02)

The [new two-boot run](../../05-review/legacy-restart.txt) uses the command above. The updated driver copies the synthetic legacy volume once and reuses that copy across two independent QEMU processes. Both unlocks showed developer mode and one installed app. Both launch attempts returned `UNTRUSTED_SIGNER`. Neither boot logged an application frame, handshake or successful record or attachment read. Each shutdown included a filesystem check and a comparison of all ten notes and JPEG references against the source. The earlier single-boot record remains available. This covers the standard build and this synthetic volume only. Independent sign-off remains open.

## Forced stop after launch denial · 2026-12-22 UTC (P01, K02)

Run `bash tools/05-m7/legacy cut`. The [three-boot record](../../05-review/legacy-cut.txt) uses an unmodified standard root and one copy of the synthetic legacy volume. The driver killed QEMU immediately after the first UNTRUSTED_SIGNER response. The second boot replayed the data journal. A third boot followed a clean shutdown. All three retained developer mode and one installation, rejected launch and logged no application frame, handshake or successful record or attachment read. Filesystem checks after both clean shutdowns passed. Ten notes and their JPEG references matched the source. The first forced stop does not count as a clean shutdown. The default command still runs two clean boots. The fault affected only the emulator. Independent sign-off and authorized physical tests remain open.

## Switching signer policy on one data volume

Run `bash tools/05-m7/policy-cycle` for three cold boots on one copy of the 0.3 data volume. The [record](../../05-review/policy-cycle.txt) shows that a diagnostic root with the sample public key could read a note and JPEG. The unmodified standard root returned `UNTRUSTED_SIGNER` without an application frame, handshake or read event. Both reads worked again after switching back. After each clean shutdown, fsck passed and all ten records and attachment references matched the initial export. The source digest stayed unchanged. The 18 independent reviews remain open.

## Forced stop after rejection and recovery across policies

Run `bash tools/05-m7/policy-cycle cut`. On one copy of the 0.3 volume the diagnostic root read the note and JPEG. The standard root rejected the signer without a frame, handshake or successful read. QEMU was killed at that point. The diagnostic root replayed the ext4 journal and repeated both reads. Both clean shutdowns passed fsck and preserved ten records and attachment references. The [record](../../05-review/policy-cut.txt) covers the isolated rerun. Device services timed out during the first run alongside compilation. The three isolated boots did not reproduce the timeout. Its cause remains open, as do the 18 independent reviews.

## Device startup timeout comparison

In the first M11 diagnostic run alongside compilation, battery, sensor, audio, camera and network logged start operation timed out. systemd scheduled restarts. Both templates use Type=notify with a 12-second startup deadline. Battery and sensor log starting after the process self-check and ready or degraded after notifying the manager. Measuring only between those application messages misses scheduling, process startup and self-check costs.

M12 ran two sets of three cold boots on the same verified standard root, compiling during the middle boot. [Compiling from boot](../../05-review/startup.csv) gave maximum service intervals of 2.77, 4.10 and 3.86 seconds. [Compiling after journald startup](../../05-review/startup-journal.csv) gave 2.89, 6.83 and 3.75 seconds. All six boots rejected the sample signer and passed fsck and data comparisons without startup timeouts.

In a [separate CPU quota comparison](../../05-review/quota.csv), all five first attempts succeeded without a quota. Limiting the disposable container to 0.5 CPU after journald started resulted in throttling in all 563 quota periods. All five first attempts timed out. Both observation boots used disposable data copies and stopped QEMU after collecting results. Neither counts as a clean shutdown. A preliminary 0.35 CPU limit from boot failed to produce all five results within 255 seconds and was excluded. CSV intervals measure kernel log timestamps. Scheduling and logging delays prevent inferring the internal systemd timer start from these intervals.

CPU constraints reproduced the failure pattern. The original run lacked quota telemetry, so its sole cause remains uncertain. Release regression separates compilation from boot and fails any B startup timeout even after a successful restart. Startup and watchdog deadlines remain unchanged. The 18 independent reviews remain open.

Run `bash tools/06-m12/timing boot`, `bash tools/06-m12/timing journal` and `bash tools/06-m12/quota` in sequence. Pass each of the first two directories to `python3 -B tools/06-m12/startup.py DIR` and the last to `python3 -B tools/06-m12/quota_report.py DIR`.

## Ordered startup under CPU constraints

The 0.5 baseline stayed unchanged. A temporary copy received systemd ordering overrides. The quota remained 0.5 CPU after journald startup. All five first attempts timed out in the [baseline](../../05-review/quota.csv). With the [first ordering](../../05-review/ordered-first.csv), only battery timed out. Its start overlapped the login manager and other tasks. The [second ordering](../../05-review/ordered.csv) starts battery after the login manager, followed by sensor, audio, camera and network. All five first attempts succeeded. The longest individual interval was 4.79 seconds. Total readiness still depends on completing the sequence. The 12-second deadline, restart limits and watchdog remain unchanged. All 18 independent reviews remain open.

Run `bash tools/06-m12/quota ordered` and pass the printed directory to `python3 -B tools/06-m12/quota_report.py DIR`. The test records first attempts and stops the disposable guest after collecting the results.

## M14 permission regression

The [ordered diagnostic copy](../../05-review/pair-ordered.txt) ran A/B/A/B/A across five package service restarts. Five reads succeeded, nine expired handles were rejected and four background storage requests were denied. Both private indexes and attachments matched. All 18 independent reviews remain open.

## M15 local verification

The [local checks](../../05-review/m15-checks.txt) matched all seven M7 inputs. Three SDK checks and 23 tests passed (7 verifier, 8 standard device service, 8 diagnostic device service). Run `python3 -B tools/05-m7/review.py out/05m7` and `bash tools/05-m7/permission-check`. All 18 independent decisions remain open.

## M16 contract verification

All seven local M7 inputs matched. Two isolated runs of `bash tools/05-m7/contract-check`'s generation, compilation and execution steps produced [matching digests](../../05-review/m16-contracts.sha256) for the [baseline manifest](../../05-m7/contracts.txt). All 18 independent reviews remain open.
