# 0.3 · Local review simulation

[中文](../../../03-review/simulation/README.md) · [Documentation](../../README.md)

**Author-side simulation, pending external signing.** 2026-12-19 (UTC+8), candidate code: 9b1c2f4, implementation plan: 80616ce. No changes have been made to the system, SDKs, installation strategies, or release status. The [External Acceptance Form](../cases.csv) remains a blank template.

## Inputs and isolation

- The original archive was compared with the [Delivery records](../../03-m7-delivery.md) using SHA-256. The system package has the checksum 8773831d…, while the development package has the checksum 7a78b91a…. The development package was extracted into a new directory, and all 2953 lines of the verification list passed. The system restored from the independent archive, and checks on the Image, initrd.img, and root.raw files revealed that both initial policies were empty. The verification and extraction of internal files were completed by the host.
- Using the existing macOS ARM64 account and pre-prepared offline cache. uv 0.11.6, Python 3.13.13, Node 26.15.0, pnpm 10.28.2, OpenSSL 4.1.1. Creating new virtual environments and projects, performing uv synchronization, building, signing, and host-based package verification using sandbox-exec with network restrictions disabled. No copies of the author's project files or existing signature credentials were used. No simulation of another physical signature machine, independent approver, or new OS account was performed.
- Docker Builder e27c71a04f4c…, blocked from the internet. Each round involves copying the original system disk; only /etc/developer.json is replaced, and the file is read back for comparison. The file system is checked. QEMU ARM64 TCG virt-9.2, Cortex-A57 dual-core processor, 3072 MiB storage capacity, no network card, system disk snapshot, 32 MiB read-only import disk, 256 MiB independent persistent disk. Use QMP keyboard and touch controls as described in the [Operator guide](../../03-m7-review.md) to simulate a real desktop environment. Each target package is mounted as needed; conflicting rounds are placed in both R1 and R2. No browser debugging or service injection is performed.
- Developer code name: SIM-D. Purpose of the signature: vapp. Two pairs of temporary Ed25519 keys are generated within this process, and PKCS#8 formats are passed to the CLI through a pipeline. The signature is only performed after the entire build process is completed. The complete original public key is recorded in SHA-256 format. The signature process has ended; the private key has not been exported, and the physical medium has not been verified as being destroyed. In the “closed” scenario, both keys are revoked using a policy. The old policies are retained only for historical reference purposes and cannot be used for future registrations.

| Identity | Fingerprint | Applicable Scope |
| --- | --- | --- |
| K1 | `8d8e77aacc788fb268cb81ca071d614b6d136a05009bab3b789182e539ff8694` | org.example.review and org.example.reviewvue |
| K2 | `685f1508b42420a534b7a60431327267f2b3372690215b17be1a89e6b7d0e088` | Only for org.example.review |

## Apps and persistence

After initializing the SDK templates, the titles for React versions become REVIEW-R1 and REVIEW-R2, while for Vue, they become REVIEW-V1. The versionCode and versionName for version R2 are both 2, and 2.0. The initialization process takes approximately 5, 4, and 5 seconds respectively. The manifest checks appId, version, empty permissions, and signature identity. Four packages are generated according to the index, check, sign, pack, and verify processes. K2 generates a new manifest and signs the same R2 resources again.

| Round | Results | Preview to Confirmation Success / First Open to First Frame |
| --- | --- | --- |
| seed2 | K1 React v1 New Version, Status Number 1 | 28.768 s / 18.027 s |
| update | Updating from the seed2 data disk copy to K1 v2, sequence number 2 | 22.800 s / 12.603 s |
| vue | Installing K1 Vue v1 during update step 3. Switching to Vue, then back to React | 20.431 s / 16.655 s |
| restore | Restart from the backup of the shut-down Vue application. Both applications are launched separately, then switched to their native tasks before resuming operation. The status digest remains unchanged. | Not in installation phase |

Time taken to obtain the time difference between adjacent events in the host log, including interface waiting times. After the first frame, verify the version of installed packages and the W2 handshake. Two web applications are opened one after another via Next app, with each switching between native and backend processes. It has not been verified that both web processes reside simultaneously.

<img src="../../../03-review/simulation/seed2-R1.png" width="23%" alt="React v1"> <img src="../../../03-review/simulation/update-R2.png" width="23%" alt="React v2"> <img src="../../../03-review/simulation/restore-V1-returned.png" width="23%" alt="Vue back in the foreground"> <img src="../../../03-review/simulation/restore-R2-returned.png" width="23%" alt="React back in the foreground">

## Identity and error handling

| Round | Conditions | Observed |
| --- | --- | --- |
| unknown / dual | Seed2 replica, K2 not registered / Both keys registered | Rejects UNTRUSTED_SIGNER and SIGNER_MISMATCH respectively; K1 v1 is still usable |
| conflict | Update copy, import v1 and duplicate v2 | Retain v2 due to two occurrences of VERSION_CONFLICT |
| old | Seed2 replica, restarted after K1 was revoked | Both updating and opening the old application result in UNTRUSTED_SIGNER; no first-frame data of the application is available, and the installation record has not been cleared |
| rev / scope | Empty disk, undo K1 / Only K1 supports Vue | Both release and development modes reject new installations of React |
| fresh | For new disks, only K2: | K2 v2 Is newly installed and successfully booted. Old data has not been migrated. |
| closed | Both keys have been revoked | Guests refuse to install K2; both keys are rejected during testing |
| damaged | Truncated K1 v2 to 120 bytes | BAD_CONTAINER, K1 v1 still works |
| sampleReact / samplevue | Exclusive example strategies and empty directories for each | SDK Examples; 1 Installation and initialization; 4 Handshaking. All 4 public sample packages have passed the host package verification. |

<img src="../../../03-review/simulation/dual-blocked.png" width="23%" alt="Signing key change rejected"> <img src="../../../03-review/simulation/conflict-downgrade.png" width="23%" alt="Version conflict"> <img src="../../../03-review/simulation/damaged-rejected.png" width="23%" alt="Damaged package"> <img src="../../../03-review/simulation/fresh-K2.png" width="23%" alt="Installation with a new key">

All rejected branches start from independent copies. After shutdown, the state digest, installation package hash, signature identity, version, and parent disk association are verified. The rejection operation does not change the state digest of the installed disk. The ext4 disk can change during mounting; therefore, the entire disk hash cannot be used to determine whether the application content is equal. Revocation only verifies the behavior after updating the offline policy and restarting the system. It does not override online revocations, forced termination during operation, or policy anti-rollback mechanisms.

## Evidence and limitations

- [Run logs](../../../03-review/simulation/rounds.jsonl) lists the parent disk, import order, policies, input/output disk digests, status, host monotonic clock, and guest events. blank indicates a new disk. A total of 15 rounds were completed; all shutdowns were normal, and file systems were checked. First-time drive timeouts are listed separately.
- [Package comparison](../../../03-review/simulation/host-check.txt): Each column represents the policy, package, previous K1 version (0 indicates no installation), actual result, and process exit code. Out of 12 attempts, 2 were successful, and 10 were rejected as expected.
- [Input and log digest](../../../03-review/simulation/inputs.txt) contains a record of the first seed failure. During this round, React's first frame was encountered, and the driver attempted to execute W1 present home on the regular image, but failed due to timeout. The process was terminated. Now, we need to verify the actual desktop focus and process exit conditions, and then re-run seed2 from scratch. No changes have been made to the candidate binaries. The host driver is only used as evidence for this experiment.
- [Old application startup rejected](../../../03-review/simulation/old-denied.png) · [React notes](../../../03-review/simulation/sampleReact-notes.png) · [Vue notes](../../../03-review/simulation/samplevue-notes.png). Do not submit the original disk, private key, unmasked serial ports, or reusable development trust configurations.
- No independent personnel, dual-authorizations, real-time theft responses, or production hosting audits were carried out in this round. It is still necessary for external developers and security reviewers to sign off on the [Implementation plan](../README.md). This record must not be used to freeze or release any information.
