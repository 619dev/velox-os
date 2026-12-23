# Velox OS 0.6 development record · Power management and trusted updates

[中文](../plan-0.6.md) · [Architecture](architecture.md) · [Roadmap](plan-0.4.md) · [0.5 review](05-review/README.md)

Archived at M22. See the [QEMU baseline](06-final.md) and [0.7 hardware plan](plan-0.7.md).

**[M1 guest power tests](06-m1.md), [M2 offline update experiments](06-m2.md), [M3 dual-slot recovery](06-m3.md), [M4 data recovery](06-m4.md) and [M5 integrated recovery](06-m5.md) passed locally.** [M6](06-m6.md) covers offline recovery and the ARM64 boot handoff. [M7](06-m7.md) boots the restored volume and checks application reads. [M8](06-m8.md) adds persistent recovery across processes and replay checks. [M9](06-m9.md) covers isolated storage, guest cold boots and fault endurance. Physical validation remains open. Independent verification and release decisions for 0.5 remain separate. This proposal leaves existing artifacts unchanged. Battery thresholds, slot sizes and release dates remain open.

**[M22 guest launch](06-m22.md)** starts the second disk trial after verifying the first guest’s TPM status and NV readback.

**[M21 self-test timing](06-m21.md)** compares two CPU models and two launch intervals after the M20 timeout.

**[M20 disk verification](06-m20.md)** compares a read-only candidate disk with a digest read from software TPM NV in the guest.

**[M19 resource manager](06-m19.md)** tests Linux /dev/tpmrm0 and ambiguous device selection on a temporary root with swtpm.

**[M18 warm reboots](06-m18.md)** test two resets in one QEMU process and rejection of a reply from a previous boot.

**[M17 reboot tests](06-m17.md)** exercise stale responses, policy changes, malformed packets, silence and recovery on the M16 root.

**[M16 guest checks](06-m16.md)** verify automatic TPM recovery before reboot and ten regression boots on the new root.

**[M15 validation](06-m15.md)** covers residual TPM failures and two fresh two-hour campaigns.

**[M14 checks](06-m14.md)** cover recovery after TPM lockout and ten standard guest boots.

**[M13 acceptance](06-m13.md)** verifies the final QEMU root under a CPU quota and repeated forced stops.

**[M12 release preparation](06-m12.md)** validates the standard QEMU root and its instrumented copy separately.

**[M11 closeout](06-m11.md)** adds a standard QEMU candidate and read-only board checks. Hardware sign-off remains open.

**[M10 acceptance](06-m10.md)** separates QEMU, software TPM and hardware evidence. Physical validation is pending.

## M0 experiment

The [in-memory model](../../tools/06-m0/src/lib.rs) uses the battery HAL's monotonic clock and 30-second freshness limit. The provisional policy stages updates on external power at 50% charge or higher while charging or full. Missing, future-dated, stale or contradictory readings defer staging. Recovery remains available regardless of power. QEMU guests without reliable battery telemetry need a separate policy. The model reports why staging was deferred. A simulated unplug and reconnect sequence checks for inconsistent readings, a missing percentage, low charge and stale data before accepting a fresh sample.

A dedicated system public key checks an Ed25519 signature over the original manifest bytes. The manifest specifies the experiment type, qemu-arm64 target, increasing version, image length and SHA-256 digest. The model writes only the simulated inactive slot and verifies readback before trial boot and confirmation. It counts each attempt before handoff and allows two attempts in this experiment. Confirmation requires a writable data volume, ready services, a visible desktop and functioning input for the current boot. Exhausted attempts or corrupt readback select the last confirmed slot. Restaging the same version creates a fresh generation to invalidate old receipts.

Run from the repository root with locked dependencies cached for offline use.

```sh
cargo test --manifest-path tools/06-m0/Cargo.toml --frozen --target-dir out/06m0/target
cargo clippy --manifest-path tools/06-m0/Cargo.toml --frozen --target-dir out/06m0/target --all-targets -- -D warnings
```

[Tests](../../tools/06-m0/src/tests.rs) cover power and freshness boundaries, signature and target failures, capacity, altered content, downgrades, readback corruption, missing health signals, stale receipts and consecutive failures. Test keys are for synthetic inputs only. The harness supplies the public key and health signals. State disappears on process exit. The boot chain, durability across power cuts, trusted time, production keys and hardware rollback protection remain unverified.

## M0 read-only inventory

The [inventory tool](../../tools/06-m0/inventory.py) reads the retained 0.5 M7 standard serial logs and build A filesystem metadata. The [redacted output](../06-m0/inventory.txt) shows a degraded battery event in every one of 42 boots. Starting the battery service cannot establish external power. With missing telemetry the current staging policy defers updates. M1 should test simulated power and missing readings separately. The standard image must never assume external power.

The root disk is 8 GiB and the data volume is 256 MiB. Two equal root slots plus the data volume and one full data backup require at least 16.5 GiB of logical capacity. Allow additional space for the kernel, initrd, boot metadata, staging and independent recovery. Free blocks inside the root filesystem include reserved blocks and cannot serve as another slot. The current launcher loads the kernel and initrd directly and uses a root snapshot. Independent boot rollback remains unimplemented.

Recompute locally with `python3 tools/06-m0/inventory.py out/05m7/cycles out/05m7/a/fs.txt`. Raw logs are excluded from the source tree.

## Proposed next steps

| Stage | Experiment | Evidence required |
| --- | --- | --- |
| M0 follow-up | Inventory ARM64 guest devices, power sources, disk layout and free space | Document missing capabilities, read-only observations and capacity for both slots and a recovery copy |
| M1 power | Simulate unplugging, low charge, lock, wake and service restart in an isolated guest | Record sample age, transitions, resource release and idle overhead. Test absent batteries and unknown charge separately |
| M2 offline updates | Define manifest encoding, key provisioning and signing. Separate app and system trust | Wrong target, wrong key, damaged content, older versions, truncation and insufficient space leave the active slot and data volume intact |
| M3 trial boot | Implement persistent slot selection, bounded attempts and independent recovery on disposable QEMU disks | Cut power at each stage. On restart choose a complete slot, reject obsolete receipts and bound reboot loops |
| M4 data and delivery | Rehearse migration and recovery on synthetic copies | Keep old data readable during rollback. Delay destructive migration until confirmation and backup. Review keys, permissions and release separately |
| M5 integration | Exercise signed updates across six boots | Verify automatic rollback, confirmation, restart and full restore |
| M6 recovery and boot | Interrupt migration, repair state and restore changed blocks | Validate GPT slot selection in QEMU. Check firmware, device tree and storage on a named board separately |
| M7 integrated recovery | Connect a signed update, interrupted migration, delta restore and slot repair | Check the selected GPT partition against the signed digest and read back Notes in the guest |
| M8 persistent recovery | Restart after consecutive failures and reject stale checkpoints | Check boot inputs, D-Bus visibility and exported evidence. Keep physical board validation separate |
| M9 candidate preparation | Separate trusted state and exercise cold boot, repeated faults and private D-Bus | Check evidence in a source archive. Keep physical board validation and approval open |
| M10 candidate acceptance | Two-hour campaign, TPM NV checks and browser compatibility | Require physical power loss, board evidence and independent approval before release |
| M11 candidate closeout | Standard browser build, orderly exit and interrupted NV publication | Verify physical power loss and board identity before approval |
| M12 release preparation | Ten guest boots, service timing, dual NV checks and local bundle | Hardware and independent approval remain open |
| M13 pre-release acceptance | Ordered startup, two-hour standard guest campaign and alternating TPM records | Physical power loss and independent review pending |
| M14 pre-release checks | TPM lockout recovery and standard regression | Physical power cuts and independent review pending |
| M15 pre-release validation | Restart preflight and two-hour campaigns | Physical evidence and independent review pending |
| M16 guest reboot checks | Automatic TPM recovery check and standard regression | Board tests and independent review pending |
| M17 reboot tests | Six simulated TPM response sequences | Board tests and independent review pending |
| M18 warm reboots | Three boots with one status connection | Board tests and independent review pending |
| M19 TPM resource manager | Direct device access and conflicting sources | Hardware TPM and independent review pending |
| M20 disk verification | Compare an intact disk and a modified copy with TPM NV | Hardware and independent review pending |
| M21 self-test timing | Compare eight guest starts and check NV reads | Hardware and independent review pending |
| M22 guest launch | Check both disk outcomes on two CPU models | Hardware and independent review pending |

The experiment excludes physical device writes, flashing, production signing and publication.
