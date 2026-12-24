# Velox OS documentation

[Home](../../README.en.md) · [中文](../README.md)

Each English page links to its Chinese source. Both editions use the same test evidence. Historical reports describe the build tested at the time. See the [0.5 review kit](05-review/README.md) for outstanding decisions and the [0.7 plan](plan-0.7.md) for hardware development.

## Guides

- [System architecture](architecture.md)
- [Development and delivery conventions](development.md)
- [ARM64 reference phone selection](hardware.md)
- [Velox SDK API specification](sdk.md)
- [Technology choices and trade-offs](technology.md)
- [System UI design](ui.md)
- [Validation and measurement plan](validation.md)
- [VAPP package specification](vapp.md)

## Plans

- [0.1 · Initial system plan](plan-0.1.md)
- [0.2 · Mobile interaction and multitasking](plan-0.2.md)
- [0.3 · Signed apps and offline Notes](plan-0.3.md)
- [0.4 · System services, IPC and hardware abstraction](plan-0.4.md)
- [0.5 · Audio, networking and camera](plan-0.5.md)
- [0.6 · Power management and trusted updates (archived)](plan-0.6.md)
- [0.7 · Native OnePlus 12 boot and recovery](plan-0.7.md)

## 0.7

- [M1 · OnePlus 12 identity and recovery checks](07-m1.md)
- [M0 · Archived PinePhone RAM probe](07-m0.md)

## 0.6

- [QEMU engineering closeout](06-final.md)
- [M22 · Guest launch after NV verification](06-m22.md)
- [M21 · Virtual TPM self-test timing](06-m21.md)
- [M20 · Guest disk verification against TPM NV](06-m20.md)
- [M19 · Guest TPM resource manager](06-m19.md)
- [M18 · Warm reboots and stale replies across boots](06-m18.md)
- [M17 · TPM communication faults before reboot](06-m17.md)
- [M16 · Guest reboot checks](06-m16.md)
- [M15 · Pre-release validation](06-m15.md)
- [M14 · Pre-release checks](06-m14.md)
- [M13 · Pre-release acceptance](06-m13.md)
- [M12 · Release preparation](06-m12.md)
- [M11 · Candidate closeout](06-m11.md)
- [M10 · Release candidate acceptance](06-m10.md)
- [M9 · Release candidate preparation and cold boot](06-m9.md)
- [M8 · Persistent recovery and delivery checks](06-m8.md)
- [M7 · Integrated recovery and application readback](06-m7.md)
- [M6 · Migration recovery, incremental backup and ARM64 boot](06-m6.md)
- [M5 · Integrated signed update and recovery](06-m5.md)
- [M4 · Data migration, full backup and legacy readback](06-m4.md)
- [M3 · Dual-slot trial boots and recovery](06-m3.md)
- [M2 · Offline update experiments](06-m2.md)
- [M1 · Guest power management experiments](06-m1.md)

## 0.5

- [0.5 independent review kit](05-review/README.md)
- [0.5 M0 · ARM64 feasibility and frozen inputs](05-m0.md)
- [0.5 M1 · Resource services and HAL](05-m1.md)
- [0.5 M2 · Linux audio playback](05-m2.md)
- [0.5 M3 · Network management and controlled requests](05-m3.md)
- [0.5 M4 · System camera](05-m4.md)
- [0.5 M5 · Web app integration guide](05-m5-sdk.md)
- [0.5 M5 · Signed apps and device permissions](05-m5.md)
- [0.5 M6 · OnePlus 12 public API experiments](05-m6.md)
- [0.5 M7 · Offline delivery and rollback](05-m7-offline.md)
- [0.5 M7 · Local integration and delivery report](05-m7.md)
- [0.5 M7 · Independent review and approval record](05-m7/review.md)

## 0.4

- [0.4 M0 · Baseline and hardware survey](04-m0.md)
- [0.4 M1 · IPC comparison and contracts](04-m1.md)
- [0.4 M1 · Results by tier](04-m1/summary.md)
- [0.4 M2 · System service framework](04-m2.md)
- [0.4 M3 · Unified HAL and Linux backends](04-m3.md)
- [0.4 M4 · Device API migration](04-m4-sdk.md)
- [0.4 M4 · Battery and motion access](04-m4.md)
- [0.4 M5 · OnePlus 12 diagnostic backend](04-m5.md)
- [0.4 M6 · Stress, security and compatibility tests](04-m6.md)
- [0.4 M7 · Offline delivery guide](04-m7-offline.md)
- [0.4 M7 · Delivery report](04-m7.md)
- [0.4 · Independent review and release approval](04-review/README.md)
- [0.4 · External developer guide](04-review/external.md)
- [0.4 · Review worksheets](04-review/records.md)
- [0.4 · Release approval and operator limits](04-review/release.md)
- [0.4 · Permission and key management review](04-review/security.md)
- [0.4 · Local review simulation](04-review/simulation/README.md)

## 0.3

- [0.3 M0 · ARM64 web engine selection](03-m0.md)
- [0.3 M1 · Supervised Chromium windows](03-m1.md)
- [0.3 M2 · Web bridge and SDK](03-m2.md)
- [0.3 M3 · VAPP 1 and developer tools](03-m3.md)
- [0.3 M4 · Installing signed apps](03-m4.md)
- [0.3 M5 · One-time consent and private storage](03-m5.md)
- [0.3 M6 · Offline Notes](03-m6.md)
- [0.3 M7 · Candidate delivery checks](03-m7-delivery.md)
- [0.3 M7 · Recovery and app isolation](03-m7-fixes.md)
- [0.3 M7 · External testing guide](03-m7-review.md)
- [0.3 M7 · Integration and delivery](03-m7.md)
- [0.3 · Independent test procedure](03-review/README.md)
- [0.3 · Decision template](03-review/decision.md)
- [0.3 · Test identities and key management](03-review/keys.md)
- [0.3 · Local review simulation](03-review/simulation/README.md)

## 0.2

- [0.2 M0 · Baseline and technology choices](02-m0.md)
- [0.2 M1 · Multitouch and window layout](02-m1.md)
- [0.2 M2 · Navigation and gesture arbitration](02-m2.md)
- [0.2 M3 · Adaptive system UI](02-m3.md)
- [0.2 M4 · Chinese input and drafts](02-m4.md)
- [0.2 M5 · App lifecycle and state restoration](02-m5.md)
- [0.2 M6 · Multitasking](02-m6.md)
- [0.2 M7 · Integration tests and freeze](02-m7.md)

## 0.1

- [0.1 M0 · Development environment and verification](m0.md)
- [0.1 M1 · Minimal ARM64 boot package](m1.md)
- [0.1 M2 · Rust session service and process supervision](m2.md)
- [0.1 M3 · First graphical desktop](m3.md)
- [0.1 M4 · Standalone Counter app](m4.md)
- [0.1 M5 · Fault isolation and recovery](m5.md)
- [0.1 M6 · Delivery acceptance](m6-verification.md)
- [0.1 M6 · QEMU ARM64 developer build](m6.md)

## Releases

- [0.3.0-rc.1 download verification](releases/rc1-check/README.md)
- [0.3.0-rc.2 standalone startup](releases/rc2-check/README.md)
- [0.3.0-rc.2 offline delivery](releases/rc2-offline.md)
- [0.1.0 QEMU ARM64 developer build](releases/v0.1.0.md)
- [0.2.0 QEMU ARM64 developer build](releases/v0.2.0.md)
- [0.3.0-rc.1 QEMU ARM64 candidate](releases/v0.3.0-rc.1.md)
- [0.3.0-rc.2 QEMU ARM64 candidate](releases/v0.3.0-rc.2.md)
- [0.4.0-rc.1 public asset verification](releases/v0.4.0-rc.1-check/README.md)
- [0.4.0-rc.1 QEMU ARM64 candidate](releases/v0.4.0-rc.1.md)
- [0.4.0-rc.2 delivery checks](releases/v0.4.0-rc.2-check/README.md)
- [0.4.0-rc.2 download verification](releases/v0.4.0-rc.2-redownload/README.md)
- [0.4.0-rc.2 QEMU ARM64 candidate](releases/v0.4.0-rc.2.md)

## Tools

- [QEMU ARM64 boot profile](platform/qemu-arm64/boot-profile.md)
- [0.2 ARM64 candidate guide](tools/02-m7/guide.md)
- [0.4 local verification](tools/04-m7/REVIEW.md)
- [0.5 M6 OnePlus 12 diagnostic tools](tools/05-m6/README.md)
- [0.5 M7 test entry points](tools/05-m7/README.md)
- [0.5 offline developer kit](tools/05-m7/SDK.md)

[Previous README](https://github.com/619dev/velox-os/blob/cb822f7d4d514ced3fa2f98dfaddcc119c326a0b25d16246f0a550ab475f57bc/README.md)
