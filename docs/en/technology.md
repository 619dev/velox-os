# Technology choices and trade-offs

[中文](../technology.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [System architecture](architecture.md) · [Development guidelines](development.md) · [Validation plan](validation.md)

**Baseline** comes from the Ten Decisions of the project. **Preferred prototype** indicates that evidence should be gathered using this approach first. **Pending determination** means that the candidate dependencies have not yet been decided upon, and cannot be considered integrated components. All versions should record the exact version, source, and verification values during the first build. This document does not specify the version of patches that have not been tested in conjunction with other components.

## 1. Platform and build

| Field | Status and Solutions | Reasons and Limitations |
| --- | --- | --- |
| Processor | Baseline: ARMv8-A, AArch64 (little-endian) | General-purpose builds do not rely on optional instruction sets; hardware optimization requires runtime detection and fallback capabilities |
| Basic System | Baseline · Linux LTS, Debian Stable Minimum User Space | Reuse drivers and security updates. The prototype starts from Debian 13 trixie arm64, with a fixed release code name and software repository snapshot, to avoid issues caused by aliases drifting along with stable. |
| Toolchain | Recommended for prototypes: Rust stable, Edition 2024, GNU/Linux arm64 target | Uses glibc and native libraries that are consistent with the target root file system. Host machine testing cannot replace actual linking and execution. |
| Image | Preferred methods: mmdebstrap, systemd, ext4 | Create a minimal disk image that can be verified in the Linux build environment. Development machines can use Linux virtual machines. Subsequent read-only images and integrity verification will be evaluated independently. |
| Simulated devices | Preferred prototypes: QEMU virt, clearly choose 64 for CPU, and use virtio as block devices and graphics input devices. | Fix the machine version, CPU, memory, and acceleration mode. Keep the serial port; software rendering can be used for functional verification. |
| Actual device | Selected: [PinePhone Beta 3 GB + 32 GB](hardware.md); awaiting final evaluation | Support is determined based on the actual chipset, operator, firmware, and kernel combination; does not depend on the SoC name |

The kernel is selected based on the device drivers and maintenance status of the window. Priority is given to using Debian-maintained LTS kernels that meet the requirements; if it is necessary to maintain the board-level kernel separately, document the patch list, the status of upstream integration, the source of updates, and the exit plan. If the boot capability depends on proprietary patches that are not maintained by anyone, then re-select the board is required.

Refer to [Debian trixie](https://www.debian.org/releases/trixie/), [Debian ARM](https://wiki.debian.org/ArmPorts/), [QEMU virt](https://www.qemu.org/docs/master/system/arm/virt.html), and [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html).

## 2. Display and system UI

- **Preferred Prototype.** Wayland protocol, Smithay compositor framework. During development, the system operates in a nested mode first, and then switches between DRM/KMS, libinput, and Mesa. Both backends share window policies, gesture state machines, and focus rules. Nested desktop demonstrations cannot replace standalone launches.
- **To be determined.** Iced and Slint will each be used to implement the same set of screen lock, list, and text input scenarios. We will then choose one of them. Consider factors such as Chinese pre-editing, accessibility, scaling, frame rate, idle wake-up, and permission requirements. The compositor and interface process exchange status information through a private protocol, ensuring that the toolkit does not interfere with the compositor’s event loop.
- **Rendering path.** First, verify buffer import, synchronization, rotation, transparent composition, and software fallback. Decide whether to use OpenGL ES or Vulkan based on the device driver. Introduce WGPU only when there is clear benefit across backends. Avoid duplicate texture copies and rendering pipelines.
- **Alternative Solutions.** If Smithay cannot provide stable output on the target GPU, we should first use Weston to perform cross-verification tests on the driver and display issues on the same image. Only after that can we decide whether to replace the framework or device.

Refer to [Smithay Project](https://github.com/Smithay/smithay), [Wayland Architecture](https://wayland.freedesktop.org/architecture.html).

## 3. Web runtime and app tooling

After [0.3 M0 Actual measurement](03-m0.md), [M1](03-m1.md) is managed by Rust, who owns Wayland as the top-level window. Debian ARM64 Chromium's headless software output is obtained through an anonymous pipeline. WPE WebKit is kept as a backup option. Currently, only experiments with fixed-signature pages are allowed. True permissions require verification through trusted documentation and system approval. Servo remains a research topic for further investigation.

| Verification Item | Conditions That Must Be Met |
| --- | --- |
| Host Integration | Can create and terminate instances independently, with limited navigation capabilities. Distinguishes between local top-level pages and remote sub-frameworks. |
| Isolation | Different applications cannot share Cookies, caches, service worker threads, debugging ports, or device permissions. The engine maintains its own sandbox. |
| Page capabilities | React notes and Vue minimal applications use the same SDK. It supports offline reading/writing, Chinese input, copy selection, and touch scrolling. |
| Operations | It can track upstream security announcements, update ARM64 builds, and reintroduce existing packages. It also records any delays in patching and self-maintained changes. |
| Performance | Same test data, display refresh rate, build mode, comparison of the first frame in hot state, interactive time, process group PSS, and energy consumption |

Isolation or security update paths are not valid, so they are discarded. Even if the first frame is faster, it is not used. When the source of the embedded layer cannot be determined, related bridging functions should be disabled. It cannot rely on the web page for self-filtering.

**The preferred tools for application development include using TypeScript in strict mode, React, Vite, and pnpm for locking files.** The SDK core utilizes Web standard types, with React components being released separately. Node.js is used solely for development and build processes. WASM uses the same capabilities as the web interface. Initially, only lifecycle management, private storage, file selection, and one-time operations are supported. Features such as push notifications, positioning, and long-term background tasks will be added later.

## 4. System services and data

| Scope | Preferred Prototype | Key Trade-offs |
| --- | --- | --- |
| Service is running. | systemd Regulation, Rust Services used as needed, Tokio | Unified setup, restart, and resource group management. Blocking device calls are handled by restricted worker threads; display cycles are handled independently. |
| Internal IPC | [Restricted D-Bus and zbus](04-m1.md) | Reuses Linux service interfaces, restricts bus names and call permissions. High-frequency image data does not use the message bus. |
| Application Channels | Unix domain sockets, fragmented messages, controlled file descriptors for transmission | Prefer auditable JSON for control messages; fuzzy encoding is rejected. Bind descriptors and messages together to limit concurrency and size |
| Service Status | Independent SQLite Database for Each Service | Single Writable Owner, Local Transactions, and Migration Logs. Cross-database processes use persistent stages for recording and compensating actions. |
| Isolation | Each application has its own UID, is mounted to a network namespace, includes a set of minimum system calls, and also includes cgroup v2. | File and device permissions, process isolation, and resource restrictions should be verified separately. By default, no external network is enabled. Once the network proxy verification is completed, the target can be opened. |
| Updates | RAUC candidates, combined with board-level boot programs | It is necessary to verify slot mapping, power recovery, and successful startup. Simply updating the tools does not guarantee a rollback. |

Refer to [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), [D-Bus specifications](https://dbus.freedesktop.org/doc/dbus-specification.html), and [RAUC usage instructions](https://rauc.readthedocs.io/en/latest/using.html).

## 5. Device integration and selection

| Capability | Priority assessment | Evidence that must be collected on-site |
| --- | --- | --- |
| Sound | PipeWire, WirePlumber, ALSA | Speaker, earphone, Bluetooth switching, call priority and resume |
| Camera | libcamera and board-level pipelines | Preview, finalizing, orientation, reopening after release, ISP firmware requirements |
| Network | NetworkManager, BlueZ | Flight mode, network recovery, reconnection after standby |
| Cellular | ModemManager and device audio routing | Target operator data, SMS, two-way calls, VoLTE, and standby notifications. Successful enumeration is indicated by the detection of the baseband interface |
| Power Supply | Kernel power management, board-level charging, and temperature control drivers | Charging protection status, sleep current, wake-up source, and thermal performance optimization |
| Input | libinput, Wayland text input protocol, Chinese input method candidates | Multi-touch support, rotational coordinates, candidate window tracking, password field protection |

The first generation is compatible only with PPHONE-BE2. The target motherboard version is v1.2b. Please refer to the [Selection and Acceptance Guidelines](hardware.md) for details regarding the device tree, firmware source, recovery paths, and licensing requirements. For graphics rendering, Mesa Lima and OpenGL ES 2.0 are recommended. First, verify the minimum requirements for the toolkit and web engine. Models that cannot be restored, have difficulties in detecting charging temperature issues, or cannot legally distribute necessary components are not considered for release candidates.

## 6. Order for freezing decisions

1. 0.1 Pre-build records: QEMU machine parameters, Debian snapshots, kernel configuration, and toolchain settings. Prepare the reference machine for synchronization and acceptance.
2. [0.2 M0 Comparison in the Same Scenario](02-m0.md) shows results for backend, input protocols, Shell tools, and missing items.
3. Phase-by-phase acceptance testing of isolation strategies, package signature specifications, and SDK version ranges should be carried out according to the [0.3 plan](plan-0.3.md). Only controlled samples will be tested when negative testing is not available.
4. Before version 0.5, a set of boards, firmware, and kernels was frozen together. Changing any one of them required revalidating the power supply, media, and communication components.
