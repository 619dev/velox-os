# 0.1 · Initial system plan

[中文](../plan-0.1.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [System architecture](architecture.md) · [Technology choices](technology.md) · [Development guidelines](development.md) · [Validation plan](validation.md)

**Status: [M0 Environment Pre-check](m0.md), [M1 Minimum Deployment Package](m1.md), [M2 Session Services](m2.md), [M3 Graphical Desktop](m3.md), [M4 Standalone Applications](m4.md), [M5 Fault Recovery](m5.md), and [M6 Delivery Acceptance](m6.md) have been completed. For more details, see [0.1 Phase-by-phase Reports](m6-verification.md).** The original budget and acceptance criteria remain unchanged. Actual configurations are based on the records for each milestone.

## 1. Delivery goals

A tester without a source code workspace, operating on a machine equipped with a configured QEMU environment. Using only the downloaded boot package and instructions, he managed to perform a cold boot of ARM64 Linux via the network. He was able to access the Velox native Rust desktop interface. By using the mouse or keyboard to open test windows, he could interact with the interface before closing it again. Even when regular windows became unresponsive, he was still able to return to the desktop. In case of a shell or compositor failure, the system would first protect the input and display, before allowing continued operation.

The **standalone boot package** contains the kernel, initramfs, root file system image, and corresponding boot parameters. In version 0.1, QEMU directly loads the first two components. The disk file itself is not guaranteed to be capable of being booted independently via UEFI or mobile devices. During operation, it does not rely on host directory sharing, online software sources, development servers, or any host Wayland sessions.

Scope is limited to one user, one output and one foreground test window. A native Wayland client with local controls tests process boundaries. Web engines, SDK, VAPP installation, account authentication, full multitasking, touch gestures, online services, OTA and phone flashing are deferred. The test lock screen verifies input isolation only. It cannot authenticate users.

## 2. Development environment

### 2.1 Three execution layers

| Levels | Recommended Configurations | Tasks Involved |
| --- | --- | --- |
| Development Host | Apple Silicon macOS or compatible Linux workstations | Edit, manage Git repositories, control build machines, view local graphical consoles and evidence |
| Build machine | Debian 13 trixie arm64, it is recommended to use 4 for the nucleus, 8 GiB for memory, and 40 GiB for expandable disks. | Native compilation of programs Linux ARM64, execution of ext4, running QEMU, and logging collection |
| Guest under test | QEMU virt, 2 Cortex-A57 virtual cores, 3 GiB memory, 8 GiB virtual disk | Only runs the Velox OS for this delivery; requires independent reboot from the build machine |

It is recommended to create a persistent Debian ARM64 virtual machine on a Mac. Alternatively, a native ARM64 Linux machine can be used. The build process uses TCG software emulation to avoid reliance on nested virtualization. If memory or disk space is insufficient, use a separate Linux build machine to maintain consistent test parameters. Native macOS binaries cannot be included in the Linux image. Containers can be used for dependency checking, but full system initialization is still required before formal acceptance.

**Space Pre-check.** This step checks the actual available space on both the host and the virtual machine. Space is reserved for dependencies, double builds, image copies, failure logs, and snapshot storage. It is recommended that the build machine have at least 25 GiB of available space, with an additional 15 GiB reserved for the host. Only the current disk copies are retained during each verification process; any failed instances will be archived as needed. No automatic cleanup of developers' existing data should occur.

### 2.2 Tool and version freeze

| Toolset | Preferred | Verification before development begins |
| --- | --- | --- |
| Rust | stable, Edition 2024, Cargo, rustfmt, Clippy | Fixed patch version and minimum supported version. Target platform: aarch64-unknown-linux-gnu. Dependencies and features are locked in |
| Native dependencies | C Link tools, pkg-config, libdrm, libinput, libxkbcommon, Wayland, Pixman, libseat | Separate the build header files from the target dynamic libraries. Ensure that the target dynamic loader, keyboard layout, and font resources are properly configured. |
| System production | mmdebstrap, Debian Archive Key Rings, initramfs-tools, e2fsprogs, File Metadata Inspection Tool | Check the package source signature of arm64, as well as snapshot, file ownership, extended properties, and offline file system capabilities. |
| Operation and Diagnosis | QEMU system, disk tools, serial port files, QMP, VNC viewer | Actual confirmation of the aarch64 system emulator, machine version, TCG, graphics card, input devices, and graphical backend availability |

Create two types of input records. The build record includes information such as the source commit, workspace status, build machine version, repository snapshot time, package version and digest, kernel ABI, toolchain, and digest of dependency lock files. The execution record contains details like the complete QEMU version, machine model, devices, kernel parameters, display mode, and timeout budget. After the initial pre-check, any changes that affect the results will generate new records. Dependency pulling can be done over the network; once the cache is complete, verify the reconstitution process without internet access. Do not disable the repository signature verification to avoid issues related to duplicate images.

## 3. Project layout and responsibilities

Follow the [Single Repository Specification](development.md), and create the necessary directories according to the milestones. The table below shows the future path assignments; no empty directories are required during the planning phase.

| Planning Path | Responsibilities | Boundaries |
| --- | --- | --- |
| Repository Root Directory | Cargo workspace, dependency locks, toolchain versions, unified quality policies | Independent declarations, default build members, and test members |
| platform/qemu-arm64/ | Verification of virtual machine hardware and kernel configuration, serial ports and startup parameters | Should not be mixed with the PinePhone device tree or firmware |
| images/debian/ | Snapshots, package lists, root directory overlay files, service units, image assemblies | Only consumes verified ARM64 build products |
| protocols/session/ | Desktop readiness, locking, window status, test program startup request | Clearly define the version and error status; no commands or executable paths are allowed to be passed |
| crates/ | Shared state types, event records, and pure logic tests | Does not rely on the shell, specific devices, or service processes |
| services/session/ | Session coordination, test client whitelist, instance and exit status | Does not take control of input devices, does not provide general program execution interfaces |
| shell/compositor/ | Outputs, inputs, focus, protection layers from Smithay and DRM/KMS | Exclusive output and input routing; clients cannot remove the protection layer |
| shell/desktop/ | Rust desktop environment, startup button, return entry point, status and test unlocking interface | Independent trusted client, does not block the compositor |
| tests/clients/ | Normal Wayland test windows, click counts, unresponsive scenarios | Only access to development images; permissions are lower than those of the Shell |
| tests/system/, tools/ | Launch orchestration, input replay, fault injection, evidence collection | Controlled from the build machine; debugging mechanisms cannot be introduced into production products |
| out/ | Each time a separate temporary root directory, package, log, and report is built | The output is not submitted to Git. It cannot be reused among concurrent tasks. |

**Dependency Order.** First, define the session state and events. Then, design the images and processes in parallel. systemd is responsible for process monitoring, while the compositor handles the final layer of protection and input handling. The desktop only requests the launch of registered test clients. Regular clients can only connect to restricted Wayland endpoints. Trusted connections are distinguished by their launch identity and dedicated channels. It is forbidden to identify the Shell based on window titles.

## 4. System image build

### 4.1 Disk conventions

Uses a 8 GiB sparse raw image, with the entire disk formatted as a single ext4 file system. No partition tables, ESP, or boot sectors are required. QEMU uses only a single virtio block device, with the root device being **/dev/vda**. No vda1 exists. The image is mounted read-only initially, and can be re-mounted as writable after the system performs necessary checks. The development image needs to be written into the system state, and the original image should be protected by a new copy during acceptance testing. No production read-only partitions are implemented at this stage.

| Stage | Actions and Outputs | Situations That Must Be Prevented from Proceeding Further |
| --- | --- | --- |
| Input frozen at I1 | Parse the fixed trixie arm64 snapshot, mark the software used during runtime and those built during the build process, save the source code and dependencies | Invalid package signature, dependent versions are inconsistent, missing necessary inputs |
| I2 Basic System | Uses mmdebstrap to create the minimum root directory, includes systemd, device management, bus support, logging, kernel, modules, and graphical runtime libraries | Missing PID 1, incompatible with target architecture, silently integrates with other desktop or display managers |
| I3 Program Assembly | Loads services, compositors, desktops, and testing clients into the target directory; sets up independent users, execution directories, fonts, and unit dependencies | ELF architecture or interpreter mismatch, missing dynamic libraries; regular apps can directly access input devices |
| I4 Generating startup files | Extract and verify the uncompressed AArch64 Image from the same kernel package. Generate initramfs based on its ABI and the guest module tree. | Error in module and image architecture due to kernel version of the build machine. The root drive is not built-in and has not been installed in initramfs. |
| I5 Package | Clears build machine identification, credentials, historical logs, and cache. Reserves the initial generation machine-id, defines ownership and permissions. Assembles ext4 offline. | Preserves private key, allows default remote login, enables host mounting, potential leakage of device nodes or temporary services |
| I6 Verification and Archiving | Perform read-only consistency checks on unmounted file systems. Review critical files and available space. Output a list of components, digest information, and instructions for startup. | File system inconsistencies, mismatched digests, conflicts between startup parameters and disk layout |

It is recommended to generate the file system from the directory within an isolated Linux build machine. Using the host physical disk as the output is prohibited. Privileged operations are limited to the one-time build environment. After a failure, keep the logs from the corresponding stages. Clean up any mounted resources and temporary files from this round. Do not attempt to overwrite the existing valid output with an incomplete image.

### 4.2 Boot package contract

| Product | Content |
| --- | --- |
| Image | Uncompressed ARM64 Linux kernel matching the target module tree |
| initrd.img | Corresponding to the early kernel user space, root device discovery, and necessary modules |
| velox-0.1-arm64.raw | Unused ext4 benchmark disk |
| boot-profile.md | Detailed machine and device specifications, kernel command lines, methods for connecting to the display and serial port, instructions for shutting down and restoring the system |
| build-info.json, packages.txt | Build inputs, component versions, licensing information, and known limitations |
| SHA256SUMS | A digest of the integrity of the above file. The digest file itself is not counted. |

The acceptance records should be archived separately, to avoid writing the execution logs back into the startup package. The second reconstruction from a clean working directory involves comparing the input and file lists, as well as the summaries. If differences occur due to UUIDs, timestamps, or archiving order, it is necessary to document the locations and reasons for those differences. It cannot be claimed that the system can be restarted on both occasions at the byte-level.

## 5. QEMU ARM64 boot and diagnostics

### 5.1 Shared acceptance configuration

| Item | Planned Value and Reasons for Selection |
| --- | --- |
| Emulators and Machines | qemu-system-aarch64. Preferred configurations include virt-9.2, GICv3, and TCG. Pre-check the list of machines; if any are missing, select the version that is common to both environments and record it. Do not use floating aliases for official comparison purposes. |
| CPU and memory | cortex-a57, 2 vCPUs, 3072 MiB. A 4 GiB run is an additional comparison only. Keep the main configuration for acceptance. |
| Guidance | Directly load Image and initrd.img. Use QEMU to generate the device tree for virt. No external firmware, no U-Boot, no mobile devices DTB. |
| Root Chakra | virtio-blk-pci, in explicit raw format, a complete new copy of the block. The kernel parameters include root=/dev/vda, rootfstype=ext4, ro, and rootwait. |
| Serial port | The first PL011 is output to a separate log file. The kernel parameter console=ttyAMA0,115200, and the status of systemd is displayed. The monitoring interface is separated from the serial port. |
| Graphics | Explicitly adds virtio-gpu-pci, single output, 2D software synthesis. The preferred resolution for benchmark rendering is 720 × 1440. If enumeration is not possible, fix a supported mode and record the logical viewport and scaling parameters |
| Input | Use virtio-keyboard-pci and virtio-tablet-pci to verify the keyboard and absolute pointers respectively. It cannot be claimed that multi-touch functionality is supported based on this alone.] |
| Observation | QEMU VNC is only bound to local loopbacks or Unix sockets. The build machine can still view the output of objects, even without a desktop interface. QMP uses private local sockets to collect frames, input data, and exit status information. |
| Isolation | Explicitly disabled the default network, without attaching network cards, sharing directories, SSH forwarding, or host graphics acceleration. VNC and QMP are emulator-specific controls; no networking is required for the guest. |

The formal execution is based on the construction of the TCG on the machine. Optional native acceleration results are recorded separately, and it is prohibited to mix them with the ten-round baseline results. The complete device topology is still retained during the serial communication phase; therefore, it is not possible to use startup results without graphics display for acceptance purposes.

### 5.2 Critical drivers and first frame

- The kernel performs early checks for ARM64, Device Tree, GIC, PL011 console, initramfs support, and their compression formats. A serial console is required and must be built-in.
- Before being mounted, the root partition must be capable of using PCI general-purpose bridges, virtio PCI devices, virtio block devices, and ext4 file systems. The modular components are included in the initramfs, and cannot be loaded from the root partition that has not yet been mounted.
- After the root device is mounted, check the DRM, virtio GPU, virtio input, and evdev settings. Wait for the device to become ready before proceeding. Use the controlled seat management service to assign display and input permissions. Regular test clients should not directly access these devices.
- The compositor prioritizes verification of Smithay, Pixman, shared memory client buffering, and KMS’s scanable output buffering. First, a pure-color diagnostic frame is displayed, followed by the trusted desktop. Only when both the pure-color frame and the serial port indicate “enabled” can it be considered a successful desktop check.
- If the buffer format or mapping is unavailable, use the diagnostic tools on the same device to identify the issue between DRM and compositor problems. The alternative backend must be changed individually, and the entire baseline process must be rerun.

### 5.3 Boot sequence and evidence

| Checkpoint | Expected Signal | Priority Check When Stalled |
| --- | --- | --- |
| B0 Emulator Startup | Process is alive, QMP is available, configuration files have been archived | Machine version, CPU, device name, file path, insufficient resources |
| B1 Kernel Entry | Linux versions and ARM64 machine information appear in the serial port | Image compression and architecture, PL011 console, Device Tree |
| B2 Root Mounted | vda discovered; actual root directory is ext4; PID 1 is systemd | PCI, block drivers, and module ABI; no rescue environment from initramfs detected |
| B3 Service Readiness | Devices, runtime directories, session services, and trusted channels are ready. | Service dependencies, permissions, dynamic libraries, device management, and seats are also ready. |
| B4 First Frame | The compositor first protects the output; the desktop completes the handshake. The tester explicitly enters the desktop. The screenshot shows the startup controls. | Output mode, buffer submission, font settings, focus level, and unlock events |
| B5 Interactive | Launches a test window; the counter changes from 0 to 1. After closing, the window returns to the desktop and can be launched again. | Wayland connection, window configuration confirmation, event routing, and client exit |
| B6 Closed | The system has been shut down properly. The emulator has exited, and the serial port and reports are complete. | Client termination, service stop timeout, and file system unmounting |

The experiment starts with a monotonic clock on the host, and measures various parameters such as kernel output, root mount, first frame, and the first valid interaction. For cold start scenarios, the watchdog timer is set to 300 seconds, after which the test lock screen becomes operable. If the process is confirmed to be operational within 60 seconds, the B5 phase can be completed. If the timeout occurs, the last image, serial port data, and process status are saved. Even if the system continues to wait under rootwait conditions, the experiment is considered a failure. This budget is used to detect hang situations; it cannot replace the performance targets achieved during actual device startup. If the threshold is adjusted through trial runs, it must be fixed before the official ten rounds of testing begin.

## 6. Development sequence and effort

Estimated based on the workload of one full-time developer and available build machines. Each segment ends with a validation phase. The number of days is an estimate, not a guaranteed delivery date.

| Milestones | Prerequisites | Conditions for Work and Exit | Working Days |
| --- | --- | --- | --- |
| M0 Environment Frozen | None | Confirm target toolchain, machinery, disk budget, dependencies, and input records | 1–2 |
| M1 minimal boot kit | M0 | Assemble kernel, initramfs and minimal root disk. Pass B0–B2 offline. | 3–5 |
| M2 Conversations and Diagnosis | M1 | systemd Supervision, identity isolation, session readiness, and fault logging are provided through B3. | 2–3 |
| M3 displays the input text. | M2 | Exclusive virtual display, protection layer, trusted desktop, keyboard and pointer via B4 | 5–8 |
| M4 test window | M3 | Run the regular client in a separate process. Opening, counting, closing, relaunching and shutdown must pass B5–B6. | 3–5 |
| M5 Fault Recovery | M4 | Verify deadlocks, process exits, default lockups, and restart throttling. Create negative scenarios. | 3–5 |
| M6 Delivery Acceptance | M5 | Clean rebuild, source code-based retesting, ten cold starts, report preparation, and identification of known issues | 2–4 |

Total **19 to 32 working days**. The first demonstratable result is the successful initialization of the serial port for M1; the maximum uncertainty lies in the graphics buffer path for M3 and the fault isolation for M5. If there are delays, we will prioritize removing additional visual details and accelerating the backend process. We will still ensure that the system can handle cold starts, input protection, and recovery upon acceptance.

## 7. Acceptance matrix

The following are extensions to sections 01-A and 01-B of the [Project validation plan](validation.md). In each iteration, a new QEMU process and uninitialized disk copies are used. Memory snapshots, saved states, or writable disks from the previous iteration are prohibited. Fault injection and successful startup are performed in batches. Debugging injections are only allowed in isolated test environments. If dedicated images are required, document the differences between them and the delivered images, and review observable behaviors during delivery phase.

| Number | Controls | Approval Criteria |
| --- | --- | --- |
| 01-A | Run 10 offline cold boots with fixed settings, checking B0–B6 each time | Require 10/10 without unexpected restarts, kernel panics, root mount failures or premature desktop readiness signals. Preserve failures and repeat the full ten runs after fixing them. |
| 01-B1 | Normal clients simulate no response and unexpected exits respectively. | Can return to the desktop without relying on the client's event loop; capable of terminating invalid instances and reopening them. Shell and the compositor were not restarted. |
| 01-B2 | The normal window gains focus and terminates Shell. It continues to send unlocked inputs. | The compositor has entered a mask state, preventing further input to regular windows. Shell still requires explicit deprotection after restarting. Check the client event count and screenshots for any issues. |
| 01-B3 | Terminates the compositor when a regular window is present | The old connection has failed. The first new synthesis frame after restarting is used to protect the screen. Do not restore the focus of the regular window until confirmation is received. Rebuilding the window is allowed, but no unsaved state should be retained. |
| 01-B4 | The same critical service failed 3 times in a row within 60 seconds. | Disables automatic restart cycles, enters protected diagnostic mode, or retains only the serial port; normal clients cannot operate |
| 01-C | Operate the desktop, test windows, and return to the entrance using only the keyboard and the pointer respectively. | Both paths can be used independently to open, count, close, and reopen the control. After closing, the focus returns to the launch control button. |
| 01-D | Simulating root device identification errors and missing test clients using isolated copies | The former can be traced back to B2 through logs, and is handled by the watchdog; the latter fails, but the desktop still responds. The digest of the baseline situation remains unchanged. |
| 01-E | Cleanly rebuild the working directory offline. Start in the delivery directory according to the instructions. | All required files are present, and any discrepancies are explainable. Both builds passed the interactive smoke testing phase. The specified delivery package also passed the test using 01-A. |

Each use case is recorded as either passed, failed, blocked, or not executed. In scenario 01-B, each fault must be replicated at least 3 times independently. To verify the protection status, it is necessary to examine both the visual interface and the event records; it is not sufficient to rely solely on the fact that the service has been restarted. After the compositor exits, the hardware may retain the previous frame; such instances should be recorded separately as duration issues. If private content is still displayed after locking, it will be treated as a privacy issue and will not be exempted from the restart success criteria.

**Delivery Conditions.** All test cases must pass. The build input, complete startup instructions, verification digests, test logs, and restriction lists are all complete. Evidence is archived by build identifier, test case, and iteration, including running parameters, host timing, serial ports, key frames, input and focus events, number of service restarts, and exit codes. Logs must not contain keys or real personal data. Any failed cases are retained as development snapshots and are not marked as having passed the 0.1 acceptance criteria. After passing, you can proceed to the 0.2 development phase for touch and movement interactions. Device support will still be determined independently according to the [hardware acceptance criteria](hardware.md).

## 8. Upstream references

- [QEMU Arm virt](https://www.qemu.org/docs/master/system/arm/virt.html) and [VirtIO GPU](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html) are used to interface with 64-bit CPUs, device trees, serial ports, and dedicated display devices. The actual parameters are based on the frozen version of the emulator.
- [Linux AArch64 Requirements for Booting](https://docs.kernel.org/arch/arm64/booting.html) are used to verify the kernel format and early boot conditions.
- [Debian trixie's mmdebstrap manual](https://manpages.debian.org/trixie/mmdebstrap/mmdebstrap.1.en.html) is used to determine the minimum root directory and the method of image output.
- [Smithay DRM backend documentation](https://docs.rs/smithay/latest/smithay/backend/drm/index.html) is used to evaluate frame buffer and renderer interfaces. For details on the M3 combination, please refer to [test results](m3.md).
