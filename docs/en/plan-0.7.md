# Velox OS 0.7 · Native OnePlus 12 boot and recovery

[中文](../plan-0.7.md) · [0.6 baseline](06-final.md) · [Hardware](hardware.md)

**[M1 is active](07-m1.md).** Target the owner's only OnePlus 12 (waffle), running crDroid 12.11. The bootloader reports unlocked. Slot B is active and slot A is marked unbootable. Preserve that installation and user data. Keep QEMU for regressions and Android L2 for comparison. [M0](07-m0.md) is an archived PinePhone experiment. Its boot files and rescue card procedure do not apply.

| Stage | Acceptance criteria |
| --- | --- |
| M1 Identity and recovery | H0 records the current USB inventory, firmware and working peripherals. Match the full OTA and six recovery images. Verify backup restoration and independent recovery access. H1 requires three observed returns to crDroid with the original slot and data intact. |
| M2 Temporary boot | Establish whether the installed bootloader can load a temporary image with the matching kernel, init_boot, vendor ramdisk and DTBO. Stop if this requires persistent changes. Require explicit approval before any phone boot test. Verify a unique Velox PID 1 marker over USB, no userdata mount and return to crDroid. |
| M3 Native userspace | Start a RAM-backed read-only root with a temporary writable layer. Test service startup, USB logs, failed init and return to crDroid. Keep persistent storage out of scope. |
| M4 Desktop | Capture the first Velox frame, basic touch input, window lifecycle, restart and recovery logs on hardware. |

An unlock report does not establish temporary boot support. Do not treat an inactive slot as a backup. Leave flashing, changing slots, wiping data and modifying verification settings outside this plan.

**M1 continues offline.** Normal startup on B was verified after the incident. Six recovery images were rebuilt and the USB driver dependencies were checked. The owner confirmed a Recovery menu visit and return to B. A separate hardware entry attempt exposed QUSB_BULK. Stop further key combinations and image loading pending a verified independent entry path. The [offline RAM probe](07-m1.md) passed eight QEMU cases including userspace callback isolation. Six DWC3 candidates passed USB 2.0 peripheral speed cap and shared rail checks offline. Next trace the PHY power supply provider and WCD switching conditions and test loss of UCSI. Both USB speed models retain the charger and its possible NVMEM write path. Resolve callback and storage behavior before loading drivers. Physical USB and UFS remain open.

## Later targets

- **0.8** Complete ten H2 cold boots and verify display, touch, rotation, GPU acceleration, Wi-Fi and audio.
- **0.9** Complete camera and H3 application tests. Measure suspend, wake and standby under H4. Test mobile data, SMS, incoming calls, two-way audio and VoLTE per carrier.
- **1.0** Verify installation, interrupted updates, rollback, user data recovery and daily use on supported configurations. Complete H5, independent testing and signing review before distributing flashable images.

Advance on measured results. The 0.6 software TPM experiments leave trusted storage on the phone unverified.
