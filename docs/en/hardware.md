# ARM64 reference phone selection

[中文](../hardware.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [Technology choices](technology.md) · [System architecture](architecture.md) · [Validation plan](validation.md)

**The only target from 0.7 M1 onward is the owner's OnePlus 12 running crDroid 12.11.** Two USB observations identified PJD110. The bootloader reports unlocked. Slot B is active and slot A is marked unbootable. Follow the [current plan](plan-0.7.md) and [M1 checks](07-m1.md). No native boot has been confirmed.

H0 records the exact model, build, firmware, slot and baseline operation. H1 requires independent recovery and three verified returns to the same crDroid environment without data loss. H2 covers ten cold boots, hardware rendering and input. H3 covers Notes, camera permissions and persistence. H4 covers 30 suspend cycles and eight hours per standby mode. H5 covers carrier calls, interrupted updates and data recovery.

## Driver strategy for future devices

Only PJD110 is in scope for 0.7. Inventory recovery access, kernel build, device trees, module dependencies and firmware sources per model and regional variant before choosing a support level. Bootloader unlocking covers only part of boot access.

1. Reuse upstream Linux controller and bus drivers across boards with the same SoC. Maintain board-specific device trees, power sequencing, pins, panel and sensor configuration.
2. Check vendor releases and community ports for gaps. Match releases such as the [OnePlus SM8650 sources](https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8650) against the actual build. [Android GKI](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image) connects vendor modules through a kernel module interface. Check interface versions, configuration, signatures, firmware and redistribution rights individually.
3. Trace firmware and [Android HAL](https://source.android.com/docs/core/architecture/hal) requirements for camera, graphics and telephony separately. Expose common Velox interfaces through board adapters. Document missing services and verify each feature before claiming support.

## Archived selection through M0

The remaining comparison and card-based procedures apply only to the retired target.

**The decision is made based on 2026-12-17. The first-generation reference phones include PINE64 PinePhone Beta Edition with Convergence Package and SKU PPHONE-BE2. The target motherboards are v1.2b, 3 GB RAM, and 32 GB eMMC.** There are no versions with the same name, such as basic versions, early community versions, or PinePhone Pro. The emulator continues to use QEMU virt ARM64.

This is the selection of development targets. None of the models have been certified by Velox OS yet; no models have passed certification through Velox OS. Upon arrival, compare the markings on the motherboard with the actual memory and storage specifications. Even if the product names are the same, it is necessary to re-evaluate the boards due to possible differences in their revisions.

## 1. First priority

The first set of tasks that required repeated execution was related to replacing the kernel, identifying the cause of the black screen, restoring the system from startup, and then verifying the functionality of the Rust compositor and offline web applications. It was necessary to determine whether the system could be recovered independently after a failure, whether early logs were still available, and whether the second developer could use the same hardware. Additionally, it was important to compare performance, power consumption, photography capabilities, and communication abilities.

These three candidates represent three different approaches. PinePhone facilitates iteration from removable media; PinePhone Pro provides more extensive operating space; OnePlus 6 represents the high-performance consumer machines that have already been transplanted using Linux. All three targets the execution of independent Linux user spaces, without introducing any Android application compatibility layers. The performance scores are determined based on publicly available information; items lacking empirical data under similar conditions are not included in the rankings.

## 2. Comparing candidates

| Dimension | PinePhone Beta 3 GB | PinePhone Pro Explorer | OnePlus 6 (enchilada) |
| --- | --- | --- | --- |
| Processor | Allwinner A64, quad-core Cortex-A53 | Rockchip RK3399S | Snapdragon 845 |
| Memory and Internal Storage | 3 GB / 32 GB eMMC | 4 GB / 128 GB eMMC | 6 or 8 GB / 64, 128, or 256 GB UFS; depends on the actual version. |
| Graphical Evaluation | Mali-400 MP2, Mesa Lima, 720 × 1440 | Mali-T860 series; priority should be given to Panfrost implementations | Adreno 630; priority should be given to Freedreno implementations |
| Boot entry | Priority given to valid microSD; eMMC can be left empty in the first round | Can be booted from the card; path depends on the batch and installed bootloader | First, check if it can be unlocked, then verify fastboot, boot slot, and firmware partition |
| Rescue and Diagnosis | Independent rescue card, headphone port UART, retains eMMC for the original system | Records SPI, eMMC, and card-based bootloader; some batches require the use of the RE key | Depends on the available bootloader and recovery data. Do not rely solely on fastboot as a solution for all faults. |
| Linux Reuse Evidence | The upstream version uses a Device Tree with version 1.2, supports Mesa-listed GPUs, and includes board-level power management capabilities in Crust. | The manufacturer provided hardware and boot materials; it is necessary to test the combination of display, standby, and firmware. | The Debian community has documented the installation of Mobian images. This indicates that there are precedents for porting to other systems. However, it cannot be assumed that all peripheral devices will work. |
| Wireless and Telephone Connections | RTL8723CS, Quectel EG25-G. It is necessary to individually troubleshoot wireless configurations, baseband settings, and audio routing. | AW-CM256SM, EG25-G share the same baseband model as the standard version. The host device needs to be adapted for different scenarios. | Verify device firmware, baseband services, and operator configurations. Conduct independent tests for standby calls and two-way voice communication. |
| Photography | Rear camera: 5 MP; Front camera: 2 MP. Take a single photo after inspection. | Rear sensor: IMX258; Front sensor: OV8858. Need to verify the sensor and image processing separately. | The original camera specifications do not represent the quality of images captured with Linux. Independent verification of the capture chain is required. |
| Purchasing and Replacement | The official store indicates that the item is available for purchase. The community price for the set is $199.99. | The manufacturer announced the end of production in 2025 year, 8 month. Inventory and spare parts cannot be considered as continuous supplies. | No confirmed stable new models available; battery, screen, and repair/uncryption conditions are evaluated based on second-hand purchases. |
| Conclusion | **Selected for priority handling of startup and recovery issues** | Can be used as a reference by existing holders, but not considered part of the unified procurement model | Retained as an object for performance evaluation; no additional maintenance branch will be created |

**References:** For the standard version, please refer to [PINE Store Specifications and Inventory](https://pine64.com/product/pinephone-beta-edition-with-convergence-package/), [Motherboard Revision Chart](https://pine64.org/documentation/PinePhone/Revisions/), [Boot Priority Settings](https://pine64.org/documentation/PinePhone/Installation/Boot_priority/), and [Serial Port and Hardware Documentation](https://pine64.org/documentation/PinePhone/_full/). For the Pro model, please see [Model Overview](https://pine64.org/devices/pinephone_pro/), [Component List](https://pine64.org/documentation/PinePhone_Pro/Hardware/), [Boot Order for Different Batches](https://pine64.org/documentation/PinePhone_Pro/_full/), and [Discontinued Products Notice](https://pine64.org/2025/08/14/august_2025_short_update/). For OnePlus 6, please refer to [Official Specifications](https://www.oneplus.com/global/support/spec/oneplus-6), [Debian Installation Instructions](https://wiki.debian.org/InstallingDebianOn/OnePlus/OnePlus6), and [Mobile NixOS Board Instructions](https://mobile.nixos.org/devices/oneplus-enchilada.html).

### Why accept a lower performance ceiling?

- **Compared to the Pro model**, having 1 GB more memory is beneficial for multi-process web engines. A capacity of 128 GB is also more suitable for dual-system configurations. After production ceased, it became difficult to require subsequent contributors to purchase the same batch of components. The startup sequence for the standard version makes it easier to write consistent recovery instructions.
- **Compared to the OnePlus 6**, the latter is better suited for multitasking due to its higher memory and storage capabilities. Currently, no custom images have been created for this device. Additionally, managing device unlocking procedures, ensuring consistency between dual-canal firmware, and handling the state of older devices adds complexity to troubleshooting. If the main issue lies in runtime performance, then this approach should be re-evaluated.
- **Compared to the standard configuration**, selecting 3 GB / 32 GB of memory is recommended to provide more space for applications and system upgrades. The wired network and USB ports included in the package can be used to assist with debugging when wireless drivers are not available. However, it is important to verify the USB host mode first. A docking station cannot replace the role of a serial port.

## 3. Reference board software limits

| Subsystem | Initial Plan | Capabilities That Cannot Be Inferred from This |
| --- | --- | --- |
| Boot Chain | The A64 Boot ROM loads SPL from the card, combines U-Boot, TF-A, and the corresponding Crust firmware, then loads the arm64 kernel, device tree, and Debian 13 minimal root file system. | Does not write to eMMC in the first round; does not claim to implement secure boot or automatic rollback capabilities. |
| Device Tree and Kernel | Using [Linux upstream 1.2 DTS](https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/allwinner/sun50i-a64-pinephone-1.2.dts) as a candidate, comparing with the actual v1.2b and kernel configuration, and documenting the specific submissions along with the digest of DTB. | The product revision number does not equal the device tree file name. The presence of DTS does not mean that all drivers for the selected LTS version are enabled |
| Display information related to GPU | DRM/KMS, libinput, [Mesa Lima](https://docs.mesa3d.org/drivers/lima.html), let's first verify the path and buffer exchange for EGL / OpenGL ES 2.0. | No requirements for Vulkan, WebGPU, or GLES 3. The actual minimum requirements for Smithay, UI kits, and WPE must be tested together. |
| Wireless and Power Supply | Verify the firmware of RTL8723CS, Bluetooth board-level configuration, and the version and wake source of [Crust](https://github.com/crust-firmware/crust). | [Problems with previous Debian configurations](https://bugs.debian.org/1087326) is used solely as a regression test; there are no defects in the current version. |
| Cameras and Audio | Peripheral preview, single sheet capture, output from JPEG to SDK for persistent storage and incremental verification. Earphone, speaker, microphone are registered separately. | No promises regarding image quality, foreshadowing, or video recording. The serial port occupies the headphone jack, so wired headphones are not tested. |
| Cellular | Record [EG25-G Firmware and VoLTE Configuration](https://pine64.org/documentation/PinePhone/Modem/). Verify registration, data, SMS, voice calls, and hibernation status item by item. | The manufacturer's frequency table and preset configurations do not indicate that VoLTE is available in certain regions or operators |
| Update | First, verify the A/B transaction in the emulator. On the actual device, the available space is used to allocate two slots for recovery, along with data and temporary storage for upgrades. | The nominal 32 GB is not a assignable capacity. There is no evidence of recoverable trial starts, and data rollback occurs before enabling the actual device OTA. |

For references to candidate startup components, please refer to the [U-Boot Allwinner documentation](https://docs.u-boot.org/en/latest/board/allwinner/sunxi.html). The firmware list is organized by function: boot, wireless, Bluetooth, and baseband. Each entry includes information on the source, version, digest, whether it is pre-installed, and guidelines for redistribution. The factory-set baseband version is kept as a reference point. Files without confirmed permissions must not be included in public images. Distribution is suspended when necessary files cannot be legally obtained, or when there are no available paths for maintenance and updates.

### Impact on the performance baseline

3 GB is the claimed capacity of the testing device used in this iteration. However, this is not the minimum requirement for all applications. After allocating space for the kernel, graphics buffer, and services, there is not enough memory left to be evenly distributed among the five applications. Please refer to the [Validation plan](validation.md) to determine the actual available memory on the system, the number of application processes (PSS), swap configuration, memory pressure, number of reallocations, and recovery timeouts. Compare the results using 1, 3, and 5 instances each. In the latter two cases, reallocation is allowed according to the policy, but it is necessary to distinguish between frozen recovery and cold start scenarios.

Maintained the original startup settings, 800 MiB of free memory, and a target of 60 Hz. However, actual performance did not meet the standards, so deviations were recorded. The original 4 GiB configuration was only used to simulate emulator functions and assess memory pressure. I/O results for microSD and eMMC were recorded separately. If software rendering is the only option, further troubleshooting can be carried out, but results cannot meet GPU acceptance standards.

## 4. Essential purchases and recovery preparation

| Quantity | Item | Purpose |
| --- | --- | --- |
| 1 | PPHONE-BE2 Kit | Check motherboard, storage, detachable battery, cables, and expansion dock |
| 1 | [PINE64 Compatible Serial Debugging Cable](https://pine64.com/product/pinebook-pinephone-pinetab-serial-console/) | Does not rely on display or network functions to start the logger. Official price in the community: $6.99 |
| 2 | Recommended: 32 GB or larger microSD cards | Keep one card for the verified rescue system, and use another card to write the development image repeatedly. Use physical labels to distinguish between them. |
| Each 1 | Card reader, development host, compatible power and data cables | Verify images, save serial port records, and restore data. |
| Phase | Power consumption measurement devices, test SIM cards, second communication device | Special tests for power consumption and communication, records are taken under operator conditions |

The total price for the mobile phone and serial cable is **$206.98**. This price does not include any additional equipment, shipping costs, or taxes. The store indicates that mobile phones with batteries must be delivered separately from other items. Inventory levels, availability at destinations, and final prices must be confirmed during the ordering process. No purchase was made for this item. Even the standard version carries a risk of supply disruption; the production plans announced by the manufacturer in their announcements are not guaranteed to result in available products.

## 5. Delivery inspection and exit criteria

| Order | Verification Action | Conditions for Allowance |
| --- | --- | --- |
| H0 Identity vs. Original Factory Settings | Verified silk printing, memory, storage, privacy settings, battery status, and factory system configuration. Recorded original compatible peripherals. | Identity matches; saved original startup and peripheral baseline settings. No abnormalities found in charging, temperature control, or battery performance. |
| H1 Independent Recovery | First, verify the rescue card and serial port. Then test the development card. After removing the card during shutdown, restore the original eMMC drive to simulate a situation where the development system prevents access to the user space. | All three attempts succeeded in booting from the rescue card and returning to the original system. No data was written to the internal storage. A standard USB boot disk cannot replace the rescue card. |
| H2 Display and Interaction | Record logs for cold start ten times on the development board, including kernel, device tree, renderer, touch, rotation, and input related information | Desktop operability; ability to close unresponsive windows; confirmation of hardware rendering paths |
| H3 Application Loop | Offline installation notes, input Chinese characters, test settings for photo rejection and permission, saving, process reclamation, and reopening | Confirmed that the text and attachments are consistent; old handles are no longer valid. Application failures do not block the desktop. |
| H4 Power Supply and Wireless | Repeating 30 rounds of sleep wake-up cycles. Measures power consumption in flight mode, Wi-Fi mode, and cellular mode for 8 hours each | Records failures, abnormal wakes-ups, temperature levels, average power consumption, and measurement errors compared to original manufacturer's specifications |
| H5 Communication and Upgrade | Tests call handling, answering, bidirectional audio communication, and VoLTE capabilities with different operators. Updates will be made after verifying the rescue path. | Only declares corresponding capabilities for approved hardware, firmware, and operator combinations. User data can be restored. |

The [Battery Instructions](https://pine64.org/documentation/PinePhone/Battery/) indicate that the baseband and wireless modules may not function if the battery is missing or depleted. When encountering a wireless device failure, first check the power supply and privacy settings, then determine any driver-related issues. Power consumption tests must take into account the serial port, USB connections, and external power supply status. Do not simply assume that the charger's input power is equivalent to the battery's discharge power.

**Re-evaluation criteria.** If the board cannot be repaired with the same hardware, reliable recovery is not possible, or there are unresolved issues with power supply and temperature control, the development should be halted. If it is confirmed through testing that the graphics stack relies on capabilities that the GPU does not have, or if memory reclamation occurs repeatedly even after reasonable optimization in individual instances, then OnePlus 6 or newly available devices should be evaluated again, along with relevant logs. Until re-evaluation is successful, QEMU development will continue, but no new models will be automatically added to the list of supported devices. If operators or cameras fail to meet the requirements, the functional gaps should be listed separately, and corresponding announcements should be made.
