# Velox OS 0.7 · Native PinePhone boot and recovery

[中文](../plan-0.7.md) · [0.6 closeout](06-final.md) · [Hardware criteria H0–H5](hardware.md)

**[M0 passed offline](07-m0.md). M1 covers the boot chain and an independent rescue card.** The sole target is the PinePhone Beta Edition with Convergence Package (PPHONE-BE2, v1.2b, 3 GB / 32 GB). OnePlus 12 stays on the Android L2 relay. Keep QEMU for regression tests and limit 0.6 changes to blocking fixes.

## 0.7 acceptance sequence

| Stage | Deliverable and acceptance criteria |
| --- | --- |
| M0 RAM probe | Pin the kernel, device tree and serial settings. Reproduce the archive and test success and rejection paths. Hardware pending. |
| M1 Boot and rescue | Pin SPL, TF-A and U-Boot sources, configurations and hashes. Identify firmware dependencies and environment storage. Check partition boundaries, boot order and rescue contents offline. Record the H0 factory baseline. Observe independent rescue over serial, simulate a failed development system and return to stock after powering off and removing the card. Pass three consecutive H1 cycles. |
| M2 Physical RAM boot | Use a separate development card. Save complete serial logs and component hashes. Confirm PID 1, no enumerated MMC devices, the expected marker, physical power-off and return to stock. |
| M3 External root | Generate a separate tree enabling only microSD among the MMC hosts. Keep eMMC disabled. Mount a read-only root and separate writable layer by PARTUUID. Remove the board dependency on /dev/vda. Stop mounting on missing, mismatched or damaged media. Verify rescue and data readback. |
| M4 First desktop frame | Cold boot from the development card to the Velox desktop. Save serial and frame evidence. Test basic input, opening and closing windows, reboot and rescue. Record the renderer and failure count. |

From M1 onward track offline builds and physical tests separately. Leave hardware results pending until observed. Stop on board mismatch, failed recovery, power or thermal issues. Keep internal storage unwritten in 0.7. Audit bootloader I/O separately from Linux device tree restrictions.

## Later targets

- **0.8** Complete ten H2 cold boots and verify display, touch, rotation, GPU acceleration, Wi-Fi and audio.
- **0.9** Complete camera and H3 application tests. Measure suspend, wake and standby under H4. Test mobile data, SMS, incoming calls, two-way audio and VoLTE per carrier.
- **1.0** Verify installation, interrupted updates, rollback, user data recovery and daily use on supported configurations. Complete H5, independent testing and signing review before distributing flashable images.

Advance on measured results. The 0.6 software TPM experiments leave trusted storage on the phone unverified.
