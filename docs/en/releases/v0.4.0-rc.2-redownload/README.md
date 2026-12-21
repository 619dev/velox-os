# 0.4.0-rc.2 download verification

[中文](../../../releases/v0.4.0-rc.2-redownload/README.md) · [Documentation](../../README.md)

**Local offline testing and QEMU ARM64 delivery have passed the verification process.** All attachments were downloaded from the new directory on [GitHub Pre-release](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2). This is counted separately from the [pre-release acceptance process](../v0.4.0-rc.2-check/README.md). No mobile devices were connected, and no external signatures were obtained.

## Reproduction requirements

1. Download using `gh release download v0.4.0-rc.2 -R 619dev/velox-os`. Verify the 8 file names, sizes, SHA-256 checksums, and release notes returned by GitHub. SHA-256SUMS matches byte by byte with the [tag list](../../../releases/v0.4.0-rc.2.sha256). Verify the remaining 7 items based on the list. [Attachment results](../../../releases/v0.4.0-rc.2-redownload/assets.txt)
2. Unzip the archive according to the [Offline guide](../../04-m7-offline.md) and the [REVIEW.md](../../tools/04-m7/REVIEW.md) included in the package. Reuse the ARM64 Mac Docker builder and UV cache. Use a new virtual environment, temporary signed identities, and data disks. Keep the host connected, and use offline parameters for building. Ban network access for contract, system, and application testing containers. Forwarding tests should only use local loopback ports. The guest has no network card, and the repository source code is not mounted during startup.
3. Linux ARM64, QEMU 10.0.13. Normal packages are executed in cycles, while diagnostic copies are executed on lab devices. The simulation forward process involves running m7negative and m7lab in sequence, using negative.py and smoke.py respectively. Only simulation links are checked; no physical device measurements taken by phone-check are used as replacements.

## Three issues in rc.1

| Item | Measured Results and Boundaries |
| --- | --- |
| [HAL contracts](../../../releases/v0.4.0-rc.2-redownload/hal.txt) | Run check-contracts with the standalone kit mounted read-only. Protocol checks and Rust compilation passed without supplemental sources. The kit passed 40 battery, 36 orientation and 9 exception cases, plus 30 disconnect and recovery cycles each on Linux and controlled backends. |
| [Offline references](../../../releases/v0.4.0-rc.2-redownload/links.txt) | Unzip the files evidence and check-links.py. The script checked 69 documents for local references at 798 locations. There were 0 missing references. Additionally, 53 missing references were found in rc.1; all 47 targets were present. The check only covers file paths; web pages and internal anchors were not considered. |
| [Interruption Recovery](../../../releases/v0.4.0-rc.2-redownload/recovery.txt) | Both batches terminated the host lab wait once each (143), and then docker inspect all returned to true. Simulated rejection, permission, replay, silent timeout, disconnection, and re-pairing were attempted. After the second batch of simulations ended, Revoked appeared in the serial port. After re-performing wait, they all returned to 0. The system was shut down properly. Checks were conducted on batch.log, the serial port, control logs, and data disk summaries. All values were consistent with 8/8. |

The result was removed in one go, and the exit status was non-zero. After restoration, host.log was modified. phone-check returned a non-zero exit status, and it was determined that the digest did not match. The PASS in [Denied Record](../../../releases/v0.4.0-rc.2-redownload/reject.txt) only indicates batch exit status; it cannot serve as proof of integrity alone. The [Three-Item Retry Test](../../../releases/v0.4.0-rc.2-redownload/retry.txt) was successful. The recovery scope includes the waiting side of the container during continued operation. If the container is lost or there is no complete result, rerunning is required. USB device insertion and removal are not included in this round of testing.

## System and apps

- [All 41 boots](../../../releases/v0.4.0-rc.2-redownload/cycles.csv) reached the lock screen, unlocked, opened Settings, shut down and passed filesystem checks. The 15 default GTK windows measured 640×505. Another 15 cold boots ran headless. Round 31 initialized a new volume. The next 10 restarts read changing markers on that disk. Checks covered 31 volume identities, startup and shutdown of both device services and each serial log digest. No layout timeouts or unexpected restarts occurred.
- [SDK and Applications](../../../releases/v0.4.0-rc.2-redownload/apps.txt) utilize Node 26.15.0, Python 3.13.13, and the pnpm package. All 2,959 components within the SDK have passed verification. The motion application has been successfully verified according to the manual instructions. Three VAPPs were tested: the initial version of React, the upgraded version with the same signature, and another version called Vue. The import digests are consistent across all tests. Installation, upgrading, authorization, subscription cancellation, restoration, uninstallation, and normal shutdown all succeeded. Both frameworks reported Diagnostic and Cancelled errors during the process. Ultimately, the HAL UI was deemed PASSable.

No instances of the three aforementioned issues were encountered during testing. The original candidate version remains unchanged; no changes will be made to the published attachment, and the status remains frozen.
