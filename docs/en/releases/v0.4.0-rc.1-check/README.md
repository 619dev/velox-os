# 0.4.0-rc.1 public asset verification

[中文](../../../releases/v0.4.0-rc.1-check/README.md) · [Documentation](../../README.md)

**Conclusion: Partial success.** Normal startup, offline SDK, signed application installation, and device diagnostics can all be replicated using the public attachment. The HAL contract test failed due to two missing Rust source files; only after those files were added from the same label did the test pass. There are also cross-package links in the evidence package. It is recommended to keep this pre-release record, and to add the missing files and retest them in the next candidate version.

[GitHub Pre-release Version](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.1) · [Public Documentation](../v0.4.0-rc.1.md) · [Original M7 Record](../../04-m7.md) · [Offline guide](../../04-m7-offline.md)

## Sources and isolation

Download all 8 attachments using the `gh release download v0.4.0-rc.1 -R 619dev/velox-os -D assets` parameter from GitHub Releases. Additionally, refer to the [SHA-256 list](../../../releases/v0.4.0-rc.1.sha256) for more details. The labels correspond to the `a8597456fea9b2065c54a344dc842cc7188f2c10df5a3ab74097eb5022ee8eed` submissions. The downloaded files match exactly with the listed files bit by bit; all checks have passed. Furthermore, comparing with the byte count and digest provided by GitHub API shows that everything matches [8/8 times](../../../releases/v0.4.0-rc.1-check/assets.csv).

Use the new download, extraction, and build directories. Do not reuse the system disk, sample packages, test identities, or compilation results from the release workspace. Prepare the Linux ARM64 builder and UV cache according to the manual instructions. Pnpm uses the store included with the SDK. The emulator does not mount the repository source code. The testing and application diagnostic containers are network-enabled, while the mobile device diagnostic container only maps the host’s loopback port 6425. QEMU has no network interface throughout the process. The macOS build tools have offline options enabled, and the host retains its network connection. This is a local delivery with no external independent signatures.

## Standalone boot and persistence

After unzipping the REVIEW directory, prepare the system.tar.gz and single-line system.sha256 using the REVIEW.md. Then, directly run the `bash tools/04-m7/cycles`. Utilize the start, QEMU 10.0.13, virt-9.2, TCG, 2 cores and 3072 MiB memory within the package. The GTK runs within the Xvfb, and the QMP sends back carriage return, four Tab, carriage return, and a normal shutdown request. All windows are 640×505 in size, with no adjustments made to their dimensions.

| Launch Sequence | Acceptance Criteria | Number of Passes | Median Time to Reach Set Objectives |
| --- | --- | ---: | ---: |
| 1–15 | Default GTK, new disk each time | 15/15 | 47.01 seconds |
| 16–30 | No window, new disk each time | 15/15 | 40.60 seconds |
| 31–41 | Initialized once; restarted ten times on the same disk | 11/11 | 39.81 seconds |

The time in [Per-run data](../../../releases/v0.4.0-rc.1-check/cycles.csv) is the serial port timestamp, which includes effects of concurrent testing. The order of screen locking, desktop, settings, power down, and each e2fsck round was checked. The first 30 volumes have unique identifiers, and the last 11 volumes used the 31st volume. The host updated the test markers after shutdown, and these were read back before the next startup and after shutdown. Results were consistent on 10/10 occasions. In 41 attempts, both device services were started and stopped once each. No unexpected restarts, layout timeouts, or file system errors were observed.

## SDK and signed installation

Unpacked the SDK from review/out/04m7/check-kit.local. All 2959 digests passed. Used macOS ARM64, Node 26.15.0, pnpm 10.28.2, uv 0.11.6, and Python 3.13.13. Performed frozen installation according to the offline instructions. React and Vue templates were initialized and built using VAPP init. Ran bash motion to generate 3 VAPPs using two temporary Ed25519 identities, and verified the signatures for each of them. The signature outputs matched those of the actual imported media in all three cases.

Unzip the diagnostic.tar.gz file in the review/out/04m7 directory, and verify the integrity of the kernel, initrd, and root partition. Run `bash tools/04-m7/lab devices` according to the manual instructions. Only generate a one-time diagnostic copy and register the public key. After installing and starting React v1, the device is reported as NOT_DECLARED. Upgrade to v2 with the same signature, and the process involves rejection, permission granting, revocation, and subscription cancellation. Another signature indicates successful installation, authorization, subscription, and cancellation for Vue v1. After returning to React, test freezing recovery, pressure release, reopening, screen locking, and removal of two applications. HAL UI PASS, normal shutdown, and data disk checks all PASS successfully. [Three verification digests and interaction events](../../../releases/v0.4.0-rc.1-check/apps.txt)

The following screenshots come from controlled diagnostic sources. Countings for actual devices are calculated separately.

<img src="../../../releases/v0.4.0-rc.1-check/react.png" width="260" alt="React diagnostic panel"> <img src="../../../releases/v0.4.0-rc.1-check/vue.png" width="260" alt="Vue diagnostic panel">

## Missing contracts and materials

1. **IPC and SDK contracts passed.** In tools/04-m1 from contracts.tar.gz, run `python3 generate.py`. The protocol, generated Rust and TypeScript files and 55 vector rows matched the release digests. The Rust types compiled and TypeScript strict checks passed. sdk/core.ts and sdk/contracts.ts matched the developer kit byte for byte. This verifies vector generation. The M1 benchmarks were not repeated.
2. **The HAL test could not compile from the contract kit alone.** tools/04-m3/contract.rs references services/devices/src/hal.rs and linux.rs, both absent from the kit. The [original error](../../../releases/v0.4.0-rc.1-check/hal-failure.txt) reproduced on a clean Linux ARM64 builder. A separate copy used both verified files from the same GitHub tag and Rust 1.85.1 with diagnostic enabled. The [supplemented run](../../../releases/v0.4.0-rc.1-check/hal-supplement.txt) passed 40 battery inputs, 36 orientations, 9 exceptional cases and 30 disconnect cycles each for Linux and Controlled. Linux used isolated directories to simulate sysfs without accessing physical sensors.
3. **The acceptance records are complete, but the offline relative links are incomplete.** In the evidence.tar.gz file, 115 files have identical tags byte by byte. After decompression, the [53 links](../../../releases/v0.4.0-rc.1-check/evidence-links.txt) reference points to 47 paths outside the package, mainly involving source code, historical documents, and test scripts. All these targets share the same tag. It is recommended that in future deliveries, a snapshot of the source code for each tag be downloaded in advance, allowing documents to be opened using the original paths within the snapshot.

### Checking the supplemental HAL sources

Place contracts.tar.gz in the independent empty directory, and also place the source code files from the same tag in that directory. Set the absolute path of the latter directory to TAG_SOURCE. These steps only apply to Linux ARM64 containers that are accessible and writable in the /run directory. For details on the builder identifier, see [builder.id](../../../../tools/04-m0/builder.id).

```bash
set -eu
tar xzf contracts.tar.gz
mkdir -p services/devices/src
cp "$TAG_SOURCE/services/devices/src/hal.rs" "$TAG_SOURCE/services/devices/src/linux.rs" services/devices/src/
rustc --edition 2021 --cfg 'feature="diagnostic"' tools/04-m3/contract.rs
./contract
```

It is recommended that in the next version, both source codes and compilation commands be delivered along with the contract package. They should be executed within containers that do not have a repository mounted, and then packaged for release.

## Diagnostic forwarding and OnePlus 12

This time, the unlocked OnePlus 12 PJD110 was used under separate licensing agreements, with the original factory system remaining intact. The temporary foreground collector was compiled using the APK build script from the verification package. The diagnostic image for download was accessed via USB, ADB reverse connection, host loopback, and virtio serial port. The receiver is a React application signed by the tool kit. Tests covered the battery and acceleration APIs; no verification was performed for direct access through the manufacturer's HAL or native phone startup mechanisms.

**Simulated exception succeeded.** During the first scheduling, I launched negative.py before the target became ready. The script encountered an IndexError due to an incomplete list of temporary keys. Retries were not recorded, so this batch was discarded. A new copy was created, and the process was rerun according to REVIEW.md. No readings were available after refusal, but readings were available after acceptance. Replay of refusal attempts, timeouts, connection closures, and re-pairing all succeeded. [Exception details](../../../releases/v0.4.0-rc.1-check/negative.txt) · [Shutdown and log digest](../../../releases/v0.4.0-rc.1-check/guest.txt)

### Live test data

| Pair | Duration (seconds) | Measured Hz | Applications Receiving/Sending | Delivery Rate | Maximum Delay Between Source and Application | Battery Performance Comparison |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 600.3216 | 24.9999 | 14999 / 15009 | 99.933% | 50 / 445 ms | 37 |
| 3 | 600.1174 | 25.0001 | 15004 / 15004 | 100% | 50 / 50 ms | 37 |
| 4 | 600.8419 | 24.9999 | 15022 / 15022 | 100% | 50 / 50 ms | 38 |

The total number of valid frames for the three rounds is 45,025 to 45,035 frames, with a delivery rate of 99.978%. There was a difference of 10 frames in the first round; the cause remains unknown. In all three rounds, the achievement reached 99% of the threshold. Each of the six directions was allowed to rest for at least 10 seconds; both the main axis and the mold length passed the required standards. The maximum deviation in power consumption during the 112 tests was 0 percentage points, indicating consistent power supply conditions. The data comes from rechecks after downloading the files; it cannot be combined with the original M7 batch.

| Event | Number of Times Valid | Maximum Expiration Time | Time Elapsed from Recovering Conditions to Requiring Authorization Again |
| --- | ---: | ---: | ---: |
| Collector exits | 5 | 0.241 seconds | 2.535 seconds |
| Revoke Authorization | 5 | 0.296 seconds | 2.477 seconds |
| Lock screen | 5 | 0.333 seconds | 2.414 seconds |
| USB disconnected | 5 | 0.313 seconds | 6.649 seconds |

[Summary of Records](../../../releases/v0.4.0-rc.1-check/summary.jsonl) · [Guest events](../../../releases/v0.4.0-rc.1-check/events.txt) · [Item-by-item Data Review](../../../releases/v0.4.0-rc.1-check/phone.txt) · [File System Inspection After Shutdown](../../../releases/v0.4.0-rc.1-check/phone-fsck.txt)

### Interruptions and verification limits

- **The USB command failed on the first attempt.** Sessions 55, 57, 59, 61, and 63 had actual disconnection events. In session 57, a residual frame was received during disconnection. Sessions 56, 58, 60, 62, and 64 were interrupted before the first frame could be displayed. The script still requires a recovery attempt after the fifth successful reconnection, but 10 attempts have been exhausted, resulting in an error message `too many interrupted starts`. The connection is maintained, and the `python3 tools/04-m5/relay.py m7lab usb 65 0` is executed using unexhausted numbers. A new authorization and reading were observed after the recovery attempt. There was no increase or duplication in the number of disconnections. It is recommended to separate the maximum number of retry attempts from the reconnection cycle and specify the method for continuing the test in the manual.
- **The original phone-check failed.** After the second round, the host-controlled session was interrupted. The running QEMU and the two rounds of recordings that have been completed are still intact. After unlocking the phone, the third round is continued. At the end, the guest’s serial port records indicate that it shut down properly. Data disks have been exported, but the file m7lab/batch.log lacks the required "PASS" at the end, making it impossible to determine the exit code of the original host process. No changes were made to the original logs, and no success flags were added.
- **Individual verification passed.** The exported data.raw was re-processed using `e2fsck -fn` in a isolated container, with a exit code of 0. According to the startup script rules, no restarts, kernel crashes, layout timeouts, memory exhaustion, or file system errors were observed. Only in individual data reviews were missing m7lab host end markers skipped; all measurements for m7negative end checks and the original version were retained. The results indicate that both valid samples and fault recovery meet the threshold requirements. Therefore, the original command cannot be considered to have passed based on these results.
- The collector has been uninstalled. No remnants were found in the package path, processes, or TCP:26425 reverse forwarding settings. The temporary pairing key and APK testing key have been deleted. Only the masking records and screenshots of the diagnostic application should be submitted; experimental disks, original continuous sensor streams, or private keys should not be submitted.

## Recommended follow-up checks

Priority was given to fixing the issues with missing components in the contract package, and updating the dependency list in the offline documentation. The process was repeated by unpacking the release attachment, while maintaining host control over the session. The test tools were executed again to ensure that both the USB final detection and the original summary command completed successfully. The current results do not support formal freezing; no changes were made to the candidate tags or release attachments.
