# 0.4.0-rc.2 delivery checks

[中文](../../../releases/v0.4.0-rc.2-check/README.md) · [Documentation](../../README.md)

[List of Issues rc.1](../v0.4.0-rc.1-check/README.md) · [Offline guide](../../04-m7-offline.md) · [Instructions](../../tools/04-m7/REVIEW.md)

**The local candidate version has passed further verification.** This feature is applicable to QEMU ARM64 and Android public API forwarding experiments. The stable version has not yet been officially finalized or released.

## Verification scope

For the delivery issues related to rc.1, tests were conducted in a standalone directory. Compared with the [rc.1 digest](../../../releases/v0.4.0-rc.1.sha256), the regular packages, diagnostic images, and SDK remain unchanged. The system and SDK use archives downloaded from GitHub earlier. The new contracts and verification tools are decompressed from the packaged files. A new disk, new signature identity, and pre-heated build tools along with UV cache were used. No repositories were mounted during the startup process. The build tools were set to offline mode, and the host retained its network connection. This is a local acceptance test; no external independent signatures were obtained.

## HAL and IPC

Unzip contracts.tar.gz in an empty directory and run `bash tools/04-m7/check-contracts`. Use the pre-configured Linux ARM64 Docker builder; the container is network-enabled, and the only mount is a read-only contract package. Verify the IPC output, compile Rust types, and configure the contract program using diagnostic settings. 40 groups of batteries, 36 groups of poses, 9 groups of exceptions—30 rounds of disconnection tests with a Linux folder simulation device and a controlled backend. No need to retrieve hal.rs or linux.rs from the label anymore. [Results](../../../releases/v0.4.0-rc.2-check/hal.txt)

The core.ts, contracts.ts of the contract package are identical to the corresponding files in the SDK, bit by bit. The offline installed TypeScript compiler is used to strictly verify these two files and IPC types.ts.

## Apps and diagnostics

Within the developer package, 2959 digests have been approved. Utilizing macOS ARM64, Node 26.15.0, pnpm 10.28.2, and Python 3.13.13, frozen dependency installation was performed according to the manual instructions. The init and build phases for React and Vue templates are complete. The motion component uses two sets of temporary signatures; all 3 VAPP instances have completed host signature verification. The public keys were registered by lab devices in a one-time image copy, and the digest of the actual imported sample package was verified. The initial request for React failed due to undeclared capabilities. Signatures were upgraded, and subsequent verifications resulted in failures, approvals, revocations, and subscriptions were canceled. The installation, subscriptions, and cancellations for Vue were successful. After switching back to React, verification of frozen state recovery, stress recovery, re-launching, screen locking, uninstallation, and shutdown were performed. [Verification and Interaction](../../../releases/v0.4.0-rc.2-check/apps.txt)

Simulated rejection of forwarding, authorization requests, replay attacks, timeouts, connection termination, and re-pairing operations have been tested. The check program waits for the system to become ready before reading the one-time key.[Simulation Results](../../../releases/v0.4.0-rc.2-check/negative-test.txt)

## Resuming after interruption

- The mobile phone experiment is run on independent containers. During testing, the host’s lab wait process is terminated to ensure that the container continues to run. Logs are written directly by the container to the mounted directory. After the startup script ends, result records are generated. During inspection, it is required that the result be zero, there to be successful instances in the batch, and there to be shutdown events. Each item is checked, including the batch logs, serial ports of the guest, control logs, and SHA-256 hashes of data on the disk after shutdown.
- Replaying frames 56, 58, 60, 62, and 64 of rc.1 resulted in successful connection with frame 65. Simulated two-step process failed six times in a row; reexecuting the original command will continue from the next step. Progress is not advanced if no valid connection events occur. The above are three single-test results; [Records](../../../releases/v0.4.0-rc.2-check/usb-retry-test.txt) are provided separately from the device measurements.
- Restored host control endpoint that is suitable for maintaining containers running. If a container or Docker stops without a complete record of the failure, another batch must be initiated. After measuring interruptions over a period of ten minutes, a full cycle must be rerun; fragments cannot be concatenated together.

## Standalone boot and persistent disk

The regular package only mounts the directories containing the archiving and verification tools; the source code is not mounted. During the cold start test, the rc.1 regular package with verified configurations, along with the cycles and cycle.py from the original verification package, were used. Both packages are identical to the rc.2 toolkit, bit by bit. The system runs on Linux ARM64, QEMU 10.0.13, virt-9.2, TCG, dual-core architecture, with a storage capacity of 3072 MiB. No network card is used. GTK is running in Xvfb; no window resizing commands are sent.

| Round | Test | Results |
| --- | --- | --- |
| 1–15 | Default GTK windows, used for new disks each time | 15/15, both with dimensions of 640×505 |
| 16–30 | No windows, new disk each time | 15/15 |
| 31–41 | Created the 31th volume. The disk continues to operate as normal. | Initialization successful, 10/10 readback completed. |

[Run logs](../../../releases/v0.4.0-rc.2-check/cycles.csv) of volume identity, screen locking, desktop state, entry into settings, and normal shutdown time. After each shutdown, a read-only file system check is performed. Tags that change over each round are written to the persistent disk using debugfs, and these tags are compared before the next startup and after shutdown. Both device services are started and stopped once; no unexpected restarts, layout timeouts, or loss of volume identity were reported. [Archiving checks](../../../releases/v0.4.0-rc.2-check/archives.txt) record comparisons of contract packages and re-test tools against individual files, as well as internal digests of SDKs, regular packages, and diagnostic images.

## Diagnostic result integrity

[Simulated batch digest](../../../releases/v0.4.0-rc.2-check/negative-receipt.txt) comes from the records before the container successfully exits. Removing the exit records from the one-time copy results in a failure when using lab wait. After restoring the exit records, an additional line of control log is added, but phone-check still fails at this file’s digest verification step. The four digests from the original batch remain valid.

After terminating the waiting process, the simulation link continues to run. Calling lab wait results in a successful exit status. The results are consistent with the four digests of the simulation link ([Link to Simulation Link Digest](../../../releases/v0.4.0-rc.2-check/synthetic-receipt.txt)). This instance is not connected to a mobile device, so it cannot be determined whether the real-time forwarding was successful.

## Offline evidence archive

After independent decompression, run `python3 tools/04-m7/check-links.py` in the root directory of the evidence file. This will overwrite the links to the Markdown files and the references to the HTML images. Additionally, analyze each of the [rc.1 missing list](../../../releases/v0.4.0-rc.1-check/evidence-links.txt) and 53/53 references individually. All 47 targets corresponding to these references have been included. The web page and download link still require an internet connection to access.

## OnePlus 12 live verification

With owner consent, a temporary foreground collector on the stock PJD110 sent battery and three-axis data over USB debugging, host loopback forwarding and a virtio serial port to the QEMU ARM64 diagnostic guest. The signed React app came from the test kit. This verified public API forwarding alone. No flashing took place. Native phone boot and direct vendor HAL compatibility remain unverified.

| Host Pairing Number | Duration (seconds) | Actual Hz | Application Delivery/Sent | Power Consumption |
| --- | ---: | ---: | ---: | ---: |
| 3 | 600.9186 | 25.0001 | 15,024 / 15,024 | 38 |
| 4 | 600.1657 | 24.9998 | 15,005 / 15,005 | 38 |
| 5 | 600.4415 | 24.9999 | 15,012 / 15,012 | 38 |

During the valid period, a total of 45,041 / 45,041 frames were collected. Both the source-side and application-side sampling intervals were set to 50 ms. All 18 items, including those involving three-wheeled and six-sided configurations, met the requirements for direction, duration, and modulus length. The maximum deviation in power consumption during 114 measurements was 0 percentage points. The power supply state remained consistent throughout, and the devices were continuously powered during the measurement period.

**Attempts not counted.** Host number 1 was a short-term probe. Host number 2 interrupted after sending 5 frames at the source end, but the application did not receive the first frame. The cause remains unknown. This section is retained in the summary; a new number is used for restarting the timer, and no data is concatenated. The `incomplete 3` in the inspection results represents the sequence number of the interrupted pairing. The sequence numbers include the synthesized probes, and are counted separately from the host numbers.

| Event | Completion Count | Maximum Expiration Time (seconds) | Time Elapsed from Recovery to Next Authorization Request (seconds) |
| --- | ---: | ---: | ---: |
| Collector exits | 5 | 0.225 | 2.504 |
| Revoke Authorization | 5 | 0.292 | 2.447 |
| Lock screen | 5 | 0.261 | 2.464 |
| USB Cable Unplugged | 5 | 0.291 | 6.688 |

Each group completed 5 valid operations and 1 recovery probe. All four progress records show 6. The valid USB numbers are 55–59, and the last recovery probe was performed on number 60. This live testing did not require manual re-execution of USB probes. The irreversibility of commands that have been executed is ensured by single-testing. After closing the experiment, it was confirmed that there were no remnants of collector packets, processes, TCP:26425 forwarding, or diagnostic container ports. The pairing keys for this experiment have been cleared.

**End-to-end verification.** Running `bash tools/04-m7/phone-check` from the extracted review directory returned 0. Both simulated and physical runs passed checks for exit records, clean shutdown, four digests each and measurement assertions. All final checks ran. The submission contains redacted data and log digests only. Raw serial logs, test disks, continuous sensor streams and signing keys remain excluded.

[Test results](../../../releases/v0.4.0-rc.2-check/summary.jsonl) · [Event timeline](../../../releases/v0.4.0-rc.2-check/events.txt) · [Exception details](../../../releases/v0.4.0-rc.2-check/negative.txt) · [Results](../../../releases/v0.4.0-rc.2-check/phone.txt) · [Summary of Real Device Batches](../../../releases/v0.4.0-rc.2-check/phone-receipt.txt) · [Tool output](../../../releases/v0.4.0-rc.2-check/phone-check.txt)

Formal freezing still requires external independent verification, review of permissions and key management, as well as approval from the release team.
