# Validation and measurement plan

[中文](../validation.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [System architecture](architecture.md) · [Technology choices](technology.md) · [Development guidelines](development.md)

[M0 environment](m0.md) passed preflight. [M1 minimal boot](m1.md) passed B0–B2, [M2 session services](m2.md) passed B3, [M3 graphical desktop](m3.md) passed B4 and [M4 standalone apps](m4.md) passed B5–B6. [M5 fault recovery](m5.md) completed three rounds of 01-B1–01-B4. [M6 delivery](m6-verification.md) completed 01-A–01-E in QEMU. The following physical device metrics remain engineering goals. Measurements from the reference phone are still pending.

## 1. Moving from design to development

| Design Deliverables | Current Status | Next Steps |
| --- | --- | --- |
| Platform and Process Boundaries | Existing drafts | Review of lock screen, authorization, process failures, and data ownership |
| Construction and Emulator | Passed M0–M6 | Retained 0.1 freeze list and retesting records |
| Refer to mobile phone | [PinePhone Beta 3 GB selected](hardware.md), awaiting inspection and acceptance | Complete H0 to H5 in sequence. Record changes, start recovery processes, handle peripherals, and analyze power consumption and communication results. |
| Application Specifications | Existing [SDK](sdk.md) and [VAPP](vapp.md) drafts available | Interaction processes reviewed according to [UI guidelines](ui.md); signature tests and independent implementations need further verification |
| Performance and Accuracy | Existing Test Designs | Prepare Fixed Samples, Timing Points, and Evidence Archiving Locations |

[0.2 Development Plan](plan-0.2.md) details the operations, sample sizes, and release conditions for periods 02-A to 02-F. [02-00 Baseline](02-m0.md) and [02-01 Touch and Rotation](02-m1.md) cover the emulator aspects. [0.2 M7](02-m7.md) has successfully completed real-time touch acceptance tests using ADB on OnePlus 12.

[0.3 Development Plan](plan-0.3.md) details the phase dependencies, sample sizes, fault injection locations, and delivery conditions from 03-A to 03-F.

The emulator’s operation can proceed concurrently with the acceptance testing of the reference device. The actual support scope is announced based on empirical results. [0.1 Development Plan](plan-0.1.md) details the startup parameters, test cases, and delivery standards. The shortest delivery path involves serial communication, mounting the root file system, starting services, displaying the first frame of the desktop interface, opening the test window, and verifying shutdown and recovery conditions. This path does not rely on the browser engine for now.

## 2. Acceptance scenarios

| Number | Environment and Operations | Observable Pass Conditions |
| --- | --- | --- |
| 01-A | QEMU arm64 was cold-started continuously for 10 times using a clean image. Network connection was lost. | Every time you enter the Rust desktop, windows can be opened or closed. The serial port has critical services that require restarting. |
| 01-B | Terminates the ordinary window, Shell, and compositor in order | The ordinary window does not collapse the desktop; the Shell loses connection without any input penetration; the compositor returns to its default locked state after recovery |
| 02-A | Rotating the screen on touchscreen devices, entering Chinese characters, and switching applications | Correct touch coordinates, focus, candidate windows, and selection areas; no duplicate submissions or accidental touches occurred |
| 02-B | Triggers a return when the main thread of the application becomes stuck; locks the screen afterward. | System gestures are still available, but the application cannot receive input or access protected content during the screen locking process. |
| 02-C | Using gestures, three-key combinations, the keyboard, and pointers to navigate the interface | All four paths allow for independent execution of application operations and restoration of focus |
| 02-D | Continuous switching, freezing, memory pressure recovery, and cold reconstruction | No duplicate focus points, unauthorized operations, missed kills, or data loss due to confirmed saves |
| 02-E | Two clean offline reconstructions, with the specified packages undergoing ten consecutive cold starts. | Both standalone packages run successfully. Ten rounds show no unexpected restarts and all differences are explained. |
| 02-F | Interface adaptation, accessibility, and latency measurement | Layout and alternative operations have been approved. Performance statistics are presented by environment. Any failures will be recorded. |
| 03-A | Save the installation signature notes. Edit and save them. After freezing, reclaim the entire instance and then reopen it. | The text and attachment digests have been confirmed to be consistent. The old channels are no longer active. |
| 03-B | Deny capture, switch to the background before confirmation and revoke access during capture | No unauthorized photos. The camera can reopen and the text stays intact. |
| 03-C | Using different signatures to cover up installations, tamper with resources, and submit unauthorized paths | All installations are rejected. The original version and private data remain unchanged. Temporary directories can be cleaned up |
| 03-D | Two applications attempt to read each other's data; the remote sub-frame tries to call the SDK. | There is no leakage of cross-applications files, sessions, or permissions. Permissions are denied when the permission service is offline. |
| 03-E | Upgrades are interrupted before, during, and after unpacking, version switching, migration, and submission. | After restarting, there is only one valid version and matching data available. Repeated restores will not result in any additional modifications. |
| 03-F | The second developer only built, installed, and updated the React example according to the public documentation, and then ran the Vue example. | Both use SDK; neither requires a system-specific interface or temporary relaxation of isolation measures. |
| [04-00](04-m0.md) | Passed four boot rounds, Notes persistence, offline build and OnePlus 12 L0 survey | [Measurements](../04-m0-verification.txt). No vendor HAL calls yet. |
| [04-01](04-m1.md) | Passed tests for 54 batches of formal comparisons, 55 sets of contract vectors, and fault isolation tests for two types of transmissions | [Batch data](../04-m1/batches.csv), 1 KiB in size; 8 concurrent batches met the requirements |
| [04-02](04-m2.md) | 60 rounds of failures have been resolved, with a throttling mechanism implemented for 5 groups of restarts per service. | [Per-run data](../04-m2/rounds.csv) and [throttling window](../04-m2/windows.csv) – the longest time taken to recover from deadlocks is 4.21 seconds. |
| [04-03](04-m3.md) | QEMU Linux virtual batteries, IIO fixtures, and controlled sampling implementation | [Devices and iterations](../04-m3/kernel.txt) · [Three iterations, each lasting 600 seconds](../04-m3/duration.txt); old frames are delivered as zero |
| [04-04](04-m4.md) | Both React and Vue have failed 10 times each in 160 cross-application replays. | [Device acceptance](../04-m4/devices.csv) · [11 failed attempts](../04-m4/notes.csv) · [SDK migration](04-m4-sdk.md) |
| [04-05A/B/C](04-m5.md) | Binder’s cross-version and death-reconnection functionality is available. The battery and acceleration capabilities of OnePlus 12 have reached L2 and L3 levels, and direct reuse has not been confirmed yet. | [Pairing and Delivery](../04-m5/summary.jsonl) · [Control Events](../04-m5/events.txt) · [Binder](../04-m5/binder.txt) |
| [04-06](04-m6.md) | 16 subscriptions for two consecutive hours, 80 rebooking attempts, 100 switchings, 20 failures in each of the four categories. All three metrics meet P95 standards. | [Stress metrics](../04-m6/soak.txt) · [Comparisons with other machines](../04-m6/notes.csv) · [Permission verification](../04-m6/auditD.txt) |
| [04-07](plan-0.4.md) | Dual build, cold start in round 30, persistent disk recheck in round 10 | By default, GTK is available regardless of the window state. Regular mirrors do not have access to experimental resources. All requirements of 0.4 plan are met. |
| 05-A | Repeat the above application process on the mobile device and complete 30 rounds of sleep/wake cycles. | Monitor display, touch sensitivity, network status, and audio performance. Record any abnormal wake-ups or changes in battery level. |
| 08-A | Test two-way calls, text messages, mobile data, and standby calls under specific operators and network standards. | Registration, connection, bidirectional audio, and wake-up results for each item are reported separately, and these results are not shared with other operators. |
| 08-B | Interrupted non-active slot writes on the rescue device, simulating continuous failure of new slots to start. | It's possible to return to the available slot. The existing user data is still readable. The corrupted images have not been confirmed as invalid. |

Each result is marked as passed, failed, blocked, or not executed. Oversteps, data loss due to confirmed saves, irreversible upgrades, and screen-lock input penetration all prevent the corresponding versions from being released. The pass rates obtained through other tests cannot compensate for these issues.

## 3. Performance baseline

Use the same build, device, and firmware for all tests. Record information such as battery level, temperature, resolution, refresh rate, brightness, network status, data volume, and background load. Perform 30 tests each for cold start and hot recovery scenarios. Report the median value, P95 value, maximum value, and number of failed attempts. All failed attempts should be listed separately; no standard can be declared after a failed attempt is recorded.

| Metric | Initial Target | Measurement limits |
| --- | --- | --- |
| Launch to the desktop | P95 ≤ 20 seconds | On the actual device, the screen lock screen responds to inputs. Additionally, the time taken for initialization, kernel operations, and user space processes is also listed. |
| Note Cold Start | P95 ≤ 1 second | When no surviving hosts are available, click the icon to access the editable text section. A maximum of 100 local notes are stored, arranged in a single column. This feature is used during the initial installation process. |
| Freeze Recovery | P95 ≤ 300 milliseconds | Selects the freeze task to become inputable. Instances that have been reclaimed are considered cold starts. |
| System Animation | Percentage of frames that miss the refresh interval at 60 Hz ≤ 1% | Records the presentation time and maximum latency during 30 consecutive desktop and task switching operations |
| Free Memory | ≤ 800 MiB | 3 GB. Reference: The phone can run applications without any issues after connecting to the network for 5 minutes. The value is calculated as MemTotal - MemAvailable. Additionally, the PSS of each process is listed separately. |
| Stability | 72 hours | Supports cyclic editing, switching, hibernation, and wake-up operations. Requires no unexpected restarts, no crashes of critical services, and no data losses. |

When comparing engines, the same set of sample notes was used to measure the total PSS, interactive time, and number of reclamation attempts for 1, 3, and 5 application instances respectively. By freezing the instances, it was confirmed that the entire resource group ceased operation. The endurance was measured for 8 hours in flight mode, Wi-Fi standby, and cellular standby modes. Average power levels, abnormal awakenings, and measurement instruments were recorded, and then thresholds were determined. The results obtained using QEMU are only used for functional regression testing purposes.

## 4. Evidence and review

Each record includes the test number, date, source submission, image digest, device and firmware information, prerequisites, steps to be taken, expected results, actual results, anonymized logs, original measurements, and known deviations. After a failure, the original record should be retained. After repairs are made, retesting should be performed under the same conditions, and the results of both tests should be compared. Any changes made to the target should be justified, and the original target value should also be kept for comparison purposes.
