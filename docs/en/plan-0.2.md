# 0.2 · Mobile interaction and multitasking

[中文](../plan-0.2.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [0.1 Acceptance Results](m6-verification.md) · [Architecture](architecture.md) · [Technology choices](technology.md) · [UI guidelines](ui.md) · [SDK Events](sdk.md) · [Validation plan](validation.md)

**0.2 Completed.** [M0 Technical Decision](02-m0.md) and [M1 Multi-Touch and Rotation](02-m1.md) have been archived. [OnePlus 12 Real-Time Touch Acceptance](02-m7.md) is completed. The baseline is [v0.1.0](https://github.com/619dev/velox-os/releases/tag/v0.1.0). All the following specifications, deadlines, sample sizes, and workloads are planned values. The results at each stage are based on the acceptance records. M0 to M7 refer to the internal milestones of 0.2. Acceptance records are denoted with the prefix “02”.

## 1. Delivery goals and scope

The tester completed the following steps without using a mouse or hardware keyboard throughout the process.

1. Enter the desktop from the lock screen. Open the pre-installed "Draft" option, use the on-screen keyboard to enter "Go to the park today", select "Park", and rotate the screen. The candidate window, cursor, and selection area remain aligned with the current input field.
2. Slide up to the desktop to open the Counter and increase it to 3. Stay in the recent tasks mode by sliding up again. Switch back to the draft mode to ensure that the text and selection area are not used by other applications.
3. Let the background tasks freeze, and then verify the recovery of the original instance as well as the cold reconstruction under memory pressure. It has been confirmed that the saved text remains consistent; combined text that is not submitted will not automatically become part of the text.
4. Stop the foreground application from responding. Use the system to return to the desktop and lock the screen. The old application can no longer receive input. The application can be reopened after unlocking, and recent tasks will not be disclosed.

**Delivery scope.** One user, one display, one foreground app and multiple independent native processes. The system includes a lock screen, launcher, status bar, quick settings and notification panel, selected settings, on-screen keyboard, recent tasks and fault notices. Counter, the native draft editor and a scrollable list are preinstalled. Drafts test text and persistence. Installable web Notes, the SDK and VAPP follow in 0.3. This version excludes split screen, unrestricted background execution, third-party input methods, real account authentication, cellular support, OTA and flashable phone images.

| Acceptance Environment | Purpose and Criteria for Acceptance |
| --- | --- |
| QEMU ARM64 | Continues to support virt-9.2, GICv3, TCG, dual-core Cortex-A57, 3072 MiB storage capacity, independent ext4 root directory, and network-disconnected booting capabilities. Default resolution is 720 × 1440, with a 2x scaling option available. Supports horizontal orientation and touch input operations. Designed for repeatable protocol testing, interaction testing, exception handling, and build testing. |
| Real touchscreen | At least one set of actual multi-point touchscreen connections to ARM64 targets or ARM64 development devices. Information such as model number, controller, driver, connection path, and calibration methods should be recorded. Manual execution of 02-A and 02-B tasks along with the multi-task main process is required. |
| PinePhone | As a touchscreen device, it is necessary to first obtain relevant evidence through [Hardware Plan](hardware.md)'s H0 and H1, and record it in H2. The results obtained from 0.2 cannot replace the physical device testing of H2 to H5 or 0.5. |

When there is a lack of physical touchscreens or only pointers are available, it is possible to publish development snapshots that indicate the scope of coverage. Actual touchscreen elements will be marked as blocked, and it cannot be claimed that 0.2 has been fully passed.

## 2. Architecture decisions and responsibilities

0.1 The compositor only accepts fixed keyboards and absolute pointers. Desktop and Counter applications use fixed-sized renderings. The session manager tracks only one application at a time. 0.2 First, remove these three restrictions. Keep Rust, Smithay, Wayland, DRM/KMS, systemd, and cgroup v2 intact. Reuse existing workspaces, and add components as needed according to the [Development guidelines](development.md).

| Responsible Party | 0.2 Responsibilities to Be Taken on | Prohibited Actions |
| --- | --- | --- |
| Compositor | Unique input device for reading input data, maintaining contact points, directions, window levels, protection screens, and actual focus. Independent judgment of system gestures. | Waiting for the application or service to send a response before proceeding with navigation. Accepting the trust level assigned by the ordinary window. |
| Trusted Shell | Draws system interfaces and gestures, submits switching intentions and target identifiers, displays actual results | Directly operates processes, reads memory from other applications, grants focus using old cards |
| Session and task services | Track tasks, instance identities, foreground and background transitions, resource budgets, freezing, reclamation and faults. | Using a PID as proof of identity or treating a freeze request as confirmation. |
| Controlled startup and resource management | Establish independent UID, resource groups, and restricted connections through a fixed application list and systemd units. Return verifiable instance identifiers. | Accept executable paths, arbitrary unit names, or any cgroup paths provided by the client. |
| Input Methods and Applications | The input method serves only the current editing context. Applications are responsible for handling text, selecting ranges, persisting revisions, and restoring states. | Captures global keyboard inputs, reads content from other tasks, and relies on exit callbacks for saving state. |

**Switch transactions** use a session generation, task ID, instance ID, switch sequence and window revision. A task represents work the user can resume. Rebuilding its process requires a new instance ID. Show the window only when peer credentials, launch record and window binding agree. Serialize foreground changes within each session. The last valid selection wins. Locking and trusted channel loss preempt pending switches. Stale replies, old buffers and duplicate commits cannot restore prior focus. Services communicate asynchronously. Rendering has read-only access to confirmed state.

**Security Invariants** ensure that at any given moment, only one ordinary application has the input focus. This allows for switching between applications without any application holding the focus. After locking, the focus of regular apps, valid touch sequences, and visible private snapshots all become zero. The system panel can temporarily take over the focus without changing the application's foreground status. When there is a disagreement between services, the compositor will prioritize output protection; after recovery, the task list will be rechecked.

## 3. Milestone schedule

According to a full-time developer, the process of implementing all dependencies and conducting serial operations would take approximately **54 to 80 working days**. This does not include time spent on hardware procurement or other logistical considerations. At each stage, design decisions, change requests, verification steps, and results must be documented clearly. Any prerequisites that are not met must be explicitly noted, and cannot be ignored during subsequent stages of development.

| Stage | Prerequisites | Main Deliverables | Working Days |
| --- | --- | --- | ---: |
| M0 Baseline and Selection | v0.1.0 | Device path, toolchain, comparison with other scenarios, and acceptance criteria are fixed. | 4–6 |
| M1 Touch and Rotate | M0 | Multi-point input, cancellation, safety zone, dynamic windows | 7–10 |
| M2 Gestures and Navigation | M1 | System Arbitration, Return to Desktop, Three-Key Navigation | 6–9 |
| M3 System Interface | M2 | Adaptive Shell, Panels, Settings, and Privacy Layer | 7–10 |
| M4 Text Input | M1, M3 | Screen Keyboard, Chinese Combo, Draft & Selection | 8–12 |
| M5 Lifecycle | M0, M3, M4 | Multi-instance registration, persistence, freezing, and reclamation | 8–12 |
| M6 Multitasking | M2, M5 | Handling of recent tasks, switching between tasks, task termination, and memory pressure issues | 7–11 |
| M7 Integration Acceptance | M0–M6 | Independent packages, regression testing, evidence, and version freezing | 7–10 |

If progress is limited, it is recommended to reduce decorative animations, unnecessary shortcuts, and card thumbnails. Features such as touch cancellation, Chinese character combination, application isolation, saved data restoration, and lock screen protection should be retained.

### M0 · Freeze a reproducible baseline

**Technical Solution**

- Rechecking 0.1 independent packages, retaining records of images after startup, memory, input, and compositor failures. Use frozen dependencies as a starting point for reutilization. When changing compilers, kernels, emulators, or libraries, separately record the reasons, versions, sources, licenses, and rollback paths involved.
- For the same lock screen, scrolling list, and Chinese/English editors, a comparison is being made between the existing Pixman software combination and the available acceleration backend. Additionally, the existing tiny-skia rendering system is being compared to a candidate Rust UI toolkit, along with evdev and libinput. Information such as startup time, PSS, frame duration, text shaping, accessibility semantics, and cross-platform compatibility is also recorded. Solutions that can run offline and pass functional tests are given priority. Solutions that do not support acceleration are kept as software references, with notes indicating potential issues.
- Verify whether the QEMU device can generate independent touchpoints. It is recommended to use virtual multi-touch devices or dedicated USB touchscreen interfaces. When automation is required, Linux multi-touch events should be injected into the test image via restricted uinput, and these events should follow the same input pipeline. These tests are only intended to ensure compatibility with previous versions. Record the device capabilities, kernel options, event trajectories, number of touchpoints, and timing parameters.
- Pre-validation of Wayland touch events, text input and input method protocols; cgroup freeze permissions; systemd watchdog; minimum Chinese font size. The compatibility range for version V1 will be separated from the new task interfaces. Protocol samples and rejection samples will also be saved.

**Exit point 02-00**. Both network connection builds have passed with a score of 0.1 for the main process. An archived comparison table and explanation of the selection criteria are provided. It has been confirmed that pressing both fingers simultaneously, moving them alternately, and lifting them separately are all effective methods to reach the compositor. The arrangements for testing on physical devices have been verified. The device configuration, diagnostic fields, number of repetitions, and time limits have been fixed. If the two fingers cannot be distinguished, the process does not enter the M1 acceptance stage.

### M1 · Multitouch, coordinates and window reflow

**Technical Solution**

- Maintain touchpoints using device, slot, and tracking IDs, and submit them in batches according to the input frame. Touch events are provided via Wayland through Smithay Seat. The first touchpoint determines the target; subsequent touches must not be sent across applications separately. Old sequences are canceled if the device disconnects, frames are lost, windows are destroyed, the screen locks, or the layout changes. Only after all old touches have been cleared can a new touch be accepted.
- The coordinates undergo normalization across axes, device calibration, output orientation, scaling, and surface offset processes. Floating-point precision is maintained until the final rendering. The compositor will apply logic-based width and height settings, orientation, scaling, safety zones, visible viewport, and keyboard occlusion using the same revision. Old touch points are canceled first; once the new layout is confirmed and submitted, input can be restored. Timeout displays indicate safe positions; touching old coordinates is prohibited.
- The drawing of the desktop and the Counter, as well as its shared memory buffering and hit detection mechanisms, are now handled by the same dynamic geometry framework. Rotations can be triggered by system controls, while sensors automatically perform rotations to cover a wider range of devices. Touch events are merged with compatible mouse events, while external keyboards and mice are still supported.

**Exits at 02-01.** 0°, 90°, 180°, 270°. Check the four corners, midpoints of all four sides, and center in each direction. The combined trajectory error should not exceed 1 logical pixels. Physical touchscreen calibration errors are correlated with actual hit rates. There are 100 single-point clicks, resulting in exactly 100 actions. Double-finger intersections, slot reuse, continuous rotation, disconnection and reconnection, as well as out-of-sync situations and window exit events occur 10 times each. Residual contacts, repeated clicks, and cross-window deliveries account for 0 incidents. The keyboard and pointer each complete 0.1 application processes.

### M2 · System gestures and alternative navigation

[Implementation and Acceptance Records](02-m2.md)

**Technical Solution**. The compositor independently maintains states such as candidate selection, application holding, system takeover, completion, and cancellation. Monotonic time and logical pixel-based decisions are used for these processes. The following prototype thresholds are fixed according to the [UI guidelines](ui.md). Bottom-level elements take precedence over top-level elements, and top-level elements take precedence over side elements. Normal multi-finger operations do not trigger single-finger system navigation.

| Gesture | Decision | Completed Action |
| --- | --- | --- |
| Slide up from the bottom | Start from the bottom at position 24, move up at least 64 units, then release | Return to the desktop; the running application is put into background mode |
| Slide Up and Stay | After reaching 64, it remains stable for at least 300 milliseconds. The drift should not exceed 8. | Only the most recent tasks are displayed. M2 Use a trusted empty view to verify the route, M6 to access the actual tasks. |
| Move the left and right edges inward | Starting from the side 16, the horizontal distance should be at least 48, and it must be more than 1.5 times the vertical distance. | Close the input method, dismiss the overlay, return to the page. Now, switch to the root page and return it to the desktop. Process only one layer at a time. |
| Top bar dropdown | Down at least 48 units | Expand control and notification panel |
| Long-click the control | 500 milliseconds, with a drift of no more than 8 | Context menu available; visible buttons also provided |

When the sequence that has been delivered to the application is taken over by the system, it is only canceled once. No further events such as lifting or clicks for that sequence are sent thereafter. System candidates that do not reach the threshold will be returned to their original state, and no compensation points will be awarded. Applications will only report clicks when the event has been completed and not canceled. The maximum waiting time for responses within the application is set to 300 milliseconds; if the timeout occurs, the user will be returned to the desktop, and the interface will be marked as unresponsive. Returning to the desktop, switching tasks, or locking the screen does not wait for the application to complete its actions. Three-button mode for returning to the homepage, recent tasks, and equivalent keyboard and pointer operations are provided.

**Exit point: 02-02.** Each threshold test involves slightly lower, equal, or slightly higher sample sizes for each group. The direction ratio is strictly greater than 1 milliseconds, and there are edge conflicts. Each group is replayed 10 times; the actions are consistent with expectations. Double triggers and mis clicks are reported as 0. This covers situations such as mid-system takeover, second finger addition, repeated returns, reverse operations during animations, and frozen windows. The three-key mode completes the same sequence when no gestures are present. Additional tests are performed for the keyboard and candidate layers in M4; for the front-back state in M5; and for real task switching in M6.

### M3 · Adaptive system UI

[Implementation and Acceptance Records](02-m3.md)

**Technical Solution**. The synthesis order follows the UI specification. The protective layer is controlled by the system; regular applications cannot interfere with screen locks, privacy notifications, or system navigation. The dark and light themes of 0.1 are retained, along with unified layout, semantic labels, focus order, and states such as pressed, busy, failed, and disabled.

| Interface | Delivery Requirements | Key Checks |
| --- | --- | --- |
| Lock screen, status bar | Time, available device status, unlock options. Unavailable when battery level is unknown or connection status is poor. | Hides the main screen, candidate list, and task interface during locking, preventing sensitive quick operations. |
| Desktop | Adaptive icon grid, startup feedback, application information, retry mechanism in case of failures | Merging repeated clicks for startup; diagnosing applications that are missing; returning to the original icon after shutdown |
| Control and Notification Panel | Topics, rotation lock, reduced animations, local test notifications grouped by application | Displays actual values; fails to revert to previous state. closes the panel to return to the original focus; reverts to desktop when ineffective |
| Settings | Display options, font size, navigation methods, auxiliary tools, device information | Failed to save settings. Settings are read from the session after restarting the Shell |
| Recent Tasks | Empty status, placeholder for cards, close button, and alternative actions | M3 only verifies the interface; actual content and process status are verified in M6 acceptance |

**Exit 02-03**. Check the logical widths of 320, 360, 390, and 430, as well as their corresponding orientations for landscape mode. This includes resolutions of 360 × 720 and 360 × 800. Each size should support light and dark colors, along with font sizes of 100%, 150%, and 200%. The main control element should have a minimum size of 48 × 48, and adjacent buttons should be spaced at least 8 units apart. The contrast of regular text should be at least 4.5∶1, while for larger fonts and key elements, the contrast should be at least 3∶1. When animations are disabled, the fade-out time should not exceed 100 milliseconds. Press feedback should be designed to occur within 80 milliseconds for panels, 160 milliseconds for panels, and 240 milliseconds for window transitions. Additionally, actual rendering times should be recorded. Each panel should undergo 10 opening and closing operations, without any issues such as loss of focus, penetration, or retention of private information.

### M4 · On-screen keyboard, Chinese editing and drafts

[Implementation and Acceptance Records](02-m4.md)

**Technical Solution**

- Wayland's text-input-v3 and input-method-v2 are considered as candidates. After M0 verification, only a subset of support methods is retained. The input method uses a trusted independent process. Only the window currently in focus can be activated for editing. Submissions are validated using instances, surfaces, fields, and serial numbers. If the focus changes, the window loses focus, or the input method crashes, any outdated candidates and submissions will be discarded.
- Features include switching between Chinese and English, offline phonetic candidates, numbers, backspace, line breaking, and keyboard hiding. You can select word libraries and Chinese fonts that can be distributed offline. Information on permissions and versions is also recorded. Combined text and submitted text are stored separately. The conversion between protocol byte offsets and user-visible character boundaries is clearly defined, ensuring that combined characters and emojis are not split apart. Password input does not take into account context, history, or previous inputs.
- When the keyboard appears, only one occlusion is deducted. The candidate window follows the cursor and remains within the visible area. During rotation, the candidate and selection areas are rearranged; any pre-edited content that cannot be safely retained will be explicitly canceled. The submitted text remains unchanged. Leaving a field does not trigger automatic word prediction due to loss of focus.
- The draft example uses a separate data directory and local transaction storage, storing the main text, revision numbers, and recoverable segments. Only after the write operation is successful will the "saved" status be displayed. Old revisions cannot overwrite the new state. When the storage becomes full, becomes read-only, or a write interruption occurs, a clear warning is given, and the content can be retried.

**Exit criteria 02-04.** Run 20 trials per orientation covering pinyin selection, composition cancellation, mixed Chinese and emoji, selection replacement, backspace and line breaks. During composition test rotation, field switching, window focus loss, locking and input method termination at least 10 times each. Compare text character by character. Require 0 duplicate commits, cross-field writes or obscured cursors. Exclude text, passwords and candidates from logs. Failed writes must never show “Saved”. M4 uses two fields and controlled focus loss. M6 completes 02-A with actual app switching.

### M5 · Lifecycle, isolation and state restoration

[Implementation and Acceptance Records](02-m5.md)

**Technical Solution**. Upgrades the 0.1 single Counter regulatory record to a state-machine based on tasks. Each application uses a separate identity, private data directory, and verifiable resource groups. By default, regular applications are prohibited from accessing display, input nodes, and session control channels. Each application has one task by default; additional instances are provided through independent testing-based authentication 5. Recent tasks retain their logical identities, and the number of running processes varies according to resource policies.

| Conversion | Execution Order | Success Evidence and Failure Handling |
| --- | --- | --- |
| Not running or already reclaimed → Starting process → Frontmost position | Create a new instance, verify the counterpart, wait for window confirmation and valid first frame, then assign focus to the instance. | Record the instance number and the sequence number of the first frame. Plan a 10-second startup timeout, clean up temporary resources, and display a retry entry point. |
| Foreground → background | The compositor clears focus, cancels contacts, revokes foreground privileges, ends the editing context and reports invisibility. | Focus loss precedes the background event. Revocation requires no client acknowledgement. Switching remains available when an app hangs. |
| Freeze → Locked | Default timeout: 5 seconds. Stop frame scheduling, release device and process-level locks, coordinate heartbeat operations, then freeze the entire application's cgroup. | Read back the frozen status; ensure that child processes have also stopped. If no confirmation is received within 2 seconds, do not mark it as frozen. Recycle invalid instances and record the reasons. |
| Freeze → Frontend | Request to unfreeze and confirmation, re-establishing the heartbeat baseline, verifying permissions, pushing the latest window and appearance settings. Focusing on valid frames upon receipt. | The original instance and submitted data match the new size. If unfreezing is not completed within 2 seconds, or there are no frames received within the next 10 seconds, the interface will be protected and allowed to be re-established manually. |
| Frozen tasks are now reclaimed. | Disposable cache is released under memory pressure, and frozen tasks that have not been used for a long time are reclaimed in the order of last usage. | Resource group is empty, or handles are invalid. Task identifiers and persistent revisions are retained. Create new instances when needed next time. |
| In the running state → Turn off | Removes recent tasks when the user explicitly turns off the instance, freeing up channels, devices, and cache resources | Repeated requests are idempotent. Turning off in the frozen state does not depend on application responses. Application data is retained according to product rules; turning off does not equivalent to uninstalling the software |

**Freezing and Watchdogs**. In version 0.1, there are 4 seconds for interface progress detection and 8 seconds for process watchdog functionality. Heartbeat stops after freezing occurs. In version M0, the compatibility between service managers and resource groups is first verified. In version M5, freeze-aware supervision is placed outside the application group. When freezing a task is explicitly initiated, the progress tracking of the instance is paused, and separate conversion timeouts are activated. If the old watchdog cannot coordinate with the instance properly, the supervisor outside the group takes over to perform the same survival checks. After thawing, the clock and sequence number are reset, and supervision for other foreground services and critical services remains active. It is prohibited to disable detection based solely on the application's self-reported “background” status.

**Event consistency**. Compatible with [SDK event semantics](sdk.md). When the app enters a panel that blocks the focus, only out-of-focus events are reported. After entering the background, old permission references are revoked. During restoration, the window and visibility are synchronized first, followed by the focus delivery. After disconnection, full synchronization is performed; no old touches, combined submissions, or old authorizations are replayed. Text that has been confirmed to be saved is retained according to persistent revisions. Counter values are preserved during freezing and thawing; they reset after shutdown or reclamation. Screen locking masks occur before task cleanup; unlocking defaults to the desktop.

**Exit criteria 02-05.** Run each legal transition at least 10 times and test rejection of every invalid transition. Freeze a background task for at least 30 seconds and check resource group state, process count, CPU delta and heartbeat. No spurious restarts are allowed. Kill apps or services before save, after commit, during switching and during thawing. Compare persistent revisions and old and new instances. Test wrong UIDs, forged tasks, stale sequence numbers and repeated close requests. Require 0 unauthorized or duplicate actions. Restarting the session service must leave a locked screen and no orphan apps.

### M6 · Recent tasks and multitasking

[Implementation and Acceptance Records](02-m6.md)

**Technical Solution**

1. The Shell only displays the task list confirmed by the session service, sorted by the latest time of successful transition to the foreground. Click on the card to resume the task, or use the close button to terminate it. Support for three-key, keyboard, and pointer input methods is available. An empty list provides access to the desktop interface.
2. During the switch, the previous focus is revoked, and a system-based transition is used. No input is forwarded until the new instance is ready. If there is a failure, the process returns to the previously valid source or desktop. If the screen lock occurs during the switch, all unfinished requests are immediately canceled. The status of panel coverage differs from that of tasks being put to background.
3. The card indicates that the operation is running, frozen, requires reopening, or has failed to start. The thumbnail is generated only by the compositor from allowed application content. Protected surfaces, keyboards, notifications, and system layers are not included in the snapshot. The draft mode only displays icons by default. Snapshots consume memory and are bound to tasks and instances. They are cleared when the screen locks, the device exits, or there are major changes. If the source cannot be determined, icons are displayed instead.
4. Using a 3 GiB guest as a reference, we first measured the PSS, resource group memory, available memory, and pressure signals for instances 1, 3, and 5. In the M0 stress test, the pressure was applied continuously. In the M5 test, the system's performance was measured at various points, including the frozen low watermark, recovery watermark, cache budget, and reclamation intervals. Under pressure, snapshots were discarded first, and frozen applications that had not been used for a long time were reclaimed. Backend applications without protection were also reclaimed if necessary. System services and other targets involved in the test were excluded. During the stress test, new processes were refused to start, and reasons for refusal were reported. After the pressure was relieved, no batch reboots were performed.

**Exit 02-06**

- Three real-world examples performed 100 consecutive transitions, with at least 20 times selecting a new target before the previous transition was completed. The final focus corresponded to the last valid request. Repeated tasks, dual focus, ghost cards, and abnormal restarts all amounted to 0 instances.
- Three instances 1, 3, and 5 underwent 3 rounds of controlled stress testing. The order of access was fixed, and the order of reclamation and foreground survival were verified. Frozen recovery and cold start processes were recorded for each instance. All five instances allowed reclamation according to the policy. After releasing the pressure, they can be restarted again. After all tasks are terminated, no application resources remain.
- During switching, generating thumbnails, and restoring operations, the screen lock is triggered 10 times each. The protective layer and task cards are checked frame by frame. Combined with the client-side event count, it is ensured that there are no sensitive snapshots or input leaks. When the application interface stops, the system provides visible feedback within 1 second, eliminating the need for a 4-second wait-time to detect freezes.
- Repeat the cross-app paths for 02-02, 02-03 and 02-04. Check that the desktop and task list match the actual processes. After forcibly reclaiming an app with a saved draft, verify that cold startup restores the last confirmed revision.

### M7 · Integration, testing and freeze

[Delivery freeze and acceptance report](02-m7.md)

Continued using [0.1 delivery method](m6.md). The testing image and the released image are separated, and the differences between them are recorded. Fault injection points, testing permissions for input devices, and any ability to control processes should not be allowed to enter the normal release environment. Fixed candidate packages, hosts, input trajectories, fonts, dictionaries, and acceptance driver digests are used. If the behavior changes during testing, the affected test cases are re-run. If a consecutive failure occurs in a batch, the failed runs are saved, and after fixing the issues, the process is resumed from round 1.

| Usage Cases | Minimum Execution Requirements | Compliance Standards |
| --- | --- | --- |
| 02-A Touching, Rotating, and Chinese Text | 10 complete rounds of real touchscreen interaction and QEMU simulation | Unlocking, inputting, rotating, region selection, switching, and returning to the previous state all occurred correctly. The candidate text matches the current field exactly; every word submitted is correct. |
| 02-B No Response and Lock Screen Issues | The interface became stuck 3 times, the process exited 3 times. Issues with the Shell, compositor, sessions, and continuous failures also occurred 3 times each. Realistic touchscreen issues resulted in 3 more instances of screen freezing and lockups. | System navigation is effective independently. After protection, application events will increment by 0. Critical services will revert to default locking mode. If there are 3 consecutive failures within 60 seconds, retrying will be initiated. |
| 02-C Input Compatibility | Touch gestures, three-key input, keyboard, and pointer operations – 10 rounds each | Can complete opening, operation, switching, returning, closing, and reopening tasks independently; does not rely on other inputs to complete critical steps. |
| 02-D: Multitasking and Persistence | Re-running all test cases from 02-05 and 02-06 | No kill-loop tasks, unauthorized operations, incorrect targeting, loss of saved data, or resources that cannot be cleaned up |
| 02-E Delivery and Retribution | Two clean network restarts for reconstruction, with the specified delivery package undergoing continuous cold starts in round 10. | Both packages can be isolated from the source code. The differences between the lists can be interpreted. Specify package 10/10 to shut down normally. No restart required for critical services during normal cycles. |
| 02-F Measurability and Accessibility | Full layout matrix, cold start, frozen recovery, task switching – all performed 30 times. | Tags, focus order, enlarged font size, reduced animation, and navigation alternative paths are available. The median value, P95 value, maximum value, and number of failures for each item are also reported. |

**Explanation of Retry Mechanisms**. It is necessary to retain the scenarios involving 0.1, B0 to B6, as well as errors in root devices and missing clients. In case of 0.1, the test window for Esc is closed at 0.2, and the system returns a semantic response. After the root page is displayed on the desktop, the task can be retained. When it is necessary to terminate the instance, a clear termination action must be taken, followed by a review of the new processes and focus points. For regular QEMU cold starts to operational lock screens, use 300 seconds of watchdog functionality. For older application interactions, use 60 seconds of budget time, and additional 180 seconds are reserved for the new main process. Timeouts, crashes, and retries should all be reported.

**Measurement methods**. The host records the start of the monotonic clock, the first protected frame, the ability to interact during screen locking, the initiation and confirmation of gestures, the first valid new frame, and the first successful input. The guest records task transitions, freeze confirmation, the sequence number of the first frame, and the number of restarts. Two clock domains are connected through test sequences; they cannot be subtracted directly. For P95, take the 95th percentile in ascending order, rounding up. If a failure occurs, the row should be marked and the item should not be passed. QEMU only determines functionality and suspension budget. In the [Global Plan](validation.md), true device freeze recovery with P95 ≤ 300 milliseconds and a 60 Hz frame error rate ≤ 1% still require hardware testing. Items that are not tested cannot be considered as meeting standards.

**Evidence and release decisions**. Includes information on build digests, devices, use cases, archive parameters per iteration, input trajectories, number of contact cancellations, focus and task events, serial ports, key frames, resource group status, and exit codes. Only synthesized text is allowed; actual keystrokes, passwords, or private snapshots must not be saved. The residual measurement method used in version 0.1 is still applied: records are kept for the last old frame, the first mask, and the recovery lock screen, with sampling intervals clearly indicated. Any instances where private content remains after locking, input penetration, unauthorized access, lost saved data, system navigation being blocked, or irreversible restart cycles occur will prevent the release of the results. All required tests must be passed; blocking and unexecuted tests cannot be considered successful.

The deliverables include the independent startup package, SHA-256 hash values, source code and component versions, instructions for startup and recovery, round-by-round acceptance reports, masking evidence packages, differences of up to 0.1, and known limitations. Do not create official version labels until M7 is completed.

## 4. Initial sequence and risks

| Order | Issues that need to be addressed first | Handling in case of failure |
| --- | --- | --- |
| 1 | Fix the value to 0.1 for comparison. Ensure that it can be rechecked and restored. | Keep the published archives and the independent root directory. Do not make changes to them in place. |
| 2 | Verifying virtual and physical multi-point input, direction transformation | Automatic injection and real fingers are recorded separately. If hardware is unavailable, protocol testing will continue, and blocking issues related to physical devices will be retained. |
| 3 | Comparing UI, Renderers, Text Protocols, and Chinese Resources in the Same Scenario | When the candidate cannot be built offline or cannot be distributed legally, it should be replaced. This ensures that the semantics of upper-level events remain intact |
| 4 | Verifying frozen permissions, watchdog coordination, and connection revocation | Do not expand the permissions of regular apps. When frozen, only the background status or reclamation state can be displayed; blocking is required during the acceptance phase. |
| 5 | Summarize the selection criteria, schedule, and risks; freeze the M1 entry point. | Unverified capabilities must be recorded in the decision-making process, and retesting conditions must be specified. Direct use as a known premise is prohibited. |
