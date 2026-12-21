# 0.3 M7 · Recovery and app isolation

[中文](../03-m7-fixes.md) · [Documentation](README.md)

> This document retains the historical test results. For the current status, please refer to [0.3 M7 Candidate Version Delivery Verification](03-m7-delivery.md). Independent developer verification and key management reviews are still pending; therefore, it has not been frozen or released yet.

This submission addresses two issues identified during the [initial integration](03-m7.md) process. Additionally, evidence from the installation stages of versions 03-B and 03-D is provided. The [Per-run reports](../03-m7-fixes.txt) includes digests of input data, host and guest logs, assertion counts, and results. The diagnostic disk, regular disks, and user data disks are separated. All notes and images are synthetic data.

## Desktop and bridge

Display and session exceptions will disconnect the Wayland. The original desktop exits directly, resulting in 60 attempts to start within 3 seconds. Now, the desktop only disconnects for Wayland, requires connection reset, or is accidentally rebuilt by the client during unexpected EOF situations. Old interfaces, focus, and connections are all discarded. After reconnecting, a session lock is performed. Wait for 1 seconds after disconnection; up to two reconnections are allowed. After running for 60 seconds in a row, the counter will be reset. Other errors are handled by systemd. The restrictions on the original service's startup remain unchanged.

The newly built applications, desktops, compositors, inputs, and session components were handed over to the original 0.2 failure script. In the 3 round, injections were performed in sequence: application, display, session, and desktop. There was no additional cooling period between rounds. During each round, two reconnections occurred within the same desktop process. After terminating the desktop independently, the system returned to the lock screen. Subsequently, a forced restart storm was initiated, with flow limits confirmed at 26, 26, and 25 seconds. The results were compared with those from the initial integration at split.

In the previous bridging process, round 4, a normal exit record was written. The parent process detected that the heartbeat channel was disconnected before obtaining the exit status. In round taskd, the same handling is applied to both ends of the EOF: pipe operations, as well as pipe disconnection and reconnection procedures. In each supervision round, the exit status of the child process is checked first; normal exits are recorded as closed, while non-zero exits are recorded as exit. If a process remains alive after disconnection for 500 milliseconds, it will be reclaimed according to protocol. Other slots continue to be monitored, and any errors in other protocols result in immediate failure.

M2 replaces only those areas marked as desktop and taskd. After byte-by-byte verification, the original bridging check is performed. In the 4th parallel batch, the process closes successfully, but a layout timeout occurs during rotation. The occluded layers are retained, and this batch is considered a failure. Subsequent 10th batches without parallel guests also succeed, including 200 interactions and 10 successful closures. No timeout extensions were applied, indicating that layout timeouts do not disappear under high load conditions.

## 03-D · Bidirectional isolation on a shared disk

Both signature detection packages use React and Vue. They are imported into the desktop environment, verified for signatures, tested, and then launched. The two applications are switched in series using Next app within the same slot. Both applications share the host slot UID. They rely on inter-generational directories, independent sources, foreground identities, and data services for isolation. This does not imply that both browsers can run concurrently, nor does it mean that each package has a separate Linux UID.

First, start A to establish a baseline. Then, have B and A alternate in opening the device 20 times each. Do this 10 times in each direction. During each iteration, perform the following checks.

1. The page has checked its own sources, confirmed access to another source, and attempted to initiate a Worker process—all of which have been rejected by the CSP. The SDK reads the application count using the same owner key; the dedicated key for another application must be empty.
2. Obtained diagnostic data for camera accessories through the real system authorization panel. Records and accessories have been saved. The guest observer confirmed that both private directories cannot be listed during operation or trial installation of UID.
3. Confirmed that the target is the vappd registered with systemd in the diagnostic disk. Then forcibly terminated the process. Checked for service interruptions, automatic restarts, and new PIDs. Ensured that temporary handles and pending authorizations are empty. There were 21 interruptions in total, including the first benchmark.
4. The controlled guest probe replays old data services and submits the real attachment ID of another application. It requests both NOT_FOREGROUND and EXPIRED status. The page then uses SDK to check whether the old handles have become invalid, and ensures that the saved attachments can still be read. After shutdown, both sets of indexes, independent attachment IDs, and file digests are verified.

The first trial of the sub-frame mechanism triggered Page.frameAttached. The host terminated the rendering according to the original policy. This trial cannot be counted as a successful attempt. As planned, controlled M2 pages were used to verify that there are no privileged channels available for regular pages, sub-frames, external documents, and work threads. Other trials revealed that the front-end F11 cannot trigger background pressure; explicitly stopping it will clear the running directory, and editing outer scripts while the system is running can lead to exit errors. The final trial used a separate output directory and fixed scripts. Results were verified after normal exit and shutdown procedures.

## 03-B · Consent and revocation

| Scenario | Round | Verification Result |
| --- | ---: | --- |
| Rejection, confirmation before switching to background mode, panel lock screen | 10 each | If authorization is not granted, request can still be made after re-entering |
| Canceling Collection | 10 | Received EXPIRED status; no authorization details available. A subsequent reauthorization will allow reading of JPEG files and freeing up resources |
| Switching and restoring: Lock screen displayed | 10 times each | Blocking layer and lock screen pixels passed inspection; input is not sent to the application |
| Lack of camera | 10 | Only the development public key was registered for the standard disk copy; no successful authorization or attachment submission occurred. |

The dedicated fault-lab service paused capture for the revocation test. A guest observer under the desktop UID requested revocation through the normal control interface. The page checked the result through the public SDK. QEMU measurements excluded physical cameras and hardware utilization. Only a temporary root disk copy included the observer. Release images expose no control interface for it.

## Offline verification

Required for offline build cache of levels M0 to M6, M2 reference images, and local temporary signature identities for M7 frontend-a. Please follow the [integration instructions](03-m7.md) to prepare the frontend components. Keep the signature materials in the ignored directory. Use a new output name to avoid running other virtual machines simultaneously. The command is executed from the root directory of the repository.

```bash
set -eu
tools/03-m7/system fixlab lab
tools/03-m7/pair-media pair2
tools/03-m7/recheck fix1 fixlab
tools/03-m7/serial cleanfix fixlab fix1 pair2
tools/03-m7/system fixnormal
tools/03-m7/run fixstart fixnormal cold 1
tools/03-m7/development fixnormal fixdev
tools/03-m7/run fixabsent fixdev absent 1
python3 tools/03-m7/evidence.py fixlab fix1 cleanfix pair2 fixnormal fixdev fixstart fixabsent
```

This is a special regression task. The old package, which experienced 30 cold starts, performance quantile issues, and problems with the OnePlus 12 touch records, will remain in its original version. Formal freezing of the issue still requires re-evaluation of affected components according to the [Plan](plan-0.3.md), as well as independent developer review and key management evaluation. It is prohibited to use the old startup package for this fix.
