# System architecture

[中文](../architecture.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [Technology choices](technology.md) · [Development guidelines](development.md) · [Validation plan](validation.md)

This phase 0 design covers versions 0.1–0.5. It describes intended behavior. See [milestone reports](README.md) for implementation results. The original ten decisions establish the baseline. Architecture decision records can revise process boundaries, protocols and package formats.

## Initial design decisions

1. Use **Velox OS** as the working name.
2. Target **AArch64**, the 64-bit execution state of ARMv8-A.
3. Base the first generation on a **minimal Debian Stable userspace** and a **Linux LTS kernel**.
4. Prefer **Rust** for new core components. Reuse established kernels, drivers and essential low-level libraries.
5. Exclude Android APK support, ART and Android application compatibility layers.
6. Use **TypeScript and React** as the primary official app toolchain.
7. Build apps on web standards and keep system APIs independent of frameworks so Vue, Svelte and others can integrate.
8. Implement the desktop, compositor and global gestures in native Rust.
9. Use Android API coverage and iOS resource management as references. Design Velox interfaces, permissions and app lifecycles independently.
10. Focus on a single reference device and validate the complete path from app development through distribution, execution and updates.

## 1. Scope and constraints

The first generation targets single-user ARM64 phones with one display and one foreground app. Multiple apps can remain resident. Each initially has one main window. Apps use standard web technologies for content. The Rust Shell controls system navigation and focus. Essential features work offline without accounts, an app store or push services.

The first version excludes APKs, ART, third-party native plugins and arbitrary background daemons. Desktop Linux application compatibility is outside scope. Evaluate Linux driver and firmware reuse independently of app compatibility. Third-party pages cannot inherit an installed app’s system permissions.

## 2. Processes, data flow and trust boundaries

The following diagram shows the logical path for a single invocation. Each box represents a responsibility, and the number of specific processes depends on the isolation requirements.

```mermaid
flowchart TB
    App["App page and TypeScript SDK"] --> Host["Per-app runtime host"]
    Host -->|App-specific channel| Broker["Core request broker"]
    Broker --> Policy["Identity and permission service"]
    Policy -->|Consent request| Shell["Trusted Shell UI"]
    Broker -->|Authorized operation| Media["Media services and HAL"]
    Media --> Device["Drivers and devices"]
    Host -->|Restricted Wayland connection| Display["Rust compositor"]
    Shell -->|Trusted channel| Display
    Manager["App manager"] -->|Launch and reclaim| Host
    Manager -->|Look up active version| Packages["Package manager"]
    Manager -->|Register instance| Broker
```

| Component | Unique State Responsible | Boundaries and Failure Behaviors |
| --- | --- | --- |
| Compositor | Output, focus, touch sequences, locking state | Exclusive display and input routing. Disables applications and prevents input from penetrating when the Shell is disconnected |
| Shell Interface | Desktop, Task View, Authorization Dialog Box | Separated from the application process. Only the user's selection can be returned; direct writing to the authorization database is not allowed. |
| Package manager | Package identity, version, signature, and installation details | Exclusive permission to write to the installation directory. Retains the previous startup version in case of failures |
| App manager | Instances, process groups, foreground/background status, and resource allocation | Isolation is completed before startup. When an instance fails, its channels are terminated and child processes are cleaned up |
| Runtime Host | Independent Web Sessions, Page Navigation, SDK Message Conversion | Each application is independent, including engine child processes. The host remains subject to system policies even if compromised |
| Requesting proxy and permission services | Calling identity mapping, authorization records, short-term access credentials | Denying protected operations when services are unavailable; old credentials become invalid |
| Device Services and HAL | Device handles, resource arbitration, data streams | Only services corresponding to this device can open it. The session is terminated in case of a disconnection, and the caller is notified. |
| Service Updates | Image Verification, Start Slot Selection, Health Confirmation | Does not accept any write-to-disks requests from applications; if updates fail, the system will proceed with a rollback process. |

All application inputs, package contents, network data, and engine messages are processed as untrusted data. The kernel, boot chain, and firmware form the foundation of platform trust; the prototype does not promise to withstand attacks on compromised kernels or physical disassembly attacks.

## 3. Boot and recovery

1. The bootloader selects the kernel, device tree, and matching root file system. The emulator allows for direct loading of the kernel; actual devices require verification of the boot chain and image signature.
2. The kernel mounts the system root partition, and systemd handles device discovery, logging, system bus management, and data volume operations. When data volumes are unavailable, only the recovery interface is available; it is not allowed to overwrite the original data with empty directories.
3. The package manager resumes interrupted transactions, and the permission service loads its policies. The compositor can prepare output in parallel; initially, everything remains locked.
4. The Shell establishes a secure connection and sends the first frame. Once the system services are ready and the user has completed the unlock process, the application can be launched. Network and cellular services do not block the desktop.
5. The application manager parses the valid version, establishes identities, mounts views, resource groups, and communication channels. Finally, it starts up the host. The first interactive frame is delivered to the focus.

**Failure Strategy.** Maintain the desktop in case a single application crashes; if Shell crashes, the compositor will maintain the mask and restart Shell. The restart of the compositor will disconnect the window, and the session will be recreated in a locked state. Do not assume that all windows can be reconnected without loss. Critical services will stop automatically retrying after failing consecutively 3 times within 60 seconds, and will enter a minimal recovery interface or proceed with serial diagnosis. Recovery paths must not rely on the Web engine during failures.

## 4. App packages, storage and upgrades

For details on the candidate rules, please refer to the [VAPP Application Package Protocol](vapp.md). For information on application invocation conventions, see the [SDK protocol](sdk.md). Information on system interactions can be found in the [UI guidelines](ui.md). All three documents are still draft versions and need further verification.

### Package contract

The first-round candidate format is a ZIP container accompanied by a signature list, with the extension `.vapp`. The signature covers all bytes of the original list. The list specifies the canonical path, length, and SHA-256 digest for each payload. The signature file is independent of the list itself. Duplicate keys, duplicate or out-of-bounds paths, symbolic links, resources not listed, signatures that do not match the expected values, and files with excessive decompression sizes are rejected. The signature algorithm, certificate trust root, and maximum size must be fixed before allowing third-party installations, and test vectors must be provided accordingly.

| List Fields | Meaning and Verification |
| --- | --- |
| formatVersion, appId | The main version of the format and the stable reverse domain identifier. Unknown main version requires installation avoidance |
| versionCode, versionName | Increasing integers representing versions. Normal installations do not allow downgrading. |
| minApi, targetApi | The minimum requirements for running, and the version of the API that the application uses. Both values must be within the range supported by the device, and the former value must not be greater than the latter one |
| entry, resources | Local entry points and full resource index. The entry points must be part of the index. |
| permissions, origins | Request capabilities and network targets. Default to empty; the declaration itself does not grant any permissions. |
| signerId | Publisher key identifier. Must match the trusted key used to verify the signature |

The same appId can only be updated by the signed identity to which it is associated. The first version will automatically switch keys. Development keys are limited to the explicit development mode; they cannot overwrite the official package. The system image signature is separated from the application signature.

### Data ownership

| Data | Writer | Updates and Cleanup |
| --- | --- | --- |
| System Image | Update Service | Normal operation in read-only mode, A/B switching available |
| Application Version Directory | Package manager | Read-only after verification; retains the previous version until confirmation is given |
| Apply private data to web configurations | Restricted hosts for the corresponding applications | Retained across versions, isolated from users and applications |
| Caching | Corresponding Application | Can be cleared if space is insufficient; does not store unique copies |
| Documents exported by users | System File Service | Grant individual access through selectors; do not delete applications during uninstallation |
| Installation Records and Authorization Libraries | Services Involved | Separate from application data, uninstallation, and removal of authorization and identity associations |

During installation, first check compatibility and available space. Perform verification, unpacking, and saving in a temporary directory within the same file system. During upgrading, stop the old instance, record the old version and data snapshots, then perform an atomic switch to the new version. Only after confirming successful data migration at the initial startup is new writes allowed, and transactions can be committed. In case of a power failure during restart, commit the changes according to the transaction records, or restore the old version and snapshots. If consistent snapshots cannot be provided or compatibility cannot be ensured, upgrading should be prevented. Downgrading after submission requires additional verification of data compatibility. Silent overwriting of newly added user data is strictly prohibited.

## 5. IPC and permissions

System services prioritize using the system bus that is governed by policies. Applications that attempt to connect to the instance after the weight has been reduced will not be able to access the dedicated local endpoint assigned to the instance. The system bus is not available for such applications. The proxy will bind the credentials provided by the kernel with the instances, users, signed identities, and channels registered with the initiator. Applications that claim to have the correct appId will be rejected. Each time the instance is restarted, a new identifier is generated, and authorization based solely on the PID is prohibited.

- The request includes the protocol version, request ID, operation, parameters, and deadline. The response contains the same ID along with results or a stable error code. Each request can have at most one final state.
- Initial control message limit: 64 KiB. Maximum number of pending requests per instance: 32. Large objects are processed via read-only handles or controlled streams. Verification types, lengths, owners, and validity periods are also considered. When the queue is full, a busy status is returned; no caching is allowed.
- Calls support cancellation and timeout mechanisms. The write operation uses an idempotent key or transaction state to resolve issues; blind replay after timeout is prohibited. Unconfirmed authorizations are canceled, and resources are released.
- The SDK distinguishes between cases such as undeclared, user refusal, expired authorization, device unavailability, busy status, cancellation, timeout, and unsupported versions. Error texts are used for display purposes only; the application handles errors based on the error code.

### Adding a camera photo to a note

1. The local top-level page is requested for photography through the SDK. The host checks the source of the page, while the proxy handles checks on the instance, inventory, and foreground status. Remote navigation is handled by an external browser; sub-frameworks do not have any bridging interfaces.
2. The permission service submits a request to the Shell for binding instances and operations. Users can choose to allow or deny this request. Requests for locking the screen, switching applications, and handling timeouts are also canceled.
3. After approval, the device service will verify the permissions and status of the front-end again before turning on the camera. The system will perform the capture via the camera interface, and only returns a read-only handle to the selected photos for a limited time period.
4. The application copies photos to private storage and then releases the handles. Collection terminates when rights are revoked or the application exits, preventing any subsequent reads. Data that has been copied cannot be recovered by revoking rights; this must be clearly stated in the interface.
5. No one should be able to destroy the saved notes even if they refuse to cooperate, the device is busy, or the service needs to be restarted.

## 6. Lifecycle, display and power

| Conversion | Trigger | System Actions |
| --- | --- | --- |
| Not running → Starting → Frontend | User opens the application | Creates isolated environment, waits for the first frame; returns to desktop if failed |
| Frontend → Backend | Return to desktop, lock screen, switch | Reclaim focus and frontend capabilities, send visibility events |
| Backend → Freeze | No valid tasks remaining after the grace period ends | First release the devices and cross-service locks, then freeze the entire application resource group and confirm the result |
| Freeze → Frontend | User returns | Unfreeze and confirm, restore size and visibility, recheck permissions |
| Inactive state → Reclaimed | Memory pressure, crashes, forced shutdown | Close channels, release resources. Next time, read the most recently committed state during a cold start |

Applications must not rely on exit callbacks to save data. The "saved" status of notes is only displayed after the persistence transaction is successful. Background tasks are scheduled by the system, with clear task types, deadlines, and conditions regarding network and battery resources. The initial note prototype does not provide a universal background execution mechanism. When memory is limited, it is preferable to clean up cache first, then reclaim frozen applications that have not been used for a long time. Finally, handle cases where foreground memory exceeds the limit.

The compositor first determines the system gestures, then submits the touch sequences to the application. If the process is taken over by the system after it has been initiated, a cancellation event must be sent. The lock screen and permission interface use protected layers, meaning the application cannot create new windows, take global screenshots, or read input from other windows. The input method processes combined inputs through a controlled text protocol, and password fields are protected against recording and learning. The rendering thread does not wait for responses from JS, disk, or synchronization services.

## 7. System updates

The target layout uses read-only A/B system slots and a separate persistent data volume. The update service verifies model, image signature, version and space, writes the inactive slot, checks readback and registers a bounded trial boot. Confirm the new slot only after the data volume supports reads and writes, core services are available, the Shell is visible and input is ready. On failure the bootloader performs rollback independently of the new system.

Cross-tank data sharing must be compatible with older systems during the rollback process. Destructive migrations should be postponed until confirmation of completion and the availability of recovery copies. The bootloader does not support testing startup counts, devices that cannot be restored or have insufficient capacity, and therefore cannot claim to support secure A/B updates.
