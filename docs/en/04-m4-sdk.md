# 0.4 M4 · Device API migration

[中文](../04-m4-sdk.md) · [Documentation](README.md)

## Upgrading from 0.3

Retain VAPP format 1, bridge protocol 1.0 and the existing installation directory. Apps without device requirements can keep their manifests, signatures and databases. For a new version that uses devices, increment versionCode and add battery.read and sensors.accelerometer to permissions before signing. This release asks for a single combined grant covering battery and motion data. If either declaration is missing, the call returns NOT_DECLARED. Never request these permissions just to detect support.

It is important to check whether session.capabilities.operations lists device.request, device.release, battery.snapshot, sensors.subscribe, sensors.drain, and sensors.cancel simultaneously. If the new SDK encounters missing items from the old host, it will return UNSUPPORTED locally. Older version packet verifiers may directly reject new permission declarations. Therefore, it is still necessary to provide installation packages for older versions that do not include device capabilities. Any failures should not trigger automatic retries for authorization.

## Request access only after user activation

Call session.request("device.request", {}) in React's click handler or Vue's click event. It is forbidden to trigger the panel during mounting, resuming, timer operations, or rendering. Users can allow this front-end access, deny it, or cancel it. Neither handle nor stream should be cached in browser storage, logs, URLs, or persistent records.

| SDK Operations | Parameter | Results |
| --- | --- | --- |
| device.request | Empty object | Based on the conversation handle and source categorized by capabilities |
| battery.snapshot | handle | Percentage percent, External power supply powered, Charging status state, Sampling time at, Age age, Expired indicator expired, Device generation generation |
| sensors.subscribe | handle, hz | stream, actual receiving hz, generation. Updates the subscription frequency and replaces the token |
| sensors.drain | handle, stream | Number of discarded lost and bounded frames; empty array indicates no new frames yet |
| sensors.cancel | handle, stream | Subscription cancellation completed. Can be canceled again if re-subscription is not yet required |
| device.release | handle | Actively releases the entire authorization and turns off the proxy |

Each web account is authorized to use one motion stream at a time. Options are 10, 25, or 50 Hz. All times are decimal strings representing monotonic nanoseconds within the service; they cannot be compared across services. The three axes include gravity, with units of m/s². The natural directions are X to the right, Y upward, and Z outward. Screen rotation does not affect the axes. Parameters accuracy, percent, and powered are set to -1 to indicate unknown values. Data from "Controlled" source must be clearly marked as diagnostic data and should not be used for real-time power notifications. If callback after each batch is required, use [watchMotion](../../sdk/core.ts). This function serializes the data and returns it asynchronously through an cancel function. Call this function when unloading the framework to release the authorization.

## Termination and errors

Listen for notifications of device.request being revoked using session.onRevoked. Immediately clear the UI readings, stop the timer, and discard any incomplete results. Synchronize the cleanup of local state when the focus or visibility of session.app.subscribe changes. Once the application exits the foreground, locks the screen, freezes, processes are reclaimed, or updates/uninstalls, the original credentials can no longer be used. Wait for new user actions after recovery.

| Errors | Applied Solutions |
| --- | --- |
| NOT_DECLARED, UNSUPPORTED | Hide the entry point, provide compatibility features, or indicate that an upgrade is required |
| DENIED, CANCELLED, NOT_FOREGROUND | Stop this operation; keep the content available |
| UNAVAILABLE, DISCONNECTED, TIMEOUT | Indicates that the device is unavailable or has a connection issue; manual retrying is recommended. |
| EXPIRED | Old credentials are discarded, and streams are not automatically restored |
| BUSY, LIMIT_EXCEEDED | Prioritize terminating requests in progress to avoid unbounded retries |
| INVALID_ARGUMENT | Check parameter types and frequencies; do not send error requests repeatedly |

For the complete types, please refer to [contracts.ts](../../sdk/contracts.ts). Applications cannot directly connect to the system bus, select other application identities, send decisions to the authorization panel, or provide device paths.
