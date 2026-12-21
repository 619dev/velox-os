# 0.5 M5 · Web app integration

[中文](../05-m5-sdk.md) · [Documentation](README.md)

## Upgrade from API 1

Keep VAPP format 1, the app ID and signing identity. Increment versionCode. Set minApi and targetApi to 2 when adding audio or network declarations. Older packages may retain API 1 and empty origins. camera.capture grants a single shot only. Live pixels, microphone access and video are unavailable. End sessions before upgrading. Require a user action for each operation and never persist handles.

Follow the [signing example](../../tools/05-m5/sign.py). Declare only necessary permissions. With network.request, origins must contain exactly one HTTPS origin. Otherwise leave it empty. Use dot-separated lowercase alphanumeric labels and at most 52 characters per origin. The only test port is on velox.test:8443. Production also requires administrator [M3 policy](05-m3.md). Signed declarations cannot relax that policy.

After connecting a [Session](../../sdk/core.ts), check capabilities.operations individually. The bridge remains at 1.0 and negotiates separately from the install level. Disable unsupported actions with an explanation. Open consent panels only on foreground clicks, never on load, polling or refocus. Allow one panel at a time. Confirmation expires after 120 seconds. Resource handles last up to 60 seconds and can expire earlier on device or network generation changes.

| Declaration | Sequence and limits |
| --- | --- |
| audio.playback | audio.play accepts signed app/ paths only. Samples use 48 kHz mono 16-bit PCM WAV, 46–192044 bytes. Confirm local output and initial 25% volume for a handle. Observe frames and pause state with audio.status or watchPlayback. Use that handle for audio.pause, audio.resume and audio.stop. Unsubscribe and stop separately. |
| network.observe | Get a handle with network.observe. Read guest link state, generation and unknown metering via network.snapshot. Release with network.unwatch. watchNetwork polls every 400 ms, coalesces identical states and supports AbortSignal and repeated cancellation. |
| network.request | network.get takes an origin and a single path segment starting with / followed by ASCII letters, digits, hyphens or underscores. Maximum length is 256 characters. readNetwork wraps network.poll and network.read and calls network.cancel in finally. Require status 200 and at most 1 MiB. Release even after delivery. Arbitrary headers, cookies and redirects are unavailable. |
| camera.capture | Confirm opening, shutter, inspection and sharing in system UI. Only sharing returns a JPEG reference. Read via files.read, optionally save with storage.commit, then call files.release. Revocation preserves previously saved private attachments. |

## Errors

| Code | Action |
| --- | --- |
| UNSUPPORTED, UNAVAILABLE | Check host operations, devices and policy. Disable missing capabilities. |
| NOT_DECLARED, INVALID_ARGUMENT | Correct declarations, resources or arguments before retrying. |
| DENIED, CANCELLED, NOT_FOREGROUND | Restore the previous view and wait for a user action. |
| BUSY, TIMEOUT | Stop waiting. Let the user retry without repeated prompts. |
| EXPIRED, DISCONNECTED | Discard credentials and subscriptions. Reconnect if necessary and wait for a user action. |
| LIMIT_EXCEEDED, QUOTA_EXCEEDED, NO_SPACE | Reduce response size or clear private storage. |
| CONFLICT, STORAGE_OFFLINE | Read the revision again or wait for recovery. Preserve the existing version. |

Network errors can surface as UNAVAILABLE and broker loss as DISCONNECTED. Clear views on onRevoked. Cancel timers, subscriptions and pending requests on unmount. Explicitly release handles and call Session.close on page exit.

## Offline samples

With frozen M0 dependencies, 0.3 frontend artifacts and developer tools, run `bash tools/05-m5/check-sdk` and `bash tools/05-m5/media`. The latter uses sdk/node_modules, out/03m3/venv and icons from out/03m7/frontend-a for [React](../../sdk/media/react-test.tsx) and [Vue](../../sdk/media/vue-test.ts) with [shared logic](../../sdk/media/session.ts). It writes three VAPP files and developer.json under out/05m5/media. Each build generates two temporary keys and exports public keys only. Use a matching clean disk after rebuilding. Never release with test identities.

The primary button steps through playback, observation, HTTPS and capture, releasing after success. The secondary button retains the grant to test the native stop bar and Revoked. These QEMU samples require an isolated test site, virtual sound card and vivid. Standard builds omit the test site.
