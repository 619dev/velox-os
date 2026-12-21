# 0.3.0-rc.1 download verification

[中文](../../../releases/rc1-check/README.md) · [Documentation](../../README.md)

2026-12-19 (UTC+8) Rechecked [GitHub Pre-release](https://github.com/619dev/velox-os/releases/tag/v0.3.0-rc.1), tag commit a72a0f5. **Attachments are complete; SDK and signature processes have been passed. However, the default GTK initialization failed.** The application can be used after adjusting the window settings on the local machine. It is recommended to re-accept the application after corrections are made; do not freeze the process based on this result. The original tags, attachments, and independent signing documents remain unchanged.

[Verification and serial port details](../../../releases/rc1-check/checks.txt) · [Report file digest](../../../releases/rc1-check/SHA256SUMS) · [Public startup instructions](../v0.3.0-rc.1.md) · [Independent verification plan](../../03-review/README.md)

## 1. Inputs and isolation

To create a new empty directory, execute the following command. All five inputs come from GitHub. First, compare the byte size of each attachment with the SHA-256 hash values, using the GitHub API’s size and digest functions. Then, verify the archive. The system also compared these values with the [previously published candidate digests](../../03-m7-delivery.md). Digests from the same distribution channel do not provide independent authentication.

```bash
set -eu
gh release download v0.3.0-rc.1 --repo 619dev/velox-os --dir files
(cd files && shasum -a 256 -c SHA256SUMS)
for name in developer review evidence; do tar xzf "files/$name.tar.gz"; done
for dir in developer docs evidence; do (cd "$dir" && shasum -a 256 -c SHA256SUMS); done
```

| Attachments | Observed |
| --- | --- |
| SHA256SUMS | 325 bytes, covers four archives; all match each other |
| system.tar.gz | Decompresses in an empty Linux directory. Matches Image, initrd.img, and root.raw individually. Both development and release trust tables are empty. |
| developer.tar.gz | 2953 items passed, CLI executable, 4 public sample packages passed verification |
| review.tar.gz | 11 items passed; implementation plans, key processes, 26 lists, and signing templates are available for reading |
| evidence.tar.gz | 71 items passed, including stage records, delivery logs, and simulation screenshots |

This script uses the host account macOS ARM64. It creates a new HOME directory, project files, uv cache, and virtual environment. During the preparation phase, it downloads attachments via network, preheats the new cache using the uv.lock file from the downloaded packages, and installs GTK, Xvfb, xdotool, and xauth in the Debian ARM64 builder. Subsequently, it performs offline synchronization, building, signing, and package verification using macOS with a network-off mode sandbox. In Linux, a new container and network-off parameters are used per iteration, with no network interfaces available for the guest system. No original images, SDKs, test identities, or old data disks are reused. Local test frameworks and host tools are also reused. The author decided to re-download and re-test the configuration, without changing personnel or creating a separate OS account.

## 2. Default boot blocker and comparison

Debian ARM64, QEMU 10.0.13, virt-9.2, TCG, 2 cores, 3072 MiB, GTK, Xvfb 1280×1800×24. Initially, only the system packages and test output directories are mounted for download. The original `./start` is extracted and executed in an empty directory within the container. Additionally, unmodified system files that have passed verification are exported for use in isolation tests.

| Round | Window and Operations | Results |
| --- | --- | --- |
| gtk | Default GTK window, 640×505 | Booted using kernel and systemd. The compositor reported a "missing portrait mode" issue. The display service triggered a restart, but it didn’t reach the desktop yet. Subsequent restarts of the guest operating system were also triggered. |
| resize | Original launcher; adjusts the size to 720×1465 when booting a new disk | Appears on the lock screen and desktop. No normal shutdown mark is created upon exit; logs are skipped during read-only disk checks, and the test is not considered fully completed. |
| resize2 | Make the same adjustments. Press Enter to unlock, and select Power Down from the Machine menu. | The guest is expected to arrive at Home in approximately 36.43 seconds. At 54.44 seconds, Power down was reached. QEMU successfully exited the process, and e2fsck -fn passed through successfully. |

The compositor requires a resolution of 720×1440 in [KMS mode selection](../../../../shell/src/bin/compositor/kms.rs). No matching mode is available in the default window. The impact of different window sizes on the display mode has not been verified in other desktop environments. Results from cold starts without a window cannot cover this GTK issue.

**Temporary adjustment:** In this X11 environment, the menu bar occupies 25 pixels. After starting the system, the client area is adjusted to 720×1465, resulting in a display area of 720×1440. When using a separate X display and running only one QEMU, the following command can be executed in another terminal. The height or width of the menu should be adjusted accordingly. After triggering throttling, restart from a new test copy.

```bash
win=$(xdotool search --sync --onlyvisible --name QEMU | head -1)
xdotool windowsize "$win" 720 1465
```

<img src="../../../releases/rc1-check/home.png" width="32%" alt="Desktop after resizing the window with the original start script">

## 3. SDK, signing, installation and restart

Node 26.15.0, pnpm 10.28.2, uv 0.11.6, CPython 3.13.13. Created two React projects and one Vue project based on the documentation in the review package. Modified the titles and versions; completed init, build, public, index, check, sign, pack, trust, verify operations offline. Two pairs of temporary Ed25519 keys were generated using OpenSSL; the private keys were transmitted only through process memory and pipes. K1 signed three import packages, while K2 signed the React v2 package for comparison purposes. Four rejections due to unregistered signatures, invalid scopes, and revocation policies were classified as UNTRUSTED_SIGNER. No key rotation exercises were performed during this round.

The application testing involves registering a system copy with ID K1 and two application IDs. It also includes reading back policies and checking the file system. A single read-only import disk is arranged in the order 1, 2, 3. This scenario uses QEMU without a window, along with an external QMP driver for desktop and touch operations. The disk is created using the downloaded volume.py script. The GTK startup is handled separately. No source code or development servers are connected to the guest.

| Batch | Results |
| --- | --- |
| journey | Check the version of org.example.review v1 for installation; check the signature of v2 for updates; install org.example.reviewvue v1. Verify the version, first frame, handshake, and closure processes separately, then switch back to React v2 |
| restore | Restart from the data disk copy after shutdown. Both applications are launched, and they switch to native tasks and return to the foreground respectively. |
| reject | Rebooting again. Importing React v1 and repeating v2 still results in VERSION_CONFLICT. The original v2 can be reopened. |

All three cycles were completed with normal shutdown. The file system check was successful. The SHA-256 checks for the output disk in the previous cycle and the input disk in the next cycle were consistent. After three shutdowns, the installation status digest remained the same, with sequence number 3. Two applications were retained, and the recorded package digests matched the signed identities. Details can be found in the checks.txt file for each cycle. No reruns of the historical 30-cycle cold start, mobile device input, or full set stability testing were performed.

<img src="../../../releases/rc1-check/R1.png" width="23%" alt="React v1"> <img src="../../../releases/rc1-check/R2.png" width="23%" alt="React v2"> <img src="../../../releases/rc1-check/V1-returned.png" width="23%" alt="Vue restored to the foreground"> <img src="../../../releases/rc1-check/downgrade.png" width="23%" alt="Downgrade rejected">

## 4. Delivery improvements

1. **Block.** Ensures that the initial display mode is available under default GTK settings. The next candidate requires downloading a new package, without manual adjustment of the window state. This can be achieved by locking the screen, unlocking the screen, switching to the desktop, shutting down the system, or restarting the device from a persistent disk. It also ensures that the window state is restored when there is no window present.
2. The materials still bear the annotation "No public release available". Some historical reports also state that they were not published. It is necessary to distinguish between the state of historical builds and the current pre-release status. The documentation within the SDK is early snapshots; please refer to the review packages for guidance on release procedures.
3. The offline documentation contains references to files outside of the package. For example, in developer/docs/sdk.md, there are references to architecture.md, as well as release-0.2.json from the verification project. It is recommended that necessary reference materials be added, or that external links and versions be indicated in the repository. The core steps can be carried out according to the existing manual instructions. However, it is still necessary to prepare Python dependencies and a GTK environment.
4. In the future, the default GTK implementation and disk checking mechanisms after abnormal exits should be included as part of the release requirements. This modification does not apply to already released attachments, and therefore does not warrant signing as an independent developer or key management reviewer.
