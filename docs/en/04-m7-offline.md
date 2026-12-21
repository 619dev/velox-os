# 0.4 M7 · Offline delivery guide

[中文](../04-m7-offline.md) · [Documentation](README.md)

The scope is limited to the ARM64 emulator. Regular packages do not include mobile device collectors, diagnostic switches, or developer licenses. Do not write to the mobile device's partition. The test public key used for experimentation is only registered in a temporary system copy.

## Running the standard system

1. Preparing Linux ARM64, Bash, GNU tar, gzip, coreutils, Python 3, util-linux, e2fsprogs, and QEMU 10.0.13 with GTK support. It is recommended to have at least 8 GiB of memory on the host; reserve 12 GiB of disk space for single decompression. GTK requires a functional graphical session. Automatic testing without a desktop environment requires Xvfb, xauth, and xdotool, or direct use of windowless mode.
2. Verified via trusted sources using SHA256SUMS. Run `sha256sum -c SHA256SUMS` in the attachment directory. Proceed only after all operations are successful. Decompress the files using `mkdir os && tar xzf system.tar.gz -C os && cd os` into a writable empty directory. Execute `sha256sum -c components.bundle && sha256sum -c SHA256SUMS`. The files listed in the component list are located in the guest root partition.
3. Run `./start`, keep the default window open, wait for the screen to lock, press Enter to unlock, press Tab four times then Enter to enter the settings menu. Use the QEMU menu's "Power Down" option to shut down the system. Wait until the serial port displays `reboot: Power down`, and the process exits. Use a snapshot for the root disk; create the data.raw file on the application disk during the first run. Check the image and application disk every time the system is started. Computing digests for the 8 GiB root disk takes some time.
4. For headless testing run `VELOX_TEST_QMP=1 ./start --headless` in a private directory. Connect a local QMP client to control, negotiate qmp_capabilities, send input using send-key and finish with system_powerdown. Never expose the control socket over a network or run a second instance on the same disk.
5. After shutting down the system via `e2fsck -fn data.raw`, return to 0 and use `cp --sparse=always data.raw backup.raw` to create an independent backup. Also, record a digest of the process. In case of errors, save the original disk and logs, and stop writing data. To revert to the old package, create a new directory. Verify the old package and the corresponding version of the backup, then restore the data on the new copy. Do not allow the old system to write data to the 0.4 drive directly.

## Offline verification for developers

The build process uses the preheated macOS ARM64 environment. Please install Node 26.15.0, uv, and Python 3.13.13 in advance. During network preparation, execute the following uv sync command on the same platform (without --offline), and keep the uv cache intact. pnpm 10.28.2 and its store are provided along with the SDK. Other native frontend dependencies for different platforms need to be preheated separately. After downloading the files offline, execute the command from the new directory:

```bash
tar xzf developer.tar.gz
cd developer
shasum -a 256 -c SHA256SUMS
UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
export npm_config_offline=true
(cd sdk && ../out/03m0/web/node_modules/.bin/pnpm install --offline --frozen-lockfile --ignore-scripts --store-dir ../out/03m0/store)
bash motion
for f in out/04m4/media/*.vapp; do
  tools/03-m3/vapp verify "$f" out/04m4/developer.json
done
```

Each time the motion script is executed, two temporary Ed25519 identities are generated. The private keys are used only within the process, while the public keys are written to the out/04m4/developer.json file. 1 and 2 refer to the initial and upgraded versions of the React framework, respectively. 3 refers to the Vue framework. The initial version does not declare any device capabilities. The upgraded version and Vue require the battery.read and sensors.accelerometer functions. Do not use these test identities to release your applications. The templates and compiler follow the fields defined in version 0.3. The capabilities are specified in the contracts.ts and core.ts files of this package.

## Compatibility and licensing

| Input | Behavior and Boundaries |
| --- | --- |
| 0.3 VAPP 1, Notes | Retain the application identity and original signature. Back up the data before migration. The old application no longer has permissions for new devices. |
| 0.4 React / Vue | Authorizations for native system interfaces. Reapplication is required after revocation or disconnection. Common QEMU allows returning to UNAVAILABLE when physical devices are missing. |
| OnePlus 12 | Experimental API for standalone Android devices, available only for battery and acceleration monitoring. Direct compatibility with manufacturer's HAL layers has not been confirmed. Does not support running APKs. |
| Diagnosis Package | Only for isolation testing purposes. Contains test inputs and diagnostic interfaces. Not intended for use in regular systems. |

The source code for Velox is distributed under AGPL-3.0 LICENSE. Please refer to the archived LICENSE file for more details. Information on Debian component names, versions, and architectures can be found in packages.txt. Licenses for individual software packages can be found in the /usr/share/doc directory, while additional licenses are listed in /usr/lib/velox/wqy-copyright. Dependencies related to Chromium, fonts, Rust crates, npm, and Python remain under their respective licenses. It is necessary to review the source code and relevant declarations before any public redistribution takes place.

## v0.4.0-rc.2 contracts and offline materials

After verifying the attachment, extract contracts.tar.gz into a empty directory. In the extracted directory, execute `bash tools/04-m7/check-contracts`. It is required that the Linux ARM64 builder specified in tools/04-m0/builder.id is already installed in Docker. The script disables networking and mounts the contract package in read-only mode. Then, verify the protocol and output files. Next, configure the compilation with diagnostic settings and run the HAL test. If the process succeeds, the line reading HAL contract PASS will be displayed. There is no need to retrieve the source code from the repository again.

Extract evidence.tar.gz separately for a snapshot of tracked sources and documentation. Open docs/releases/v0.4.0-rc.2-check/README.md at the root for results and run `python3 tools/04-m7/check-links.py` to check local references. External websites and GitHub downloads require connectivity. See review/REVIEW.md in review.tar.gz for test order and interruption recovery. The SDK retains its original setup instructions. Follow this standalone guide for verification.
