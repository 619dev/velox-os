# QEMU ARM64 boot profile

[中文](../../../../platform/qemu-arm64/boot-profile.md) · [Documentation](../../README.md)

## 0.2 M1 development configuration

The current source code is built using a keyboard, with the virtio-multitouch-pci added next to the absolute pointer. By turning the F6 button clockwise by one step, the physical scan output remains at 720 × 1440, while the application viewport switches between 360 × 720 and 720 × 360 logical pixels. The emulator front end must be able to send multi-touch events; a standard VNC mouse only covers the pointer path. The following 0.1 step applies to existing archives.

## 0.1 baseline

Unpack the package on Linux machines equipped with QEMU 10.0.13, GNU tar, gzip, and sha256sum. Please reserve 8 GiB of space for storage. This package is intended for use in emulators only; it should not be used to transfer software onto real phones. The packages.txt file within the package lists the system package version. The license files are located in the /usr/share/doc directory.

After entering the bundle, run `./boot`. The launcher will first verify the digest, use a temporary write layer, and exit after discarding all changes. If a verification error occurs, re-pack the bundle. There is no default login password. M1 and M2 only have serial ports. M3 to M5 default to using the host QEMU's graphical frontend; corresponding GUI backends need to be installed. If no graphical environment is available, set VELOX_VNC to the absolute path of the Unix socket in the user's private directory, and use a VNC viewer that supports local sockets for connection. Do not open public network ports directly.

M3: Press Enter to unlock the screen after the lock screen appears for the first time. Use Tab and arrow keys to move the focus, press Enter or Space to confirm, or Esc to return to normal mode or lock the screen. The desktop toolbar allows you to activate or deactivate interface probes, switch themes, view system information, and unlock the screen. In M4 and M5, the first entry is replaced with "Counter". Click or press Enter to open the menu, press Enter or Space to execute the current action, use Tab to switch between options, and Esc to close the menu. exiting from normal mode will terminate the emulator process. Settings are not saved currently.

Automatic acceptance uses `./boot --verify`. After the M1 and M2 self-checks, the system shuts down automatically. The M3 to M5 will first re-check the basic services, then open the local display.sock to wait for input. For manual acceptance, use the VNC viewer to connect to the socket; complete the verification via the desktop interface using F12, and then shut down the system. Full keyboard and pointer injection, as well as screenshot verification, are performed by the tools/m3/m3 verify, tools/m4/m4 verify, or tools/m5/m5 verify in the repository. The VELOX_QMP can specify a private QMP Unix socket path.

The startup parameters are determined by the boot parameter. The options used are virt-9.2, GICv3, TCG; dual-core processor with Cortex-A57 processor, 3072 MiB of memory; no network card; PL011 uses standard input/output. The Image and initrd.img files are loaded directly. The entire disk /dev/vda is formatted as ext4; read-only mode is used first, then writing is allowed. Options from M3 to M5 enable VirtIO GPU 720 × 1440 resolution for vertical display; VirtIO keyboard and absolute pointer support are also available. The development validation package does not provide any guarantees regarding production safety.

The M5's tools/m5/m5 faults function only for independently developed objects, and are used to terminate processes actively. For normal use, simply run./boot. When the desktop reaches the restart limit, a protection screen will be displayed. The development package allows reloading after exiting the emulator; however, any temporary writes will be lost.

## Velox OS 0.1 · M6

Prepare qemu-system-aarch64 10.0.13, sha256sum, tar, gzip and a graphical QEMU backend on Linux ARM64. In the archive directory run `sha256sum -c archive.sha256` followed by `tar -xzf velox-0.1-arm64.tar.gz && cd bundle && ./boot`. Allow 10 GiB for extraction. Without graphics, use VELOX_VNC as described above. Acceptance uses local Unix sockets for VNC and QMP with TCP disabled. Follow M4 for desktop and Counter controls. Normal mode discards writes on exit. In acceptance mode return home and press F12 to shut down cleanly. Routine M6 checks inspect session state without killing services.

Only for development and testing with QEMU. There is no password authentication for screen locking; if the compositor fails, the previous frame may remain temporarily. This is a single application, in English, with a fixed vertical screen orientation. It cannot be overwritten on the mobile device. The Velox code is licensed under LICENSE; the Rust components are licensed according to the crates.txt file. Information on system component versions can be found in packages.txt. The copyright for Debian components can be found in the virtual machine directory /usr/share/doc/<package_name>/copyright. Source code and build instructions can be found at https://github.com/619dev/velox-os and docs/m6.md.
