# 0.2 ARM64 candidate guide

[中文](../../../../tools/02-m7/guide.md) · [Documentation](../../README.md)

On Linux, use QEMU version 10.0.13, TCG architecture, 2 vCPU cores, and 3072 MiB of RAM. Unzip the package, then enter the directory where the script is located. Execute `sha256sum -c SHA256SUMS`, followed by `./boot`. Press Enter to unlock the graphical window. Use F7 for draft mode, F8 for counting, F9 for listing, F2 for main menu, F3 for recent items, and F10 to lock the screen. When there is no window visible, set VELOX_VNC to the Unix socket path within the private directory. Shut down the machine using the QEMU power button. The root disk is a snapshot; changes made after shutdown will be discarded.

Automated verification can be performed using./boot --verify. Connect to the display.sock file in the current directory, unlock it, and press F12 to request a service check and shutdown. If an exception occurs, recompress the file in a new directory and perform verification again. No network access is required; no mobile device support is available. This tool is intended only for development purposes.
