# Velox OS

[中文](README.md) · [English documentation](docs/en/README.md) · [中文文档](docs/README.md)

Velox OS is an experimental mobile operating system for ARM64 phones. System services run in Rust. You can build apps with React, Vue and TypeScript, sign them and install them offline.

<img src="docs/02-m6/home.png" alt="Home screen" width="30%"> <img src="docs/02-m6/recent.png" alt="Recent apps" width="30%"> <img src="docs/02-m6/list.png" alt="List app" width="30%">

**QEMU ARM64 only. Do not flash a phone.** The sole hardware target is a OnePlus 12 running crDroid 12.11. Native boot remains unverified.

## Try it

On a graphical ARM64 Linux host, download `system.tar.gz` from [v0.4.0-rc.2](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2). Follow the [startup guide](docs/en/releases/v0.4.0-rc.2.md) to verify the [checksums](docs/releases/v0.4.0-rc.2.sha256), extract into an empty directory and run `./start`. Use a separate data disk. Reserve diagnostic builds for isolated tests.

## Development status

[0.7 OnePlus 12 development](docs/en/plan-0.7.md) is at [M1 device and recovery checks](docs/en/07-m1.md). The earlier PinePhone experiment is archived. The [0.6 QEMU baseline](docs/en/06-final.md) is frozen at M22, unsigned and unpublished.

Version 0.5 passed [local integration tests](docs/en/05-m7.md) for audio playback, controlled network requests and single-photo capture. [Independent testing and permission and key reviews](docs/en/05-review/README.md) are pending. The build remains unfrozen and unpublished.

- [Architecture](docs/en/architecture.md) · [Development](docs/en/development.md) · [0.5 plan](docs/en/plan-0.5.md) · [0.6 M22 Guest launch after NV verification](docs/en/06-m22.md)
- [App SDK](docs/en/sdk.md) · [VAPP format](docs/en/vapp.md) · [Media APIs](docs/en/05-m5-sdk.md)
- [Version history and test reports](docs/en/README.md) · [AGPL-3.0](LICENSE). Third-party components retain their own licenses.
