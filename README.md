# Velox OS

[English](README.en.md) · [中文文档](docs/README.md) · [English documentation](docs/en/README.md)

Velox OS 是面向 ARM64 手机的实验性移动操作系统。系统服务使用 Rust，应用可用 React、Vue 和 TypeScript 开发，打包签名后离线安装。

<img src="docs/02-m6/home.png" alt="桌面" width="30%"> <img src="docs/02-m6/recent.png" alt="最近任务" width="30%"> <img src="docs/02-m6/list.png" alt="列表应用" width="30%">

**仅在 QEMU ARM64 中运行，请勿刷机。** 唯一真机目标为运行 crDroid 12.11 的一加 12，原生启动待验证。

## 快速体验

在 Linux ARM64 图形环境中，从 [v0.4.0-rc.2 预发行版](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2) 下载普通包 `system.tar.gz`。按[启动指南](docs/releases/v0.4.0-rc.2.md)核对[摘要](docs/releases/v0.4.0-rc.2.sha256)，解压到空目录，运行 `./start`。使用独立数据盘，诊断包仅用于隔离测试。

## 开发进度

[0.7 一加 12 适配](docs/plan-0.7.md)优先开发[通过 crDroid Recovery 安装的完整 A/B ROM](docs/07-rom.md)。[真机准备记录](docs/07-m1.md)。PinePhone 实验已归档。[0.6 QEMU 基线](docs/06-final.md)冻结于 M22，未签名、未发布。

0.5 已完成音频播放、受控网络请求和相机单拍的[本地集成验收](docs/05-m7.md)。[独立复验与权限、密钥评审](docs/05-review/README.md)待完成，尚未冻结或发布。

- [系统架构](docs/architecture.md) · [开发规范](docs/development.md) · [0.5 计划](docs/plan-0.5.md) · [0.6 M22 核验 NV 后启动第二台客体](docs/06-m22.md)
- [应用 SDK](docs/sdk.md) · [VAPP 包格式](docs/vapp.md) · [媒体接入](docs/05-m5-sdk.md)
- [全部版本与验收记录](docs/README.md) · [AGPL-3.0](LICENSE)，第三方组件沿用各自许可
