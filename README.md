# Velox OS

**Rust 构建系统，Web 构建生态。**

Velox OS 是一个面向 ARM64 手机的独立移动操作系统项目。我们希望前端开发者能用熟悉的 React 和 TypeScript 开发应用，离线安装到手机上，并通过统一的系统 API 使用相机、文件和通知等能力。

> **[Velox OS v0.1.0 已发布](https://github.com/619dev/velox-os/releases/tag/v0.1.0)** · QEMU ARM64 开发版 · 连续 10 轮冷启动验收通过。当前仅用于模拟器测试，不能刷入手机。

> **[Velox OS 0.2 已冻结](docs/02-m7.md)** · QEMU ARM64 连续 30 轮冷启动，一加 12 经 ADB 实时触摸验收通过。[冻结清单](docs/release-0.2.json) · [验收记录](docs/02-m7-verification.txt)。下方下载仍为已发布的 0.1。

## 下载与启动

| 文件 | 用途 |
| --- | --- |
| [独立启动包](https://github.com/619dev/velox-os/releases/download/v0.1.0/velox-0.1-arm64.tar.gz) · 约 267 MiB | 离线启动内核、桌面与 Counter 应用 |
| [SHA-256 校验文件](https://github.com/619dev/velox-os/releases/download/v0.1.0/archive.sha256) | 与启动包放在同一目录 |
| [完整验收证据](https://github.com/619dev/velox-os/releases/download/v0.1.0/velox-0.1-evidence.tar.gz) · 约 9.3 MiB | 构建记录、串口日志、计时与截图，按需下载 |

已验证环境为 Linux ARM64 和 QEMU 10.0.13。请准备带图形前端的 `qemu-system-aarch64`、GNU coreutils、tar 和 gzip，预留 3 GiB 客体内存及 10 GiB 解包空间。将校验值与[冻结清单](docs/release-0.1.json)中的 `sha256` 核对后执行以下命令。

```sh
sha256sum -c archive.sha256 &&
tar -xzf velox-0.1-arm64.tar.gz &&
cd bundle &&
./boot
```

按回车解锁，再按回车打开 Counter。选择 Add one 增加计数，按 Esc 返回桌面。退出模拟器后更改会丢弃。锁屏没有密码认证，合成器故障时可能短暂残留旧画面，请勿处理敏感数据。

[详细发布说明](docs/releases/v0.1.0.md) · [无图形前端启动与离线复验](docs/m6.md) · [逐轮验收报告](docs/m6-verification.md)

<img src="docs/screenshots/m6-lock.png" alt="锁屏" width="30%"> <img src="docs/screenshots/m6-home.png" alt="桌面与启动焦点" width="30%"> <img src="docs/screenshots/m6-counter.png" alt="Counter 独立应用" width="30%">

[查看首个独立应用 Counter 的运行截图与操作说明](docs/m4.md#操作)

## 开发里程碑

[M0 开发环境](docs/m0.md) · [M1 最小启动包](docs/m1.md) · [M2 会话服务](docs/m2.md) · [M3 图形桌面](docs/m3.md) · [M4 独立应用](docs/m4.md) · [M5 故障恢复](docs/m5.md) · [M6 交付验收](docs/m6.md)

## 架构设计文档

阶段 0 的设计文档作为 0.1 实施基线。以下文档说明设计约束、待验证的技术方案和后续开发要求。

| 文档 | 阅读重点 |
| --- | --- |
| [0.2 开发计划](docs/plan-0.2.md) | 多点触摸、手势导航、系统界面、中文输入、生命周期与多任务验收 |
| [0.1 开发计划](docs/plan-0.1.md) | 开发环境、工程结构、镜像构建、QEMU ARM64 启动与验收 |
| [系统架构](docs/architecture.md) | 进程边界、启动恢复、应用包、权限、生命周期与更新 |
| [系统 UI 设计规范](docs/ui.md) | 视觉变量、布局、手势、可信界面和无障碍 |
| [SDK 应用接口协议](docs/sdk.md) | API 级别 1、事件、私有存储、附件与授权 |
| [VAPP 应用包协议](docs/vapp.md) | 格式 1、清单、签名、安装事务和互操作样本 |
| [技术选型](docs/technology.md) | 平台、图形、Web 引擎、设备适配与取舍依据 |
| [第一代参考手机](docs/hardware.md) | PinePhone Beta 选型、三机对比、采购与真机验收 |
| [开发规范](docs/development.md) | 模块依赖、Rust 与 TypeScript 规范、接口演进和交付检查 |
| [验证计划](docs/validation.md) | 阶段验收、故障测试、性能目标和测量方法 |

## 首个目标

在一款 ARM64 参考手机上，从开机进入自研桌面，安装并运行一个独立的 React 应用。用户可以通过手势切换应用，在系统回收进程后恢复工作。即使应用卡死，用户仍能返回桌面。

第一代会用一个离线笔记应用验证这条路径。开发者能否仅凭公开文档完成打包、安装、调试和更新，是判断平台是否可用的重要标准。

## 十项设计决策

1. 项目暂名 **Velox OS**。
2. 主要面向 **ARMv8-A 的 64 位执行状态 AArch64**。
3. 第一代以 **Debian Stable 最小化用户空间**和 **Linux LTS 内核**为基础。
4. 自研系统核心组件优先使用 **Rust**，沿用成熟的内核、驱动和必要的底层库。
5. 不支持 Android APK，不引入 ART 或 Android 应用兼容层。
6. 官方应用开发工具链首选 **TypeScript 和 React**。
7. 以 Web 标准为应用基础，系统 API 与框架解耦，支持 Vue、Svelte 等框架接入。
8. 使用原生 Rust 构建桌面、窗口合成器、全局手势等关键交互。
9. 参考 Android 的 API 覆盖范围和 iOS 的资源管理理念，独立设计接口、权限和应用生命周期。
10. 第一代聚焦一款参考设备，打通从应用开发、分发到运行和更新的完整流程。

## 系统架构

| 层级 | 主要职责 |
| --- | --- |
| 应用与 Velox SDK | 提供框架无关的 TypeScript 接口、官方 React 示例和 UI 组件 |
| Velox Runtime | 加载本地 Web 应用，隔离应用数据，将系统能力请求转交给对应服务 |
| Velox Shell | 管理窗口合成、桌面、锁屏、多任务、全局手势和可信权限弹窗 |
| Velox Core | 管理应用包、进程、权限、通知、后台任务和系统更新 |
| Velox HAL | 为显示、音频、相机、传感器、电源和蜂窝通信提供统一硬件接口 |
| Linux 与 Debian 基础系统 | 提供内核、驱动、基础服务和构建系统镜像所需的软件包 |

### 应用如何使用系统能力

应用包格式暂定为 `.vapp`，包含应用清单、本地 Web 资源、图标和签名，可选用 WebAssembly。应用清单描述身份、版本、入口、SDK 要求和所需权限。系统为每个应用分配独立的数据目录和安全上下文。

以在笔记中插入照片为例，应用通过 SDK 请求相机访问。系统服务核对调用方身份、清单声明和当前授权，必要时由 Shell 显示授权弹窗。用户拒绝后，应用应保留笔记内容，并允许继续编辑。授权检查由系统服务执行，不能依赖应用侧的 JavaScript。

### 系统如何保持响应

- **交互隔离**：全局手势与窗口合成独立于应用的 JavaScript 事件循环。应用无响应时，用户仍可切换或关闭它。
- **状态恢复**：应用在编辑过程中持续保存必要状态。系统可以冻结后台应用，在内存紧张时回收进程，下次启动时由应用恢复已保存的内容。
- **后台执行**：音乐、导航、传输等任务通过受控接口申请运行时间。普通应用由系统统一处理推送和唤醒。
- **故障恢复**：关键服务应能独立重启。系统更新计划采用签名镜像、A/B 分区和失败回滚，单独验证用户数据的版本兼容性。

## 技术验证

以下组件仍在评估，最终选择以参考设备上的测试结果为准。

| 方向 | 候选方案 | 重点验证 |
| --- | --- | --- |
| 图形与输入 | Wayland、Smithay、Mesa、libinput | 硬件加速、触摸延迟、动画帧时间和中文输入 |
| 应用运行时 | 优先评估 WPE WebKit，以 Chromium 作对照 | 网页兼容性、冷启动、多应用内存、视频功耗和安全更新 |
| 应用隔离 | Linux namespaces、seccomp、cgroups v2 | 跨应用访问限制、资源配额、冻结与恢复 |
| 硬件服务 | PipeWire、libcamera、ModemManager | 音频路由、相机成像、蜂窝数据和通话 |
| 系统更新 | RAUC 等镜像更新方案 | 更新中断、启动失败、回滚和数据完整性 |

## 开发路线

| 阶段 | 验收目标 |
| --- | --- |
| 0 · 设计与选型 | 确定参考设备，记录启动链、驱动和固件依赖，定义应用包、权限、生命周期与测试方法 |
| 0.1 · 系统启动 | 在 QEMU ARM64 中从独立镜像启动，进入 Rust 桌面并打开窗口 |
| [0.2 · 移动交互](docs/plan-0.2.md) | [M0 基线](docs/02-m0.md) · [M1 触摸与四向重排](docs/02-m1.md) · [M2 系统手势导航](docs/02-m2.md) · [M3 自适应系统界面](docs/02-m3.md) · [M4 中文输入与草稿](docs/02-m4.md) · [M5 生命周期与恢复](docs/02-m5.md) · [M6 多任务管理](docs/02-m6.md) · [M7 交付冻结](docs/02-m7.md) · QEMU ARM64 与一加 12 实时输入 |
| 0.3 · 应用开发 | 用 SDK 打包、安装和更新离线笔记应用，验证权限拒绝、进程回收、状态恢复和应用崩溃 |
| 0.5 · 参考手机 | 在真机上复现上述流程，验证 GPU、网络、音频、相机、休眠唤醒和待机功耗 |
| 0.8 · 日常使用 | 验证蜂窝网络、通话、短信、定位、推送、系统升级与回滚 |
| 1.0 · 首个稳定版 | 发布一款参考手机的系统镜像、兼容性清单、稳定 SDK、开发文档与安全更新计划 |

## 硬件与生态边界

支持 ARM64 指令集并不意味着能在任意 ARM64 手机上启动。第一代开发目标选定为 [PinePhone Beta Edition with Convergence Package](docs/hardware.md)（PPHONE-BE2，v1.2b，3 GB + 32 GB）。优先从 microSD 启动，保留 eMMC 作为原系统对照。GPU 加速、休眠、相机和 VoLTE 均待实测。

放弃 Android 应用兼容意味着需要独立建立应用生态。第一批应用将来自自研工具、可安装的 Web 应用和通过 SDK 迁移的前端项目。支付、银行、即时通信等服务能否提供完整功能，取决于服务商支持，不能仅凭网页可访问就视为兼容。

## 设计参考

- [Debian ARM 移植](https://wiki.debian.org/ArmPorts/) 与 [Linux 内核 Rust 架构支持](https://docs.kernel.org/rust/arch-support.html)
- [System76 COSMIC 桌面](https://support.system76.com/support/pop-basics/)
- [WPE WebKit 开发资料](https://wpewebkit.org/developers/)
- [Android 进程与应用生命周期](https://developer.android.com/guide/components/activities/process-lifecycle?hl=zh-cn)

## 开源许可

Velox OS 采用 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) 开源。第三方组件保留各自的许可证。
