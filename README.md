# Velox OS

**Rust 构建系统，Web 构建生态。**

Velox OS 是一个面向 ARM64 手机的独立移动操作系统项目。我们希望前端开发者能用熟悉的 React 和 TypeScript 开发应用，离线安装到手机上，并通过统一的系统 API 使用相机、文件和通知等能力。

> **[Velox OS v0.4.0-rc.2 预发行版](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2)** · QEMU ARM64 开发复验
>
> 新增 Rust 系统服务、D-Bus 通信、统一 HAL 和电池与加速度授权接口。已通过 30 轮冷启动、10 轮同盘重启读回及一加 12 公开 API 转发复验。**仅供模拟器使用，不能刷机。** 外部独立复验、权限与密钥管理评审和正式发布批准仍待完成。

> **[Velox OS v0.2.0 已发布](https://github.com/619dev/velox-os/releases/tag/v0.2.0)** · QEMU ARM64 开发版。新增触摸手势、中文草稿和多任务。已通过 30 轮冷启动与一加 12 实时触摸验收。仅供模拟器运行，不能刷入手机。

<img src="docs/02-m6/home.png" alt="自适应桌面" width="30%"> <img src="docs/02-m6/recent.png" alt="最近任务" width="30%"> <img src="docs/02-m6/list.png" alt="列表应用" width="30%">

## v0.4.0-rc.2 候选版下载

[外部独立复验、权限与密钥评审及发布审批工作包](docs/04-review/README.md) · [验收清单](docs/04-review/cases.csv) · [签署表](docs/04-review/records.md) · [本地模拟复验结果](docs/04-review/simulation/README.md)

[候选版说明与启动步骤](docs/releases/v0.4.0-rc.2.md) · [离线手册](docs/04-m7-offline.md) · [设备接口迁移](docs/04-m4-sdk.md) · [验收报告](docs/04-m7.md) · [rc.2 复验结果](docs/releases/v0.4.0-rc.2-check/README.md) · [rc.2 回下载复验](docs/releases/v0.4.0-rc.2-redownload/README.md) · [rc.1 问题记录](docs/releases/v0.4.0-rc.1-check/README.md)

rc.2 补齐 HAL 契约源码和离线文档链接，修复诊断结果丢失和 USB 重试问题。已有 rc.1 的用户可校验后复用普通包、诊断镜像和 SDK。请更新契约包、复验工具、证据包、离线手册及 SHA256SUMS。

| 用途 | 下载 |
| --- | --- |
| 首次启动 | [普通启动包](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/system.tar.gz) · [SHA256SUMS](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/SHA256SUMS) · [离线手册附件](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/04-m7-offline.md) |
| 应用开发 | [开发者 SDK](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/developer.tar.gz) · [接口契约](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/contracts.tar.gz) |
| 隔离测试 | [诊断包](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/diagnostic.tar.gz) · [复验工具](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/review.tar.gz) · [M0–M7 验收证据](https://github.com/619dev/velox-os/releases/download/v0.4.0-rc.2/evidence.tar.gz) |

Linux ARM64 图形环境中先按[候选版清单](https://github.com/619dev/velox-os/blob/v0.4.0-rc.2/docs/releases/v0.4.0-rc.2.sha256)校验普通包，解压到空目录并运行 `./start`。请使用独立数据盘。诊断包包含测试接口，仅用于隔离复验。一加 12 实验通过 ADB 转发，尚未验证厂商 HAL 直接兼容。

## 历史候选版 v0.3.0-rc.2

> **[Velox OS v0.3.0-rc.2 预发行版](https://github.com/619dev/velox-os/releases/tag/v0.3.0-rc.2) · 0.3 M7 尚未正式冻结**
>
> rc.2 修复 GTK 默认窗口启动问题。[GTK 与无窗口各两轮复验](docs/releases/rc2-check/)均通过。**独立开发者复验及密钥管理评审待完成。** 详见[交付复验报告](docs/03-m7-delivery.md)、[逐轮证据](docs/03-m7-delivery.jsonl)、[本地模拟复验（15 轮通过，非外部签署）](docs/03-review/simulation/)及[独立复验与密钥管理评审方案](docs/03-review/README.md)。

[候选版说明与启动指南](docs/releases/v0.3.0-rc.2.md) · [独立启动包](https://github.com/619dev/velox-os/releases/download/v0.3.0-rc.2/system.tar.gz) · [开发者 SDK](https://github.com/619dev/velox-os/releases/download/v0.3.0-rc.2/developer.tar.gz) · [复验材料](https://github.com/619dev/velox-os/releases/download/v0.3.0-rc.2/review.tar.gz) · [验收证据](https://github.com/619dev/velox-os/releases/download/v0.3.0-rc.2/evidence.tar.gz) · [SHA-256](https://github.com/619dev/velox-os/releases/download/v0.3.0-rc.2/SHA256SUMS)

[离线环境与启动步骤](docs/releases/rc2-offline.md) · [rc.1 问题记录](docs/releases/rc1-check/)。直接运行 `./start`，无需调整窗口。关机请使用 Machine → Power Down。

仅供 QEMU ARM64 开发复验，不能刷机。请先校验归档，使用独立数据盘。普通系统未登记测试公钥，开发者需在副本中按复验手册登记。稳定版用户请继续使用 v0.2.0。

## v0.2.0 下载与启动

| 附件 | 用途 |
| --- | --- |
| [velox-0.2-rc-arm64.tar.gz](https://github.com/619dev/velox-os/releases/download/v0.2.0/velox-0.2-rc-arm64.tar.gz) | 约 270 MiB，内含内核、initrd、根盘、启动脚本、组件清单与许可 |
| [archive.sha256](https://github.com/619dev/velox-os/releases/download/v0.2.0/archive.sha256) | 启动包校验文件 |
| [velox-0.2-evidence.tar.gz](https://github.com/619dev/velox-os/releases/download/v0.2.0/velox-0.2-evidence.tar.gz) | 约 20 MiB，包含逐轮结果、模拟器串口日志、截图、构建清单及实时触摸审计摘要 |
| [evidence.sha256](https://github.com/619dev/velox-os/releases/download/v0.2.0/evidence.sha256) | 证据包校验文件 |

请下载启动包和 archive.sha256，放在同一目录。文件名中的 0.2-rc 沿用[冻结清单](docs/release-0.2.json)指定的 A2 原包，SHA-256 与验收时一致。

已验证 Linux ARM64、QEMU 10.0.13、TCG、2 vCPU 和 3072 MiB 客体内存。准备带图形前端的 qemu-system-aarch64、GNU coreutils、tar 和 gzip，预留至少 10 GiB 解包空间。

```sh
sha256sum -c archive.sha256 &&
tar -xzf velox-0.2-rc-arm64.tar.gz &&
cd bundle &&
sha256sum -c SHA256SUMS &&
./boot
```

进入锁屏后按回车解锁。按 F7 打开草稿，F8 打开计数器，F9 打开列表。F2 回桌面，F3 打开最近任务，F5 切换三键，F6 旋转，F10 锁屏。使用 QEMU 电源按钮关机。系统盘使用临时快照，关机后更改丢弃。锁屏无密码认证，请只使用测试数据。

[发布说明](docs/releases/v0.2.0.md) · [操作指南](docs/02-m6.md) · [离线复验](docs/02-m7.md) · [逐轮记录](docs/02-m7-verification.txt) · [旧版 v0.1.0](https://github.com/619dev/velox-os/releases/tag/v0.1.0)

## 开发里程碑

**0.5 · [音频、网络与相机开发计划](docs/plan-0.5.md)** · [M0 可行性与输入冻结通过](docs/05-m0.md)。QEMU ARM64 已验证音频回录、隔离网络和虚拟相机，一加 12 完成只读调查。

[0.5 M1 服务框架与统一 HAL 验收通过](docs/05-m1.md)。音频、网络和相机已在 QEMU ARM64 中独立运行，验证了受控数据传输、权限隔离与故障恢复。

[0.5 M2 Linux 音频服务验收通过](docs/05-m2.md)。普通构建已接入 ALSA，QEMU ARM64 连续播放 30 分钟无欠载，数字回录、焦点切换和驱动重连验证通过。

[0.5 M3 网络管理与受控请求](docs/05-m3.md)。QEMU ARM64 隔离站点 100 次 HTTPS GET 内容一致，另完成断链、撤权、普通服务空闲流量检查及 10 次无网卡启动。普通构建默认未配置公网访问。

[0.5 M4 系统相机与拍摄界面通过虚拟设备验收](docs/05-m4.md)。QEMU ARM64 已验证 V4L2 vivid 采集、可信桌面确认、四向 JPEG、15 分钟预览和故障恢复。

[0.5 M5 应用权限与原生授权](docs/05-m5.md) · [TypeScript SDK 接入指南](docs/05-m5-sdk.md)。React 和 Vue 签名应用各完成 10 轮音频、网络与相机调用，覆盖拒绝、撤权、冻结、回收、锁屏和跨应用凭据隔离。

[0.5 M6 一加 12 公开接口实验](docs/05-m6.md)。通过 USB ADB 验证短音输出、手机网络状态和后置单拍，每项 3 轮独立配对。三项共通过 60 次故障测试。手机保留 Android，Velox 运行在 QEMU ARM64 中。

[0.5 M7 本地交付验收通过](docs/05-m7.md) · [离线启动与回退](docs/05-m7-offline.md)。完成 30 次冷启动、10 次同盘重启、备份恢复、连续两小时负载及一加 12 共 60 次故障复验。尚未正式冻结或发布。

**0.4 · [M7 本地交付复验通过](docs/04-m7.md)** · [离线手册](docs/04-m7-offline.md) · [候选版校验清单](https://github.com/619dev/velox-os/blob/v0.4.0-rc.2/docs/releases/v0.4.0-rc.2.sha256)。QEMU ARM64 完成 30 轮冷启动和 10 轮持久盘读回，一加 12 通过三轮公开 API 实时转发测试。尚未正式冻结或发布稳定版，未验证厂商 HAL 直接兼容。

**0.4 · [M6 两小时压力测试与旧应用回归通过](docs/04-m6.md)** · [系统服务、IPC 与统一 HAL 开发计划](docs/plan-0.4.md)。以电池和加速度为首批能力，用一加 12 原厂系统验证公开接口和可选厂商适配，不刷机、不引入 APK 兼容层。

**0.3** · [Web 运行时、SDK、VAPP 与离线笔记开发计划](docs/plan-0.3.md) · [M0 引擎选型与依赖冻结](docs/03-m0.md) · [逐轮测量](docs/03-m0-verification.txt) · [M1 受监管的 Chromium 宿主](docs/03-m1.md) · [系统集成验收](docs/03-m1-verification.txt) · [M2 安全桥接与 SDK](docs/03-m2.md) · [React 和 Vue 模板](sdk/) · [桥接验收](docs/03-m2-verification.txt) · [M3 VAPP 与开发工具](docs/03-m3.md) · [逐包验收](docs/03-m3-verification.txt) · [M4 应用安装、桌面启动与持久盘](docs/03-m4.md) · [断电与安装验收](docs/03-m4-verification.txt) · [M5 一次授权与私有数据](docs/03-m5.md) · [权限与存储验收](docs/03-m5-verification.txt) · [M6 离线笔记](docs/03-m6.md) · [React 与 Vue 验收](docs/03-m6-verification.txt) · [M7 集成验收（未冻结）](docs/03-m7.md) · [故障恢复与隔离复验](docs/03-m7-fixes.md) · [独立复验手册](docs/03-m7-review.md) · [M7 候选版本交付复验](docs/03-m7-delivery.md)

**0.2** · [开发计划](docs/plan-0.2.md) · [版本集成与冻结](docs/02-m7.md)

**0.1** · [M0 开发环境](docs/m0.md) · [M1 最小启动包](docs/m1.md) · [M2 会话服务](docs/m2.md) · [M3 图形桌面](docs/m3.md) · [M4 独立应用](docs/m4.md) · [M5 故障恢复](docs/m5.md) · [M6 交付验收](docs/m6.md)

## 架构设计文档

阶段 0 的设计文档作为 0.1 实施基线。以下文档说明设计约束、待验证的技术方案和后续开发要求。

| 文档 | 阅读重点 |
| --- | --- |
| [0.5 开发计划](docs/plan-0.5.md) | 音频播放、受控网络访问、系统相机、应用授权、SDK 和一加 12 分项验收 |
| [0.4 开发计划](docs/plan-0.4.md) | AOSP 行为对照、Rust 系统服务、IPC 选型、统一 HAL 与一加 12 分级验证 |
| [0.3 开发计划](docs/plan-0.3.md) | Web 运行时、React 与 TypeScript SDK、VAPP 签名和安装、权限及离线笔记 |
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
| 应用运行时 | 0.3 M1 采用 Chromium 受控窗口，WPE WebKit 备选 | 网页兼容性、冷启动、多应用内存、视频功耗和安全更新 |
| 应用隔离 | Linux namespaces、seccomp、cgroups v2 | 跨应用访问限制、资源配额、冻结与恢复 |
| 硬件服务 | PipeWire、libcamera、ModemManager | 音频路由、相机成像、蜂窝数据和通话 |
| 系统更新 | RAUC 等镜像更新方案 | 更新中断、启动失败、回滚和数据完整性 |

## 开发路线

| 阶段 | 验收目标 |
| --- | --- |
| 0 · 设计与选型 | 确定参考设备，记录启动链、驱动和固件依赖，定义应用包、权限、生命周期与测试方法 |
| 0.1 · 系统启动 | 在 QEMU ARM64 中从独立镜像启动，进入 Rust 桌面并打开窗口 |
| [0.2 · 移动交互](docs/plan-0.2.md) | [M0 基线](docs/02-m0.md) · [M1 触摸与四向重排](docs/02-m1.md) · [M2 系统手势导航](docs/02-m2.md) · [M3 自适应系统界面](docs/02-m3.md) · [M4 中文输入与草稿](docs/02-m4.md) · [M5 生命周期与恢复](docs/02-m5.md) · [M6 多任务管理](docs/02-m6.md) · [M7 交付冻结](docs/02-m7.md) · QEMU ARM64 与一加 12 实时输入 |
| [0.3 · 应用开发](docs/plan-0.3.md) | 用 SDK 打包、安装和更新离线笔记应用，验证权限拒绝、进程回收、状态恢复和应用崩溃 |
| [0.4 · 系统服务与硬件抽象](docs/plan-0.4.md) | [M0 一加 12 调查与基线](docs/04-m0.md) · [M1 系统 IPC 选型](docs/04-m1.md) · [M2 系统服务与故障恢复](docs/04-m2.md) · [M3 统一 HAL、虚拟电池和三轴订阅](docs/04-m3.md) · [M4 签名应用与设备授权](docs/04-m4.md) · [SDK 迁移](docs/04-m4-sdk.md) · [M5 Binder 与一加 12 实测](docs/04-m5.md) · [M6 压力与兼容性验收](docs/04-m6.md) |
| [0.5 · 设备能力](docs/plan-0.5.md) | 验证音频输出、网络状态与受控请求、单张拍摄。评估 GPU、休眠唤醒与待机功耗的测试条件 |
| 0.6 · 可靠性 | 评估电源、锁屏安全和可信更新 |
| 0.7 · 真实硬件 | 依据接口、恢复和数据保护证据决定一加 12 原生启动研究 |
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
