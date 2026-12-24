# Velox OS 文档归档

[首页](../README.md) · [English](en/README.md)

按主题和版本归档。原始验收记录、截图和校验清单由中英文文档共用，保留原路径。

## 设计与开发

- [Velox OS 系统架构](architecture.md)
- [开发与交付规范](development.md)
- [第一代 ARM64 参考手机选型](hardware.md)
- [Velox SDK 应用接口协议](sdk.md)
- [技术选型与取舍](technology.md)
- [Velox OS 系统 UI 设计规范](ui.md)
- [阶段验收与测量计划](validation.md)
- [VAPP 应用包协议](vapp.md)

## 开发计划

- [Velox OS 0.1 开发计划](plan-0.1.md)
- [Velox OS 0.2 开发计划 · 移动交互与多任务](plan-0.2.md)
- [Velox OS 0.3 开发计划 · 从签名应用包到离线笔记](plan-0.3.md)
- [Velox OS 0.4 开发计划 · 系统服务、IPC 与硬件抽象](plan-0.4.md)
- [Velox OS 0.5 开发计划 · 音频、网络与相机](plan-0.5.md)
- [0.6 电源管理与可信更新（归档）](plan-0.6.md)
- [0.7 · 一加 12 原生启动与恢复](plan-0.7.md)

## 0.7

- [M1 · 一加 12 身份与恢复检查](07-m1.md)
- [M0 · 已归档的 PinePhone 内存诊断包](07-m0.md)

## 0.6

- [QEMU 工程收尾](06-final.md)
- [M22 · 核验 NV 后启动第二台客体](06-m22.md)
- [M21 · 虚拟 TPM 自检计时](06-m21.md)
- [M20 · 客体整盘摘要与 TPM NV 核对](06-m20.md)
- [M19 · 客体 TPM 资源管理器验证](06-m19.md)
- [M18 · 连续重启与跨启动响应检查](06-m18.md)
- [M17 · 重启前 TPM 通信故障回归](06-m17.md)
- [M16 · 正式发布前收尾](06-m16.md)
- [M15 · 正式发布前验收](06-m15.md)
- [M14 · 正式发布前收尾](06-m14.md)
- [M13 · 正式发布前验收](06-m13.md)
- [M12 · 正式发布准备](06-m12.md)
- [M11 · 发布候选收尾](06-m11.md)
- [M10 · 发布候选验收](06-m10.md)
- [M9 · 发布候选准备与冷启动](06-m9.md)
- [M8 · 持久化恢复与交付检查](06-m8.md)
- [M7 · 全流程恢复与应用读回](06-m7.md)
- [M6 · 迁移恢复、增量备份与 ARM64 引导](06-m6.md)
- [M5 · 签名更新与恢复集成验收](06-m5.md)
- [M4 · 数据迁移、整卷备份与回退读回](06-m4.md)
- [M3 · 双槽试启动与恢复](06-m3.md)
- [M2 · 离线更新实验](06-m2.md)
- [M1 · 电源管理客体实验](06-m1.md)

## 0.5

- [0.5 独立复验工作包](05-review/README.md)
- [Velox OS 0.5 M0 · ARM64 可行性与输入冻结](05-m0.md)
- [Velox OS 0.5 M1 · 三域服务与资源 HAL](05-m1.md)
- [Velox OS 0.5 M2 · Linux 音频播放](05-m2.md)
- [Velox OS 0.5 M3 · 网络管理与受控请求](05-m3.md)
- [Velox OS 0.5 M4 · 系统相机](05-m4.md)
- [0.5 M5 · Web 应用接入指南](05-m5-sdk.md)
- [0.5 M5 · 签名应用与设备权限](05-m5.md)
- [Velox OS 0.5 M6 · 一加 12 公开接口实验](05-m6.md)
- [Velox OS 0.5 M7 离线交付与回退](05-m7-offline.md)
- [Velox OS 0.5 M7 · 05-07 集成交付验收](05-m7.md)
- [0.5 独立复验与发布审批记录](05-m7/review.md)

## 0.4

- [Velox OS 0.4 M0 · 基线与硬件调查](04-m0.md)
- [Velox OS 0.4 M1 · 系统 IPC 对照试验与接口契约](04-m1.md)
- [M1 · 分档结果](04-m1/summary.md)
- [Velox OS 0.4 M2 · 系统服务框架](04-m2.md)
- [Velox OS 0.4 M3 · 统一 HAL 和 Linux 后端](04-m3.md)
- [0.4 设备接口迁移指南](04-m4-sdk.md)
- [Velox OS 0.4 M4 · 签名应用的电池与运动访问](04-m4.md)
- [Velox OS 0.4 M5 · 一加 12 诊断后端](04-m5.md)
- [Velox OS 0.4 M6 · 压力、安全与兼容性回归](04-m6.md)
- [Velox OS 0.4 M7 离线交付手册](04-m7-offline.md)
- [Velox OS 0.4 M7 交付复验报告](04-m7.md)
- [Velox OS 0.4 外部复验与发布审批工作包](04-review/README.md)
- [D 外部开发者执行手册](04-review/external.md)
- [可复制工作表](04-review/records.md)
- [A 正式发布审批与 O 操作边界](04-review/release.md)
- [S 权限与密钥管理评审规程](04-review/security.md)
- [Velox OS 0.4 本地模拟复验与安全评审](04-review/simulation/README.md)

## 0.3

- [Velox OS 0.3 M0 · ARM64 Web 引擎决策](03-m0.md)
- [Velox OS 0.3 M1 · 受监管的 Chromium 窗口](03-m1.md)
- [Velox OS 0.3 M2 · Web 桥接与 SDK](03-m2.md)
- [Velox OS 0.3 M3 · VAPP 1 与开发工具](03-m3.md)
- [Velox OS 0.3 M4 · 把签名应用装到桌面](03-m4.md)
- [Velox OS 0.3 M5 · 一次授权与私有数据服务](03-m5.md)
- [Velox OS 0.3 M6 · 离线笔记](03-m6.md)
- [Velox OS 0.3 M7 候选版本交付复验记录](03-m7-delivery.md)
- [Velox OS 0.3 M7 故障恢复与应用隔离复验](03-m7-fixes.md)
- [Velox OS 0.3 外部复验手册](03-m7-review.md)
- [Velox OS 0.3 M7 集成与交付检查](03-m7.md)
- [Velox OS 0.3 M7 独立复验实施方案](03-review/README.md)
- [复验结论单（空白模板）](03-review/decision.md)
- [测试签名身份与密钥管理评审](03-review/keys.md)
- [0.3 M7 本地模拟独立开发者复验](03-review/simulation/README.md)

## 0.2

- [Velox OS 0.2 M0 · 开发基线与技术选型](02-m0.md)
- [Velox OS 0.2 M1 · 多点触摸与窗口重排](02-m1.md)
- [Velox OS 0.2 M2 · 系统导航与触摸仲裁](02-m2.md)
- [Velox OS 0.2 M3 · 自适应系统界面](02-m3.md)
- [Velox OS 0.2 M4 · 中文输入与草稿](02-m4.md)
- [Velox OS 0.2 M5 · 应用生命周期与状态恢复](02-m5.md)
- [Velox OS 0.2 M6 · 多任务管理](02-m6.md)
- [Velox OS 0.2 M7 · 集成验收与版本冻结](02-m7.md)

## 0.1

- [M0 开发环境与复验记录](m0.md)
- [M1 · Velox OS 0.1 ARM64 最小启动包](m1.md)
- [M2 · Rust 会话服务与进程监管](m2.md)
- [M3 · 首个图形桌面](m3.md)
- [M4 · Counter 独立图形应用](m4.md)
- [M5 · 故障隔离与恢复](m5.md)
- [Velox OS 0.1 交付验收](m6-verification.md)
- [Velox OS 0.1 · QEMU ARM64 开发版](m6.md)

## 发布与回下载复验

- [v0.3.0-rc.1 · GitHub 下载交付复验](releases/rc1-check/README.md)
- [v0.3.0-rc.2 独立启动验收](releases/rc2-check/README.md)
- [Velox OS v0.3.0-rc.2 离线交付指南](releases/rc2-offline.md)
- [Velox OS v0.1.0 · QEMU ARM64 开发版](releases/v0.1.0.md)
- [Velox OS v0.2.0 · QEMU ARM64 开发版](releases/v0.2.0.md)
- [Velox OS v0.3.0-rc.1 · QEMU ARM64 候选版](releases/v0.3.0-rc.1.md)
- [Velox OS v0.3.0-rc.2 · QEMU ARM64 候选版](releases/v0.3.0-rc.2.md)
- [Velox OS v0.4.0-rc.1 公开附件交付复验](releases/v0.4.0-rc.1-check/README.md)
- [Velox OS v0.4.0-rc.1 · QEMU ARM64 候选版](releases/v0.4.0-rc.1.md)
- [Velox OS v0.4.0-rc.2 交付复验](releases/v0.4.0-rc.2-check/README.md)
- [Velox OS v0.4.0-rc.2 发布附件回下载复验](releases/v0.4.0-rc.2-redownload/README.md)
- [Velox OS v0.4.0-rc.2 · QEMU ARM64 候选版](releases/v0.4.0-rc.2.md)

## 平台与工具

- [Velox OS · QEMU ARM64](../platform/qemu-arm64/boot-profile.md)
- [Velox OS 0.2 ARM64 候选包](../tools/02-m7/guide.md)
- [0.4 本地复验](../tools/04-m7/REVIEW.md)
- [M6 一加 12 诊断工具](../tools/05-m6/README.md)
- [M7 复验入口](../tools/05-m7/README.md)
- [Velox OS 0.5 离线开发包](../tools/05-m7/SDK.md)

[精简前的项目首页](https://github.com/619dev/velox-os/blob/cb822f7d4d514ced3fa2f98dfaddcc119c326a0b25d16246f0a550ab475f57bc/README.md)
