# 第一代 ARM64 参考手机选型

[项目首页](../README.md) · [技术选型](technology.md) · [系统架构](architecture.md) · [验证计划](validation.md)

**自 0.7 M1 起只适配机主现有的一加 12，运行 crDroid 12.11，Bootloader 已确认解锁。当前使用 B 槽，A 槽标记为不可启动。** 两次 USB 采集均识别为 PJD110。按[现行计划](plan-0.7.md)和 [M1 检查](07-m1.md)重新核对。原生启动尚未证实。

H0 记录准确型号、系统构建、固件、槽位和功能基线。H1 要求独立恢复，连续三轮无损回到同一 crDroid 环境。H2 验证十次冷启动、硬件渲染与输入。H3 验证笔记、相机权限与持久化。H4 验证 30 次休眠唤醒和每种待机模式 8 小时。H5 验证运营商通话、更新中断和数据恢复。

## 后续机型的驱动策略

0.7 只验证 PJD110。以后每个型号和地区版本先记录恢复入口、内核构建、设备树、模块依赖和固件来源，再决定支持范围。解锁 Bootloader 只解决启动权限的一部分。

1. 同一 SoC 优先复用上游 Linux 控制器和总线驱动。按主板分别维护设备树、供电时序、引脚、面板和传感器配置。
2. 上游缺口先查厂商公开源码和社区移植。例如[一加 SM8650 源码](https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8650)需要核对分支和实际构建。[Android GKI](https://source.android.com/docs/core/architecture/kernel/generic-kernel-image)通过内核模块接口连接厂商模块。逐项验证接口版本、配置、签名和固件，单独核实再分发许可。
3. 对相机、图形和通话分别追踪固件与[Android 硬件抽象层](https://source.android.com/docs/core/architecture/hal)依赖。由板级适配代码向 Velox 提供统一接口。缺少必要服务时记录功能缺口，独立验收后再声明支持。

## 历史选型记录（截至 M0）

下文的选型和救援卡流程仅用于追溯已停用的方案。

**决定于 2026-12-17。第一代唯一参考手机为 PINE64 PinePhone Beta Edition with Convergence Package，SKU PPHONE-BE2，主板目标 v1.2b，3 GB RAM，32 GB eMMC。** 不含同名基础版、早期社区版或 PinePhone Pro。模拟器继续使用 QEMU virt ARM64。

这是开发目标的选择。尚未采购或实测，当前没有通过 Velox OS 认证的机型。到货后以主板丝印、实际内存和存储核对批次。即使商品名称一致，板卡修订不同也要重新评估。

## 1. 先解决什么问题

第一代最需要反复完成的工作，是在不破坏已知可用系统的情况下更换内核、定位黑屏、恢复启动，再验证 Rust 合成器和离线 Web 应用。先比较失败后能否独立恢复、早期日志是否可见、第二位开发者能否取得相同硬件。再比较性能、功耗、摄影和通信。

这三个候选代表三种路线。PinePhone 便于从可移动介质迭代，PinePhone Pro 提供更大的运行空间，OnePlus 6 代表已有 Linux 移植的高性能消费机。三者都以运行独立 Linux 用户空间为目标，不引入 Android 应用兼容层。下表按公开资料判断，不给缺少同条件实测的项目打性能分。

## 2. 候选对比

| 维度 | PinePhone Beta 3 GB | PinePhone Pro Explorer | OnePlus 6（enchilada） |
| --- | --- | --- | --- |
| 处理器 | Allwinner A64，四核 Cortex-A53 | Rockchip RK3399S | Snapdragon 845 |
| 内存与机内存储 | 3 GB / 32 GB eMMC | 4 GB / 128 GB eMMC | 6 或 8 GB / 64、128 或 256 GB UFS，按实际版本确认 |
| 图形评估 | Mali-400 MP2，Mesa Lima，720 × 1440 | Mali-T860 系列，优先验证 Panfrost | Adreno 630，优先验证 Freedreno |
| 启动入口 | 有效 microSD 优先，首轮可不写 eMMC | 可从卡启动，路径取决于批次和已装引导程序 | 先确认可解锁，再核对 fastboot、启动槽和固件分区 |
| 救援与诊断 | 独立救援卡、耳机口 UART、保留 eMMC 原系统 | 记录 SPI、eMMC 与卡上引导器，部分批次需使用 RE 键 | 依赖仍可用的引导器与恢复资料。不能把 fastboot 当作所有故障的救援保证 |
| Linux 复用证据 | 上游有 1.2 设备树，Mesa 明列 GPU 支持，Crust 有板级电源管理路径 | 厂商提供硬件和引导资料，需另测显示、待机与固件组合 | Debian 社区记录 Mobian 镜像安装，说明移植有先例，不能据此推断全部外设可用 |
| 无线与电话 | RTL8723CS、Quectel EG25-G，需分别排查无线配置、基带与音频路由 | AW-CM256SM、EG25-G，与普通版共享基带型号，主机端适配不同 | 核对设备固件、基带服务与运营商配置，独立验证待机来电和双向语音 |
| 摄影 | 后置 5 MP、前置 2 MP，先验收后摄单张照片 | 后摄 IMX258、前摄 OV8858，需另测传感器及图像处理 | 原厂相机规格不能代表 Linux 成片质量，需单独验证采集链 |
| 采购与替换 | 核对时官方商城显示有货，套装社区价 199.99 美元 | 厂商已于 2025 年 8 月宣布停产，库存与备件不可当作持续供应 | 未确认稳定新机渠道，按二手采购评估电池、屏幕、拆修与解锁状态 |
| 结论 | **选定，优先解决启动和恢复** | 已持有者可用于对照，不作为统一采购型号 | 保留为性能复评对象，不建立第二条维护分支 |

**依据。** 普通版参见 [PINE 商城规格与库存](https://pine64.com/product/pinephone-beta-edition-with-convergence-package/)、[主板修订表](https://pine64.org/documentation/PinePhone/Revisions/)、[启动优先级](https://pine64.org/documentation/PinePhone/Installation/Boot_priority/)及[串口与硬件文档](https://pine64.org/documentation/PinePhone/_full/)。Pro 参见[型号概览](https://pine64.org/devices/pinephone_pro/)、[器件表](https://pine64.org/documentation/PinePhone_Pro/Hardware/)、[不同批次的启动顺序](https://pine64.org/documentation/PinePhone_Pro/_full/)及[停产公告](https://pine64.org/2025/08/14/august_2025_short_update/)。OnePlus 6 参见[官方规格](https://www.oneplus.com/global/support/spec/oneplus-6)、[Debian 安装记录](https://wiki.debian.org/InstallingDebianOn/OnePlus/OnePlus6)及[Mobile NixOS 板级说明](https://mobile.nixos.org/devices/oneplus-enchilada.html)。

### 为什么接受更低的性能上限

- **与 Pro 相比**，多 1 GB 内存有利于多进程 Web 引擎，128 GB 也更适合双系统槽。停产后很难要求后续贡献者采购同一批次。普通版的启动顺序更容易写成一致的救援说明。
- **与 OnePlus 6 相比**，后者在内存和存储规格上更适合研究多任务。当前项目还没有启动过自研镜像，额外管理设备解锁、双槽固件一致性与旧机状态会增加故障排查变量。若主要障碍变成运行时性能，应重新比较这条路线。
- **与普通版其他配置相比**，选定 3 GB / 32 GB 以增加应用驻留和系统升级空间。套装附带的有线网络与 USB 接口可在无线驱动未就绪时辅助调试，前提是先验证 USB 主机模式。扩展坞不能替代启动串口。

## 3. 参考板的软件边界

| 子系统 | 首轮方案 | 不能据此推断的能力 |
| --- | --- | --- |
| 启动链 | A64 Boot ROM 从卡加载 SPL，组合 U-Boot、TF-A 和匹配的 Crust 固件，再加载 arm64 内核、设备树与 Debian 13 最小根文件系统 | 首轮不写 eMMC，不宣称已实现安全启动或自动回滚 |
| 设备树与内核 | 以 [Linux 上游 1.2 DTS](https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/allwinner/sun50i-a64-pinephone-1.2.dts) 为候选，对照 v1.2b 实物和内核配置，记录具体提交与 DTB 摘要 | 商品修订号不等于设备树文件名。存在 DTS 不代表所选 LTS 已启用全部驱动 |
| 显示与 GPU | DRM/KMS、libinput、[Mesa Lima](https://docs.mesa3d.org/drivers/lima.html)，先验证 EGL / OpenGL ES 2.0 路径和缓冲区交换 | 不要求 Vulkan、WebGPU 或 GLES 3。Smithay、UI 工具包和 WPE 的实际最低要求须联合测试 |
| 无线与电源 | 核对 RTL8723CS 固件、蓝牙板级配置、[Crust](https://github.com/crust-firmware/crust) 版本与唤醒源 | [Debian 既往配置问题](https://bugs.debian.org/1087326) 仅作为回归用例，不断言当前版本仍有缺陷 |
| 相机与音频 | 从后摄预览、单张采集、JPEG 输出到 SDK 附件持久化逐段验证。听筒、扬声器、麦克风分别登记 | 不承诺图像质量、前摄或视频录制。串口占用耳机口时不测试有线耳机 |
| 蜂窝 | 记录 [EG25-G 固件和 VoLTE 配置](https://pine64.org/documentation/PinePhone/Modem/)，逐项验证注册、数据、短信、语音和休眠唤醒 | 厂商频段表和预置配置不能证明某地区或运营商已开通 VoLTE |
| 更新 | 先在模拟器验证 A/B 事务，真机按实测可用空间核算两个槽、恢复环境、数据与升级临时空间 | 标称 32 GB 不是可分配容量。没有可恢复的试启动计数与数据回退证据前不启用真机 OTA |

候选启动组件参考 [U-Boot Allwinner 文档](https://docs.u-boot.org/en/latest/board/allwinner/sunxi.html)。固件清单按引导、无线、蓝牙、基带分别记录来源、版本、摘要、是否预装及再分发依据。保留出厂基带版本作为对照。未确认许可的文件不得打入公开镜像，必要文件无法合法取得或缺乏可维护更新路径时暂停发行。

### 对性能基线的影响

3 GB 是本代测试设备的标称容量，不是所有应用的最低配置。为内核、图形缓冲和服务留出空间后，不能把剩余内存平均分给五个应用。按[验证计划](validation.md)记录系统实际可见内存、应用进程组 PSS、交换配置、内存压力、回收次数与恢复延迟。分别比较 1、3、5 个实例，后两组允许按策略回收，但必须区分冻结恢复与冷启动。

保留原有启动、800 MiB 空闲内存及 60 Hz 目标，实测未达标就记录偏差。原 4 GiB 配置仅作为模拟器功能与内存压力对照。microSD 和 eMMC 的 I/O 结果分开记录。若只能软件渲染，可继续排查功能，但不能通过 GPU 验收。

## 4. 最小采购与救援准备

| 数量 | 项目 | 用途 |
| --- | --- | --- |
| 1 | PPHONE-BE2 套装 | 核对主板、存储、可拆电池、线缆和扩展坞 |
| 1 | [PINE64 兼容串口调试线](https://pine64.com/product/pinebook-pinephone-pinetab-serial-console/) | 独立于显示和网络采集启动日志，官方社区标价 6.99 美元 |
| 2 | 建议同型号 32 GB 或更大 microSD 卡 | 一张只保留已核验的救援系统，一张反复写入开发镜像，实体标签区分 |
| 各 1 | 读卡器、开发主机、兼容电源与数据线 | 校验镜像、保存串口记录和恢复资料 |
| 按阶段 | 功耗测量设备、测试 SIM、第二部通话设备 | 功耗和通信专项测试，记录仪器与运营商条件 |

手机和串口线页面标价小计 **206.98 美元**，不含其他器材、运费和税费。商城提示含电池手机需与其他商品分开发运。库存、目的地可达性和最终价格须在下单时复核，本次未购买。普通版也有供货周期风险，厂商在停产公告中给出的生产计划并非供货保证。

## 5. 到货验收与退出条件

| 顺序 | 验证动作 | 放行条件 |
| --- | --- | --- |
| H0 身份与原厂对照 | 核对丝印、内存、存储、隐私开关、电池状态和出厂系统，记录原厂可用外设 | 身份匹配，保存原厂启动与外设基线，未发现充电、温控或电池异常 |
| H1 独立恢复 | 先验证救援卡与串口，再测试开发卡。关机取卡后启动原 eMMC，模拟开发系统无法进入用户空间 | 连续三轮均能从救援卡启动并回到原系统，不写内置存储。普通 USB 启动盘不能替代救援卡 |
| H2 显示和交互 | 从开发卡冷启动十次，记录内核、设备树、渲染器、触摸、旋转和输入日志 | 桌面可操作，能关闭无响应窗口，确认硬件渲染路径 |
| H3 应用闭环 | 离线安装笔记，输入中文，测试拍照拒绝与允许、保存、进程回收和重开 | 已确认正文与附件一致，旧句柄失效，应用故障不阻塞桌面 |
| H4 电源与无线 | 重复 30 轮休眠唤醒，分别测飞行模式、Wi-Fi、蜂窝待机各 8 小时 | 对照原厂行为，记录恢复失败、异常唤醒、温度、平均功耗与测量误差 |
| H5 通信与升级 | 分运营商测试待机来电、接听、双向音频及 VoLTE，救援路径通过后再做更新中断测试 | 仅对已通过的硬件、固件及运营商组合声明相应能力，用户数据可恢复 |

[电池说明](https://pine64.org/documentation/PinePhone/Battery/)指出无电池或电池耗尽时，基带和无线模块可能无法工作。遇到无线设备缺失时先核对供电和隐私开关，再判断驱动问题。功耗测试须注明串口、USB 和外部供电状态，不能把充电器输入功率直接当作电池放电功率。

**复评条件。** 若无法获得同修订硬件、无法可靠救援或出现未解决的供电与温控问题，停止推进该板。若实测确认图形栈必须依赖该 GPU 不具备的能力，或单个笔记实例在合理优化后仍反复触发内存回收，则带着日志重新评估 OnePlus 6 或新出现的可采购设备。未通过复评前保留 QEMU 开发，不自动新增支持机型。运营商或相机未通过时单列功能缺口，阻止相应发行声明。
