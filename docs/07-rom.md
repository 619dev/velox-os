# Velox OS 一加 12 Recovery 安装包

当前是工程验证阶段。没有可供刷机的发布版。设备为 PJD110，项目号 22825。交付目标是在 crDroid Recovery 的 Apply from ADB 页面接收完整 ZIP，由 A/B 更新程序处理分区，启动独立的 Velox 用户空间。

## 槽位和系统边界

现用 crDroid 12.11 在 B 槽。参考包采用 [A/B 更新](https://source.android.com/docs/core/ota/ab)。从 B 槽执行更新时目标为 A 槽，和此前单独替换 init_boot_b 的实验不同。A 槽现有的 11.7 不能直接作为 12.11 的运行基础。新入口要求 A 槽、12.11 的设备树 2 和叠加层 11。原有 B 槽构建和 11.7 叠加层 5 的实验保持各自的限制。

[原内核演练](07-m1/ota-route-a.json)验证了 A 槽入口、静默启动和 Recovery 分流。正常路径在缺少真机显示依赖时关机。Recovery 路径进入首阶段，虚拟机缺少硬件后请求重启。错误槽位、缺文件、内容被改动和外部选择参数都被拒绝。未验证真机 A 槽启动。此入口仍是诊断程序，不会挂载系统分区或启动桌面。

## 必须解决的安装问题

* 核对 [OTA 签名与信任](https://source.android.com/docs/core/ota/sign_builds)。本地工程密钥与 crDroid 发布密钥不同，Recovery 中存在提示文字不能证明实际允许安装。不得仅凭 ZIP 能解压或自签名校验成功就声明可刷。
* 完整更新涉及动态分区和固件。B 槽六份备份与 GPT 恢复演练不能证明完整更新可回滚。需要核对快照、引导器、回滚版本、AVB、Recovery 入口、充电状态和可用空间。
* 真机验收需要能挂载 Velox 系统、进入桌面、区分启动成功与失败、重新进入 Recovery 并验证恢复。没有通过这些检查之前，不发布刷机命令和镜像下载。

## 首次完整工程打包

本地工程 ZIP 为 1,938,562,157 字节。离线回放了 1,692 项操作，40 个目标镜像全部与预期相符。每次构建的文件系统和签名可能不同。工程包名含有 `ENGINEERING-NOT-FOR-INSTALL`，不要导入手机。

* 重新生成了 `init_boot`、`system`、`product`、`system_ext`、`vbmeta` 和 `vbmeta_system`。其余 34 项沿用本地 12.11 包，包括引导器、基带、内核、Recovery 与厂商组件。不能把该包当作仅改系统分区的更新。包里不含机主的 KernelSU Next 备份。
* 系统镜像含七个 ARM64 程序及其运行库。另两个文件系统分别提供目标机型配置和程序清单。解出系统后，在断网 ARM64 容器内使用镜像自身的加载器验证了会话服务就绪、锁定状态查询和看门狗心跳。测试提供了运行目录和通知接口。尚无真机服务管理器和图形会话交接。
* 工具重建全量 CrAU v2、文本和二进制安装元数据及流式偏移，移除原系统的 Android 安装后任务和 APEX 清单。时间戳、SDK 和补丁日期取自参考固件，仅供工程兼容性测试。发布前必须独立核对版本、设备约束和更新程序行为。原包匹配两个设备标识，实际启动入口只测试过 PJD110 的 A 槽模型。
* 验证顶层 AVB 签名、五个链式分区描述符、启动镜像哈希和系统哈希树。新顶层使用本地密钥，验证标志为 0。ZIP 整包、载荷和载荷元数据签名均使用本地 OTA 证书验证。12.11 Recovery 的证书包仅含一个公钥，和工程密钥不匹配。当前无证据表明其信任 Velox。下一步先查明现有 Recovery 支持的签名与安装流程，不能从解锁状态推断信任。
* 七项动态分区目标共 2,626,818,048 字节，组上限 17,175,674,880 字节。清单声明支持快照。以上未计入真机快照开销，也未验证首次启动后成功标记与快照合并。需要在模拟存储上验证映射、挂载、故障回退和原系统恢复，再评估真机测试。

## 离线复验

从仓库根目录执行。需要本地 ARM64 构建容器、锁定的 Cargo 依赖、OpenSSL、原始 12.11 ZIP、通过上述 A 槽演练的输出目录和已固定摘要的 AOSP avbtool。最后一项用同一原包解出的 Recovery 检查信任公钥和分区组容量。命令均不接触手机。

```sh
python3 -B -m unittest discover -s tools/07-rom
tools/07-rom/system
tools/07-rom/smoke
python3 -B tools/07-rom/rom.py "$OTA_12_11" "$ROUTE_A_DIR" "$AVBTOOL"
python3 -B tools/07-rom/audit.py "$RECOVERY_IMG"
```

构建只在已忽略的 `out/07rom/` 下保留本机工程包、密钥和中间产物。不得提交密钥、厂商镜像或原始备份。

## Recovery 签名对照

运行 `python3 -B tools/07-rom/trust.py "$OTA_12_11" "$RECOVERY_IMG"`。工具固定原包和 Recovery 摘要，直接使用 Recovery 证书包中的证书验证三个签名。外层使用外部证书验证分离的 CMS，内层分别验证清单和载荷。ZIP 自带的证书不能充当信任来源。

[本次对照](07-m1/ota-signatures.json)中，原包对 Recovery 证书三项通过，工程包对本地证书三项通过，工程包对 Recovery 证书三项失败。这是离线签名验证，未运行手机上的安装程序。单独重签外层 ZIP 仍会留下两个不匹配的载荷签名。

保持现有 Recovery 信任配置时，需要由它已信任的签名方授权并签署这三个区域。不要向项目发送私钥。若无法获得签名服务，另一条路线是独立构建信任 Velox 发布证书的 Recovery，需要单独评估和授权，当前未更换手机 Recovery。即使签名匹配，也仍需进行安装与启动验收。

## 备用的专用 Recovery 构建

机主已同意离线开发这条路线。仍以 Recovery 菜单中的 Apply from ADB 为安装入口。按照 [AOSP 的 Recovery 专用证书配置](https://source.android.com/docs/core/ota/sign_builds#signatures-and-sideloading)，在单独构建的一加 12 产品中使用 `PRODUCT_EXTRA_RECOVERY_KEYS`。不修改当前手机的信任配置，不关闭验证。

```sh
python3 -B tools/07-rom/recovery_config.py "$OTA_12_11" "$RECOVERY_IMG"
```

命令生成 `out/07rom/recovery-source/vendor/velox/waffle/`，仅含两个公开 X.509 证书和 [recovery.mk](../platform/oneplus12/recovery.mk)。在独立的 crDroid 源码工作区保持上述 vendor 相对路径，在 waffle 产品定义中引入 `include vendor/velox/waffle/recovery.mk`。不要将工程证书用于正式发布。

[本轮测试](07-m1/ota-recovery-config.json)验证两套构建输入分别能核对相应包的全部签名。这个阶段仅测试配置。全源码构建完成后须从实际 Recovery 镜像解出 `system/etc/security/otacerts.zip`，给上述命令追加 `--built-otacerts "$BUILT_CERTS"`。若原构建引入其他证书、遗漏证书或出现重复项，检查会失败。还要独立确认载荷验证使用的信任来源、AVB 链及 Recovery 启动。首版工程包沿用原版 recovery 分区。下节记录独立构建及配对测试。

## 原内核只读系统演练

`tools/07-rom/system-lab "$BOOT_IMG"` 首先核对工程包三层签名，从 ZIP 重放 system 分区，用 12.11 原内核在 QEMU 中运行独立测试入口。将 132 MiB 镜像分成 64 和 68 MiB 两段，反序放在内存盘并留出间隙。通过内核 device-mapper 创建只读 system_a，挂载 ext4 后、执行文件前核对整个映射的 SHA-256。测试由临时运行目录提供服务通知接口。

| 输入 | 原内核观察结果 |
| --- | --- |
| 全零分区 | ext4 拒绝挂载，未执行会话程序 |
| 最后一字节改变 | 挂载成功，完整性核对拒绝执行 |
| 工程包原始内容 | 只读挂载成功，收到就绪通知、心跳和锁定状态，正常关机 |

该测试入口只允许 QEMU 设备模型和内存盘，不在真机 init_boot 内。尚未解析真机 super 表项、处理更新快照、接通实际显示或持久运行桌面。测试中的全分区核对不能替代设备上的 AVB 和 dm-verity。

## 专用 Recovery 和 A 槽入口配对

[完整源码构建环境](https://source.android.com/docs/setup/start/requirements)要求 x86-64 Linux。本轮在 ARM64 Mac 上使用本地 12.11 的预编译 Recovery 组件，单独编译 Velox ARM64 启动入口。Recovery 菜单、adbd、更新程序和驱动均沿用原始程序。另行构建的 Recovery 使用 crDroid 和本机 Velox 工程证书，解包逐项比较只允许证书包变化。保留原回滚索引和 100 MiB 分区长度，用本地工程密钥签署新镜像。未从 [crDroid 全部源码](https://github.com/crdroidandroid/android/tree/16.0) 重编图形界面或更新程序。

[入口测试](07-m1/ota-dedicated-route.json)使用 A 槽配置，在原十个文件之外检查证书包和 update_engine_sideload。文件缺失、Recovery 程序被改、证书损坏、更新程序损坏、错误槽位和外部选择参数均触发拒绝。报告中的 signed 为封装前的入口测试状态。原内核在普通启动路径仍因缺少显示依赖而关机。

[服务测试](07-m1/ota-dedicated-service.json)对照原始入口与 Velox 入口，两次都使用新 Recovery。原始虚拟硬件缺少中断等设备，首阶段要求重启。仅在模拟环境补齐设备树节点并略过 gunyah_qcom.ko 后，两种入口都能加载 372 个模块并启动 Recovery 进程。虚拟机没有对应的 misc 分区和 USB 控制器。测试未覆盖菜单、USB 传输或真实分区写入。模拟调整未打入工程包。

### 构建与回读

先按前文准备系统镜像和参考固件。以下命令均在本地运行，不访问手机。使用 panel-lab 输出的目录作为 DEDICATED_ROUTE。工具保留旧版不带专用 Recovery 的对照构建，禁止两种入口与镜像混搭。

```sh
python3 -B tools/07-rom/recovery_image.py "$RECOVERY_IMG" "$AVBTOOL"
tools/07-m1/target/panel-lab "$STRICT_BUILD" "$REFERENCE_IMAGES" "$PANEL_BUILD" \
  --velox-recovery-a "$IRIS_FIRMWARE" "$ABL_IMG" out/07rom/recovery.ENGINEERING-NOT-FOR-INSTALL.img
python3 -B tools/07-rom/rom.py "$OTA_12_11" "$DEDICATED_ROUTE" "$AVBTOOL" --dedicated-recovery
python3 -B tools/07-rom/recovery_check.py "$OTA_12_11" "$RECOVERY_IMG"
```

专用 Recovery 的首次引导是单独的验收项。原系统的 Recovery 在安装前验证 ZIP，不能提前使用包内新证书。工程包内的配对验证也不代表原系统可以单独换入这个 Recovery。维护现有 B 槽和机主的 KernelSU Next 修改版 init_boot，尚未授权或执行任何真机更换。

[配对工程包读回记录](07-m1/ota-dedicated-package.json)显示新版 ZIP 长 1,939,521,129 字节，回放 1,667 项操作，共 40 个分区。相对首版新增 recovery，合计重建七个分区。工具从最终 ZIP 重建 recovery、vbmeta 和 init_boot，核对配对关系，并用取出的证书分别验证参考包与 Velox 整包、清单和载荷。六项离线验签通过。按既有参数长度建模，两种内存布局都有空间，较小窗口中内核与设备树之间余量为 3,039,232 字节。没有真机放置证据。

**不能单刷这份 Recovery。** 现有 12.11 的 vbmeta 中记录的 Recovery 公钥与新镜像不匹配，新工程包的 vbmeta 与之匹配。下一步须先解决首次引导和回退，再验证 Recovery 菜单、USB 和更新程序的实际信任策略。当前正常启动入口仍不会使用物理系统分区或启动桌面。

## 首次进入专用 Recovery 的 B 槽模型

首次进入发生在 A 槽 OTA 安装之前。不能把 A 槽整包的 vbmeta 提前用于当前 B 槽。两槽的系统公钥与 init_boot 内容不同。仅替换 B 槽 Recovery 也不能得到完整的验证链。当前仍应保留原系统。

[离线配对报告](07-m1/ota-first-boot-model.json)依据本机私有备份进行静态检查。原 B 槽 init_boot 已由 KernelSU Next 修改。原顶层描述的长度短于实际启动内容，摘要也不匹配。检查器按 v4 头重新计算内存盘和页填充的范围，使用独立的临时描述文件，不修改或运行备份。其他四个链式分区保持原公钥和回滚位置，vendor_boot 保持原摘要，Recovery 使用随工程包回读的签名镜像。临时生成的顶层元数据使用本地工程密钥，验证标志为 0。AOSP avbtool 核对签名、直接摘要和链式描述符后删除临时文件。未验证引导器对新根密钥的信任，也未验证全部动态分区在该策略下的可启动性。

在私有临时磁盘上按六组 GPT 确认的 B 槽位置模拟替换和还原，检查相邻块、另一分区和主备分区表。分别模拟先换 Recovery 和先换 vbmeta。每种顺序按 4096 字节为一步，有 25,617 个停止位置，包含开始与结束。按首尾差异块分类，两个顺序都存在一个文件完整更新、另一个文件尚未更新的情况。计数只描述连续写入模型，不能用来估计风险概率。真实硬件可能先擦除、缓存或重排写入。模型不处理断电恢复。

```sh
python3 -B tools/07-rom/first_boot.py "$PRIVATE_BOOT_BACKUP" "$AVBTOOL" "$PRIVATE_GPT_BACKUP"
```

该工具仅做静态检查和临时文件演练，不导出 B 槽签名文件，不调用手机通信工具。

### B 槽原版入口的专用 Recovery 对照

`tools/07-rom/first-boot-lab "$REFERENCE_IMAGES"` 只接受已核验的 crDroid 12.11 原版内核、init_boot、vendor_boot、dtbo 和对照 Recovery。专用 Recovery 必须与本地工程包中回放的分区逐字节一致。脚本不传入手机备份，测试入口在虚拟机启动前核对原版摘要。容器断网、只读，工作目录和来宾日志均留在临时内存中。

[首次引导对照结果](07-m1/ota-first-boot-lab.json)使用 B 槽、设备树 2 和叠加层 11，启动配置按已记录的长度合成。仅在虚拟环境补充模拟设备并略过 gunyah_qcom.ko。两份 Recovery 均加载 372 个模块，进入第二阶段并启动 Recovery 进程。测试在尝试访问缺失的 misc 分区时结束，未验证菜单、USB 或安装。这里的原版入口与手机当前入口不同。KernelSU Next 修改版仅参与静态检查，不在该实验中执行。

## 保留 B 槽的内置 Recovery 实验

这条首次引导路线将专用 Recovery 放在单独编译的内核中，目标是让 Fastboot 从内存启动它，无需提前替换 B 槽的 recovery、vbmeta 或 init_boot。现有完整 OTA 保持独立，内存启动镜像只用于验证首次入口。已完成[首次真机引导和返回](#首次真机引导和返回)。临时引导仍会影响共享存储。

### 本地构建和验收

沿用已准备的 12.11 内核构建缓存与断网 ARM64 容器。按厂商、专用 Recovery、原版通用入口的顺序组合三个已核对的 CPIO 归档。使用 Zstandard 压缩后由 Kbuild 内置，启用 `CONFIG_INITRAMFS_FORCE`。外部内存盘仍占用引导器分配的空间，内核读取 bootconfig，跳过解包外部文件。原入口和厂商模块都来自参考固件。只使用先前记录的修改版长度构造模拟外部内存盘，不执行机主备份里的程序。

```sh
tools/07-rom/embedded-build "$REFERENCE_IMAGES"
tools/07-rom/embedded-build "$REFERENCE_IMAGES" --virtual
# 分别使用上述两次输出的目录作为 FULL 和 VIRTUAL。
tools/07-rom/embedded-lab "$REFERENCE_IMAGES" "$FULL"
tools/07-rom/embedded-lab "$REFERENCE_IMAGES" "$FULL" dynamic
tools/07-rom/embedded-lab "$REFERENCE_IMAGES" "$FULL" fallback
tools/07-rom/embedded-lab "$REFERENCE_IMAGES" "$VIRTUAL"
tools/07-rom/embedded-lab "$REFERENCE_IMAGES" "$VIRTUAL" fallback
python3 -B tools/07-rom/embedded_check.py "$REFERENCE_IMAGES" "$FULL" "$ABL_IMG"
```

[回放报告](07-m1/ota-embedded-recovery.json)中完整 v4 载荷长 63,172,608 字节。重建归档与内核内置内容逐字节相符。内核运行占用 63,832,064 字节，动态窗口和较小备用窗口分别剩余 181,788,672 和 3,006,464 字节的内核空间。SDK 只连接本机 IPv4 回环接收器，成功、下载失败、启动被拒和应答断开四种情形符合预期。该回放不涉及真机 USB 或实际内存位置。

* 完整版在默认、动态、备用三种虚拟机布局中均忽略了刻意无效的外部入口，启动了内部 init。虚拟机缺少 gunyah_qcom 设备，第一阶段加载 207 个模块后请求重启到 Recovery，未进入菜单。
* 仅用于模拟的版本从模块列表略过 gunyah_qcom.ko。默认与备用窗口都加载 372 个模块并启动 Recovery 服务。观察到缺少 misc 分区后停止。模拟版不能由打包工具输出为启动镜像。

### 真机引导前的检查

按 [AOSP bootloader_message 字段布局](https://android.googlesource.com/platform/bootable/recovery/+/refs/heads/main/bootloader_message/include/bootloader_message/bootloader_message.h)和 [Recovery 参数读取逻辑](https://android.googlesource.com/platform/bootable/recovery/+/refs/heads/main/recovery_main.cpp)检查待处理命令。项目中的 recovery_pending.py 只在单次授权后使用，先后核对同一 USB 传输、机型、固件和槽位，手机端核对 misc 映射与容量并返回固定分类。二次命令分类需要独立授权。未知值不能推断为清除数据请求，也不能当作空值。含义未确认时停止真机引导，不清除字段。现场分类不作为后续操作的授权或永久基线。

### 一次性 Bootloader 请求与专用 Recovery

新增的 `recovery_state.py` 仅用于另行授权的两次只读采样。命令字段只在内存中分类，恢复参数和阶段在手机端归约为是否全零。稳定性只覆盖命令及两项布尔值。遇到未知值、尾部残留、短读或两次结果不一致，不能据此继续引导。工具不清除命令，也不启动手机。

[AOSP 写入逻辑](https://android.googlesource.com/platform/bootable/recovery/+/refs/heads/main/bootloader_message/bootloader_message.cpp#233)将 `bootonce-bootloader` 用作一次进入 Bootloader 的请求。用固定的 12.11 ABL 和工程包复核这一标准样例：

```sh
python3 -B tools/07-rom/recovery_modes.py
tools/07-rom/first-boot-lab "$reference" --bcb
```

* 该字符串未命中已核对的 RecoveryInit 两个前缀。复位原因 2 仍能独立请求 Fastboot。这一局部判断不能推断请求来源、其他固件阶段或最终模式。
* [合成对照](07-m1/ota-bcb-lab.json)在无磁盘的虚拟机使用原版 12.11 内核和原版 init_boot。仅在临时归档中追加 1 MiB 内存文件、观察程序和启动脚本配置。两组均略过虚拟机缺失的 gunyah_qcom 模块，加载 372 个模块。仅一次性请求组在 Recovery 日志中出现对应命令。两组均到达显示初始化并报告缺少 DRM 设备。
* 观察程序每隔约 100 毫秒比较完整的 2048 字节合成消息，共 160 次，未见变化。扫描 Recovery 日志前 128 KiB 未命中清除数据、旁加载、Fastboot 或救援选项。采样不能排除两次读取之间的变化、退出时的清理或真实块设备写入。虚拟机未经过手机引导器，不构成真机安全性证明。

#### 延长观察与虚拟显示

短窗口不能判断进入交互流程后的行为。`tools/07-rom/first-boot-lab "$reference" --display` 在无磁盘虚拟机内使用本地测试内核、匹配的 VKMS 显示模块和原版 12.11 入口。测试内核只接受 `/velox-init`，虚拟机专用的 PID 1 直接执行 `/init`。只在内存归档内将 `prop.default` 中的 RGBX_8888 改为 BGRX_8888。原设置请求 XB24，这个测试内核的 VKMS 主平面不接受该格式。此差异不代表手机面板存在相同限制。

[虚拟显示结果](07-m1/ota-display-bcb.json)要求 Recovery 记录一次性请求、虚拟接口进入 enabled、Recovery 开始运行并记录命令行。400 次采样中，合成消息从带有请求的 2048 字节变为全零。没有向虚拟机发送按键或更新包。这与 [AOSP FinishRecovery 清除启动消息](https://android.googlesource.com/platform/bootable/recovery/+/refs/heads/main/recovery.cpp#129)相符。测试不证明实际菜单内容、触控、真机显示或 USB 可用。

**首次临时引导须按可能改写 misc 处理。** 保留 B 槽的启动镜像并不隔离两槽共享的 misc。不能用 16 秒短测的结果承诺只读。后续真机测试须先复核待处理状态，将可能清除启动消息的风险明确纳入单次授权。不得自动清除或回写旧消息。仍要分别检查其他写入路径、独立返回方式和引导器对槽位状态的影响。

尚需验证实际传包、签名接受、恢复与回退。正常启动的 A 槽入口仍须完成物理动态分区映射、快照交接和桌面启动。

### 菜单、旁加载握手和取消

`tools/07-rom/first-boot-lab "$reference" --menu` 在断网、无磁盘的虚拟机运行原版 12.11 入口和从工程 ZIP 核对过的 Recovery。测试专用内核提供 VKMS、虚拟按键和 dummy_hcd。手机的 dwc3-msm 在模拟端点初始化时触发内核异常，因此只在虚拟机略过它和四个依赖模块。共核对 367 个原厂模块。测试用驱动、按键、观察程序、显示格式和控制器名均不进入安装包。

[虚拟机结果](07-m1/ota-menu-lab.json)覆盖以下步骤。

1. Recovery 启用显示并清空合成启动消息。虚拟音量下与电源键选择 Apply update。此时已写入 `boot-recovery` 和 `--reason=update_in_progress`，尚未发送文件。
2. 通过电源键选择 Apply from ADB。模拟 USB 断开后再次枚举。来宾内的主机程序仅打开 dummy_hcd 的 ADB 接口，发送 CNXN 并核对返回包的长度、校验和与 `sideload::` 前缀。未发送 OPEN 或包数据。
3. 通过菜单取消后，虚拟 USB 断开、2048 字节消息恢复全零，再次枚举并进入 CONFIGURED。没有恢复最初的一次性命令。没有验证异常中断后的清理，也未证明真机按键、显示、USB 或实际传包正常。

`recovery_clearance.py` 仅在授权后对正常系统进行两轮完整字段分类，命令必须完整匹配 32 字节模式，状态和保留区也纳入检查。结果只说明两次分类是否一致。

`recovery_witness.py "$reference/recovery.img"` 默认只在本机核对原包和工程包配对、两个证书与最终归档。单独授权后才可使用连接检查模式，核对同一 Recovery 传输、六项板级属性、B 槽、测试内核版本和证书归档。原版回退、未授权或无法核实时停止，不能仅凭相似菜单认定启动成功。首次真机临时引导仅观察主菜单并验证返回，旁加载测试分开安排。

### 首次真机引导和返回

保留 B 槽的完整内存候选已通过一次 PJD110 真机往返。Fastboot 接受一次临时启动请求。机主确认主菜单后，在 Advanced 选择 Enable ADB。两轮核对均匹配六项启动属性、`6.1.174-velox-target` 内核版本和从完整工程 ZIP 回读的双证书归档。此轮没有进入更新菜单，没有传包、刷分区或切槽。

返回 crDroid 后，六份 B 槽启动分区摘要和六个逻辑单元的主备 GPT 均匹配本机备份，UFS 启动单元仍为 2。机主确认桌面和常用数据正常。启动消息由一次性 Bootloader 请求变为全零。厂商块的已知前缀和标志未变，其他区域有变化。不能由前后对比确定每次写入的来源。验证范围仅覆盖 Recovery 及返回原系统，尚未验证 A 槽 Velox 日常启动。

### 真机旁加载入口与取消

在第二次独立授权的临时启动中，使用相同的完整内存候选。机主在主菜单选择 Advanced → Enable ADB，核对板级属性、内核版本、槽位和双证书归档后进入 Apply update → Apply from ADB。同一设备在同一物理端口重新枚举。Mac 相隔两秒的两次观测均为同一新连接的 `sideload` 状态。机主取消后出现新的 Recovery 连接，再次核对了同一组身份信息。

`sideload_visit.py` 记录这项判定所需的连接条件。测试仅验证入口，未发送任何 ZIP，尚未验证文件传输、Recovery 对真实包的签名接受、A/B 写入和 Velox 系统启动。不得根据此结果安装工程包。正常取消后仍需检查共享启动消息，不能将断线等同于取消。

本轮取消后从专用 Recovery 重启回 crDroid，机主确认桌面与常用数据正常。返回核对显示 B 槽六份启动分区、六组主备 GPT 与机外基线一致，UFS 启动单元为 2。进入前和返回后，启动消息前 2048 字节均全零。没有读取旁加载期间的真实启动消息。厂商块已知前缀和标志匹配，其余区域存在变化。

### 完整工程包的传输与更新程序

[本机 ADB 传输记录](07-m1/ota-sdk-sideload.json)使用 Android SDK 的客户端和只监听本机临时端口的接收端。包长 1,939,521,129 字节。请求了全部 29,595 个块，额外重读最后 48,745 字节。接收副本与原包一致，核对了包内 Recovery 和证书归档，再用其中对应的工程证书离线验证整包、载荷元数据和载荷。此处没有经过手机 USB，也没有启动更新程序。

另用 `first-boot-lab` 的 `--package` 和 `--stock-package` 在隔离的 ARM64 虚拟机中对照两套 Recovery。两次只用 12.11 原版通用入口，未执行 KernelSU Next 修改版。工程包位于只读虚拟磁盘，经本地文件 FUSE 交给更新程序。使用虚拟显示、RAM 盘模拟的 misc 和两个无存储目标的 boot 槽位链接，不提供真实分区、用户数据、metadata 或 super。必须同时提供两个槽位名，否则本版启动服务在虚拟机中会误判当前槽位。日志仅按固定事件分类。

[两版对照记录](07-m1/ota-package-lab.json)显示 update_engine_sideload 选择 Recovery 证书归档、识别全量载荷并尝试准备 A 槽。因无法挂载 metadata，快照准备失败，它随后尝试直接覆盖已有分区，最后因缺少 super 中的 B 槽元数据而停止。同一份包用原版的唯一证书离线验证，三项均失败，但在本地文件路径中原版也走到了相同的停止点。因此这些事件无法区分签名接受与否，不能推断原版信任工程包。未观察到整包验签成功提示，也没有读完载荷。**不能用真机发送完整包来单独测试传输**。发送后可能直接进入更新流程，A 槽为目标也无法保证共享存储中的 B 槽可回退。

### A 槽映射、快照读取与屏幕

`system-lab` 在 12.11 原内核下使用工程包中的 132 MiB system 和两种合成 [LP 布局](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fs_mgr/liblp/include/liblp/metadata_format.h)。读取槽位 0 的主备元数据并核对校验值、分组、设备和区间，建立只读 dm-linear 映射。更新模型通过 dm-user 提供来自包内 system 的首个 4 KiB 替换块。挂载前校验整幅逻辑镜像，ext4 禁止日志回放。

普通映射和替换块映射均启动了 Velox 会话服务，确认锁定状态及心跳。主备不符、区间重叠、缺少替换块、旧块和镜像末尾损坏均未启动服务。这里仅模拟读取一个替换块，更新属性只用于选择实验分支。真实 [Virtual A/B](https://source.android.com/docs/core/ota/virtual_ab) 仍需依据设备快照状态完成压缩 COW 读取、服务交接、合并和回退。当前 A 槽诊断入口没有接入此挂载程序。

合成器可沿用唯一启用的 1440×3168 DSI 输出时序，将 720×1440 桌面按两倍居中显示，上下各留 144 像素，触控按相同几何关系换算并拒绝留白区。ARM64 编译和边界测试已通过。此版本单独编译，未替换上述传输样本中的程序。尚未从真机 A 槽启动桌面。

### 跨槽物理范围核对

`system-lab` 为槽位 1 增加了独立的主备 LP 元数据，在 A 槽两个区间之间安排合成的 system_b 和 vendor_b。实验读取槽位 0 和 1 各自的主备表，逐一检查 system_a 与 B 表内所有线性区间的交集。两项新增故障都在创建映射前被拒绝，一项破坏 B 槽的备用表，另一项让 vendor_b 指向 system_a，同时保留正确的校验值。合计九例在 12.11 原内核下通过。

这项检查只适用于实验中的独立全量映射。真实快照可以引用源数据，必须区分共享只读来源与可写目标。检查未接入 Recovery 的写入路径，不能保护真机上的 B 槽。

### 只读快照服务交接

在上述内存映射上，PID 1 打开 dm-user 通道并保留描述符。首个进程只处理一次 4 KiB 直接读取，PID 1 核对内容并确认该进程正常退出，然后启动接管进程。两次读取之间没有其他请求。接管进程通过管道报告就绪后，PID 1 关闭自己的通道副本，再读整幅映射。用例要求第二个进程重新提供替换块、全盘摘要匹配、只读挂载成功，最后进入锁定的 Velox 会话并收到心跳。接管进程提前退出时，PID 1 必须在挂载前停止。若交接成功但块内容过期，则由摘要检查拒绝。

这覆盖无并发请求时同一 dm-user 通道在两个进程之间的交接。两个进程均来自虚拟机的测试程序。尚未运行 Android snapuserd，未处理压缩 COW、真实切根或快照合并。

### 通过虚拟 USB 读取工程包

`tools/07-rom/first-boot-lab "$reference" --usb-package` 在两台依次启动的 ARM64 虚拟机中复用同一个只读 ZIP 卷。先运行 Velox 专用 Recovery，再用原版 12.11 Recovery 对照。启动前要求同一份工程包在 Velox 证书下通过三层离线验证，原版唯一证书下三项均不匹配。

两次均从模拟的一次性启动消息进入菜单，虚拟按键选择 Apply update → Apply from ADB。发送端仅连接 dummy_hcd 下的虚拟 USB 设备，收到 sideload 横幅后打开 sideload-host 通道。Recovery 自带的 minadbd 决定请求哪些 64 KiB 块。每次发送均核对连接编号、数据长度和应答。真实 SDK 客户端和完整字节对照由独立的本机测试覆盖。本用例未调用手机上的 ADB，也未向启动消息写入本地安装包路径。

[双版本虚拟 USB 记录](07-m1/ota-usb-package.json)中，工程包长 1,939,521,129 字节，共 29,595 个块。两版分别请求了 7 个不同的块，均含首尾块，传输回执均为 `DONEDONE`。两次均观察到更新程序使用证书归档、识别全量载荷、准备 A 槽、快照准备失败后尝试覆盖，最终因没有源槽元数据而停止。虚拟机只有只读包卷、内存盘和模拟分区名。两次均未读完整个包，也未观察到整包验签成功。

因此 `DONEDONE` 只能证明这轮请求结束。原版证书离线不匹配却也走到相同阶段，不能把阶段进展当作签名兼容证据。下一轮应提供可丢弃的 metadata 和 super 测试卷，核对快照正常及失败时的写入范围，并独立验证载荷签名、目标分区读回及 B 槽完整性。当前不在手机上发送此包。

### 完整工程包的独立写入回放

`python3 -B tools/07-rom/slot_replay.py "$reference/recovery.img"` 在本机回环地址接收 SDK 客户端发送的完整 ZIP，核对字节和三层签名后，以独占方式创建临时稀疏磁盘。按载荷中的目标顺序解码和写入，逐项核对目标摘要，最后写入 A 槽 LP 备用表和主表。B 槽的 33 个静态分区为空白占位，7 个动态分区各有 1 MiB 标记数据。前后核对这些范围、B 槽主备 LP 表和整套 GPT。

[独立回放记录](07-m1/ota-slot-replay.json)覆盖 29,595 个块、1,667 项操作及 40 个目标。启动测试从回放磁盘读取 boot_a 及 super 前 140 MiB，包含两槽元数据、B 槽标记和 system_a。其余区域在内存中按稀疏空间处理。虚拟机用测试入口挂载 system_a，启动会话服务并验证锁定状态和心跳。此路径没有执行 Recovery 更新引擎、打包的 init_boot 或桌面，未验证真实快照或机主的 B 槽。

### Recovery 的可写虚拟磁盘

`first-boot-lab "$reference" --storage-package` 使用专用 Recovery、菜单按键和 dummy_hcd 旁加载。`--local-storage-package` 使用同一套布局和本地文件入口，以隔离 USB 问题。两者均使用自动删除的 Docker 匿名卷和新建的稀疏文件。每次新建 69 个 GPT 表项，分别供 ZIP 卷、128 MiB 的 F2FS metadata、16 GiB 的 super 和两槽各 33 个静态分区使用。未提供用户数据分区。尺寸和 B 槽占位内容是测试输入，并不代表实机容量和数据。

仅在虚拟机型号和 RAM 盘检查通过后，测试程序使用 Recovery 自带的 make_f2fs 初始化虚拟磁盘的第二个分区。还要建立 /metadata/ota 和 snapshots 子目录。空白文件系统缺少前者时，本版快照管理器会因无法获取共享锁而卸载 metadata，随后尝试覆盖目标。测试观察到这种回退时停止虚拟机，无法保证回退发生前没有写入。

读回程序核对合成 GPT、B 槽两份 LP 元数据、静态区和动态标记数据，并按 12.11 内核 dm-snap-persistent.c 的 disk_header 和 disk_exception 解析快照。按线性区间拼接 COW 设备，使用替换块和未覆盖的原始块计算目标摘要。Android [用户态快照格式](https://android.googlesource.com/platform/system/core/+/refs/tags/android-14.0.0_r3/fs_mgr/libsnapshot/include/libsnapshot/cow_format.h)仅识别文件头，未实现压缩快照解码。

### 从 Recovery 写出的快照读取系统

[本地文件路径的快照启动记录](07-m1/ota-snapshot-boot.json)来自专用 Recovery 写入的虚拟磁盘。测试在 system_a 完整写入后读取其 LP 元数据和内核快照映射，重建 33,792 个替换块。所得 132 MiB 文件系统和 boot_a 分别匹配载荷清单，内核还匹配 12.11 参考记录。新虚拟机在内存中重新建立测试分区布局，只读挂载后启动 Velox 会话服务，确认锁定状态和看门狗心跳。这一步可在其他分区仍在更新时独立进行，不能证明完整安装、原始 init_boot 分流、桌面或快照合并成功。

[多线程 CPU 模拟对照](07-m1/ota-storage-usb-smp.json)中，虚拟 USB 旁加载进入快照映射阶段后内核崩溃。已确认 7 个内核快照头，尚无持久块映射。为单独观察传输，后续 USB 可写卷测试保留四个虚拟 CPU，使用单线程 TCG 调度。该设置仅用于虚拟机。

### 完整写入的本地文件对照

[本地文件结果](07-m1/ota-storage-local.json)来自专用 Recovery 的更新程序。它执行了 1,667 项操作，完成下载和写入后报告更新成功、等待重启。停止虚拟机后，33 个静态目标的实际字节和 7 个动态目标的快照视图均匹配工程包。内核快照共有 641,313 条映射。直接读取 7 个动态目标的底层区间，无一匹配目标摘要，因此不能跳过快照交接直接挂载。A 槽两份 LP 表一致，B 槽主备表、静态区、标记内容及 GPT 未变。

本次走本地文件入口，不经过 USB。虚拟机没有建模一加的完整启动控制和 UFS 状态，更新程序的成功消息不能证明引导器将选择 A 槽。未触发合并或验证合并后的回退。

### 虚拟 USB 写入与新内核接管快照

[可写存储复测记录](07-m1/ota-storage-usb.json)使用 `first-boot-lab <原版镜像目录> --storage-package`，由虚拟 USB 主机实现 sideload 协议。整个流程不连接手机。SDK adb 客户端的本机传输测试独立进行。

* 1,939,521,129 字节的工程包共 29,595 个不同块，最后一次确认时共 29,599 次请求。更新程序报告下载完成、文件系统验证和安装成功。虚拟主机等下一帧时返回内部错误 13，未记录到 DONEDONE。错误号只标识收帧步骤，无法区分等待超时、连接中断或帧格式异常。USB 端到端验收仍失败，未单独观察到 Recovery 整包签名验证。722 次检查点错误意味着还需单独验证断点续装。
* 关停虚拟 Recovery 后，33 个静态目标、7 个动态快照视图均与清单匹配，共 641,313 条映射。动态底层区间无一单独匹配。B 的主备 LP 表、数据标记、静态空间和 GPT 均未变。A 的七个底层分区各复用对应 B 分区的 1 MiB。快照存储与 B 无交集，但原地合并可能覆盖 B。该数值仅适用于合成布局。未执行合并。
* 新虚拟机使用读回的 boot_a 内核、测试 PID 1、重新布局的 LP 和独立内存副本。内核 dm-snapshot 重新打开 system_a 的 33,792 条持久映射，校验完整摘要后只读挂载，Velox 会话服务就绪、锁定状态和心跳通过。另做单块对照时，改动一个数据字节即在挂载前被拒绝。
* 虚拟启动控制服务对 boot_a 等设备的属性查询被拒绝。未验证实际选槽、包内 init_boot、系统标记启动成功、桌面和回退。下一步定位 USB 结束帧缺失与启动控制设备映射，验证不覆盖 B 的独立空间方案。禁止将此结果当作真机安装依据。

### 旁加载回执、保留 B 槽与虚拟桌面

在虚拟机的设备上下文里为静态分区沿用一加 UFS 对应的类型，不改变手机策略或 SELinux 模式。两轮测试都收到 DONEDONE，启动控制日志中均未再出现分区属性查询被拒绝。两次都没有模拟安装后的按键操作。首次缺回执的确切原因仍未确定，成功安装分支的最终交互仍需验证。

* [默认激活对照](07-m1/ota-storage-activation.json)使用旧工程包，传输 29,595 个不同块。厂商启动控制服务无法识别虚拟磁盘上的 xbl_a 和 xbl_b，无法标记启动成功或设置活动槽，更新失败。
* [延后激活测试](07-m1/ota-storage-deferred.json)在带字体的工程包中加入 SWITCH_SLOT_ON_REBOOT=0。构建参数为 `--dedicated-recovery --defer-slot`，继续使用 `first-boot-lab <原版镜像目录> --storage-package`。共 1,940,071,717 字节，29,604 个不同块，33 个静态分区和 7 个动态快照视图全部匹配。更新流程出现 kUpdatedButNotActive，Recovery 仍报告失败。记录 710 次检查点错误。不可据此认定安装、断点续装或真机选槽成功。
* 第二台虚拟机从读回的 boot_a 内核和 system_a 持久快照启动，使用测试 PID 1、720×1440 VKMS 和合成输入。工程系统增加桌面必需的两份 DejaVu 字体及许可文件。校验锁屏、键盘焦点、解锁事件、进入 Home 页面及进程存活。没有验证手机面板、真机触控或工程包内的 init_boot。
* 在另一份临时稀疏文件上，独立复制演练从所有已占用区间之后分配空间，写入七份快照视图并按清单读回。确认新映射与 B 槽无重叠，模拟发布、恢复 A 的两份 LP 表，核对 B 槽两份表和 7 MiB 标记。该文件只复制了布局前缀和新 A 数据，原快照仍在只读源盘。演练没有改变 Recovery 的合并行为，原地合并仍可能覆盖 B。未验证断电恢复。
* `super_capacity.py` 仅供机主单独授权后核对实际布局。限定机型、系统、B 槽、分区名、容量及设备类型，只读开头 99 个 4096 字节块，检查三组主备表并统计并集。仅估计当前尾部能否容纳一份动态分区副本，不含新增快照、分配碎片和后续升级开销。空间充足也不能授权刷写。

### 三个独立动态分区与四个只读复用分区

[SDK 本机回环和精简布局启动记录](07-m1/ota-compact-boot.json)可用 `tools/07-rom/compact-lab "$OTA_12_11"` 复现。输入为固定的 crDroid 12.11 原版 ZIP 和当前 Velox 工程包。SDK 仅向本机隔离端口发送完整工程包。校验收到的文件和三层签名后，在断网容器内创建临时 16 GiB 稀疏磁盘。没有连接手机或向手机传包。

* 从原版 ZIP 重建七个 B 槽动态分区并读回。仅当原版与工程包中 odm、vendor、system_dlkm、vendor_dlkm 的长度和目标摘要逐项相同时，才为这四个 A 槽分区复用同名 B 槽区间。全部分区使用只读属性。
* 模拟只允许尾部 900 MiB 用于新增数据。system、product、system_ext 分别占 132、12、12 MiB，合计 156 MiB。这是动态分区净增量，完整 ZIP 仍约 1.94 GB，不包含在此预算中的还有安装临时空间和快照。模拟 B 布局按原版目标重建，没有复制机主实际的分区表。
* 在写入 A 的两份布局表前核对七个目标，发布后重新按表读取。QEMU 只读连接整份虚拟 super。测试 PID 1 加载虚拟磁盘驱动，确认块设备只读，解析 A、B 主备表，直接映射并校验 system_a，在不提供快照文件的条件下进入锁屏和主屏。结束后重新验证 B 槽七个目标及两份布局表，并恢复测试表。
* 该实验只启动工程包的 boot 内核和 system_a，未验证其余六个分区在真机运行，也没有使用包内 init_boot。测试程序在虚拟盘上布置区间，现有 Recovery 不会自动按此方案安装。原地合并、未来 OTA 对共用区间的写入、断电恢复和实际选槽仍需验证。禁止将已有工程包导入手机。

容量核验允许非活动表及其镜像同时全零，仍拒绝损坏表、镜像不一致和缺少 B 槽系统区间。经机主另行授权，`shared_check.py` 只在手机端核对四个候选逻辑分区的设备名、长度和完整摘要，仅返回分类。任意不匹配都不能直接按上述方案复用。安装前仍需重新核验映射、内容和快照状态。

作为对照，[完整独立副本启动记录](07-m1/ota-private-boot.json)使用 `--local-storage-package`。专用 Recovery 从本地文件生成七份动态快照，更新返回未激活，记录 571 次检查点错误。先用快照启动虚拟桌面，再在另一份有充足空间的临时磁盘上完整复制七个动态目标，按新表直接启动桌面并复原布局表。完整复制的空间需求高于精简方案，两项实验均未确认 Recovery 安装成功。

## 精简布局接入虚拟 Recovery

离线构建时给 `rom.py` 同时传入 `--dedicated-recovery --defer-slot --compact-codecs`，随后运行 `tools/07-rom/first-boot-lab <原版镜像目录> --compact-storage-package <12.11原包>`。仅用于断网虚拟机，不连接手机。完整包保留四个共用目标的数据。其余目标中的 BZip2 操作改用 XZ 或原始数据，以便虚拟安装程序逐块处理。

1. 主机核对原包摘要和工程包三层签名，按本次完整 ZIP 生成固定写入计划。把测试安装程序放入专用 Recovery 的临时内存盘，替代其中的 `update_engine_sideload`。该程序要求 QEMU 机型和固定的虚拟磁盘布局。独立 Recovery 镜像和 ZIP 内的 Recovery 仍使用原更新程序，现有启动入口仍检查原程序摘要。
2. 由虚拟按键进入菜单，虚拟 USB 主机向 minadbd 提供整个 ZIP。安装程序从旁加载文件系统读取并核对整包摘要、布局和四个共用区间，再向 33 个模拟 A 槽静态分区和尾部三个独占区间写入并读回。每个操作校验摘要，分区写完后同步并核对目标摘要。最后先更新 A 槽备表，再更新主表。没有请求激活槽位或执行快照合并。
3. 主机独立检查 GPT、B 槽七个原版动态目标和 33 个空白静态分区，核对 A 槽全部 40 个目标。保留 super 内偏移，用另一台虚拟机只读启动写入的 boot_a 内核和 system_a。测试入口和虚拟屏幕可验证锁屏、输入及桌面。它没有运行包内 init_boot，也没有经过手机引导器选槽。

写入完成、旁加载完成和正常启动单独判断。即使虚拟桌面可用，缺少任一项完成证据仍标记本轮安装未完成。虚拟机通过也不代表可以安全切槽。真实设备仍需处理既有快照、断电恢复、未来更新对共享区间的写保护，以及包内启动入口挂载 A 槽并启动显示服务。

[无按键对照](07-m1/ota-compact-no-key.json)和[菜单确认实验](07-m1/ota-compact-recovery.json)使用同一份 1,940,153,835 字节的工程包。对照组写完 36 个目标、复用四个目标并发布布局后，虚拟 USB 主机等待结束回执超时，启动消息仍为恢复请求。实验组仅在发布后约 12 秒且启动消息仍为恢复请求时模拟一次电源键。随后主机收到 `DONEDONE`，覆盖 29,605 个不同的 64 KiB 块（末块不足 64 KiB），Recovery 记录状态 0，启动消息归零。该现象只说明这一虚拟环境中的确认有效，未确定当时屏幕上的具体选项，不应在手机上按时模拟按键。

报告中 `cases.storage.recovery_complete` 表示虚拟 Recovery 已完成本次暂存。顶层 `sideload_verified`、`device_boot_verified` 仍为假，真机未安装此包。启动前从最终 ZIP 重新取出 init_boot 和 Recovery，核对 A 槽入口中的证书包与更新程序摘要，并确认更新程序与 12.11 原版相同。该检查可防止误将虚拟机替换过的安装程序当作已配对的发布组件。

## 一加 12 存储驱动核对

`python3 -B tools/07-rom/ufs_plan.py` 从工程 ZIP 读回 vendor_boot，核对 12.11 原版摘要、模块别名、硬依赖、前置软依赖、加载和禁用清单。以 Pineapple UFS PHY 和主控制器为起点，得到 [34 个模块的依赖顺序](07-m1/ota-ufs-plan.json)。它仅描述模块之间的依赖，不能据此直接驱动硬件。

机主单次授权后，`ufs_binding.py` 在 crDroid 的 B 槽只读核对。16 GiB 的 super 设备归属于预期控制器，34 个模块目录均可见，匹配到一个目标 PHY。控制器的 19 条 supplier 链接中，只有 1 条的直接驱动模块落在上述清单。其余 18 条尚未归类，不能视作缺少 18 个模块。后续需按设备树、上级设备和供电驱动补齐对应关系。本轮未读取分区内容、加载模块、切换槽位或重启。
