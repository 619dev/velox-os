# 一加 12 · 用手机内核配置验证早期启动

[开发计划](plan-0.7.md) · [精简内核对照](07-builtin.md) · [USB 身份记录](07-m1/boot-path.json)

**已构建 6.1.174-velox-target，在 QEMU 完成 7 组构建测试和 18 组载荷测试。另在虚拟机加载了 53 个 USB 相关模块和 19 个设备树资源相关模块。真机启动、硬件绑定与独立救援均未验证。**

[构建回执](07-m1/target.json) · [串口摘录](07-m1/target-serial.txt) · [接口检查](07-m1/target-interfaces.json) · [配置差异](07-m1/target-config-delta.json)

| 场景 | 结果 |
| --- | --- |
| 原有外部内存盘 | 内核选择 /velox-init，完成只读根和降权子进程验证 |
| 无 bootconfig | 拒绝进入子进程 |
| 模拟匹配的主板输入 | 子进程就绪后记录内核日志标记 |
| 模拟错误槽位、覆盖编号、芯片版本或缺少身份参数 | 四组均拒绝，未发出成功标记 |

首次模拟时，在 nodev 挂载之后打开内核日志设备失败。调整为通过身份与隔离检查后、重新挂载前打开日志设备。修复后既保留 nodev，又能在 QEMU 串口观察到成功标记。尚未证明可从真机重启后读回标记。

## 构建范围

基于 crDroid 12.11 的 PJD110，沿用已核验的源码归档及 OPlus 候选驱动目录。从匹配的 boot.img 提取配置并与手机采集的摘要比对。指定内置归档和 rdinit=/velox-init，保留厂商外部内存盘。用 -velox-target 后缀区分本地内核与手机内核。构建只生成 ARM64 Image，不生成手机刷机包。

工具链为 Debian Clang 19.1.7、LLD 19 和 pahole 1.30。手机记录为 Android Clang 21、LLD 21 和 pahole 1.25。olddefconfig 后额外变化 11 项，上轮为 16 项。模块 BTF 及其兼容配置已恢复。其余差异包括工具版本、链接能力检测、Rust 探测和内置内存盘选项。

## 主板检查

[入口代码](../platform/oneplus12/ram/start.c)仅在编译目标实验时启用[主板检查](../platform/oneplus12/ram/waffle.h)。除 QEMU 独立对照外，要求设备树兼容项为 qcom,pineapple，SoC 编号和版本为 557、131072。只读检查 sysfs 里的 UFS 和块设备，并检查原有 /init、模块清单和 bootconfig。要求 qcom、a600000.dwc3、设备树索引 2、覆盖索引 11、项目号 22825 和 B 槽。实际引导器是否逐项通过 bootconfig 提供这些值仍未知。Android 属性与内核早期参数不能直接等同。

入口在重新挂载根目录前核对 /dev/kmsg 是 1:11 字符设备，以只写模式打开，执行子程序时自动关闭。子进程降权后只在临时内存中报告就绪，父进程复查隔离和卸载情况，随后才发送固定内核日志标记。程序不加载模块，不执行 Android /init，不挂载用户分区。该标记只供实验诊断，不能认证设备或证明独立恢复。

[模拟输入](../tools/07-m1/target/fixture.py)取本地 vendor_boot 和 dtbo 的已记录索引，在内存里合并设备树。只将根节点的两个身份属性复制到 QEMU virt 设备树，其余内存、CPU 和外设仍为虚拟机配置。四个 androidboot 参数依据 USB 记录合成。此项检查验证匹配与拒绝逻辑，不证明真机已将这些字段传入内核。

## 真机命令行与无串口对照

[Android 只读采集器](../tools/07-m1/early_args.py)只回传白名单中的参数。正常运行的 PJD110 在 B 槽报告 init=/init、console=ttynull、loglevel=6 和两个 bootconfig 标记，未见 rdinit 覆盖项。[实测记录](07-m1/early-args.json)显示六个 ro.boot 属性与预期一致，但对应的 androidboot 键均未出现在可读命令行中。普通 shell 不能读取 /proc/bootconfig。不能由此证明真实的早期参数与模拟输入完全相同。

匹配源码的 [init/main.c](https://github.com/crdroidandroid/android_kernel_oneplus_sm8650/blob/f870a38a253682fa9cedc3c2982b30b18e26836a/init/main.c#L1674-L1694) 先尝试 ramdisk_execute_command，再处理 execute_command。入口缺失或执行失败后的行为需单独验证，不能假设会安全返回。

[参数重放结果](07-m1/entry-replay.txt)来自已记录的目标内核和虚拟设备树。外部命令行添加实测 init=/init 与日志级别，rdinit=/velox-init 仍来自内核。重放只覆盖筛选出的启动参数。主板身份字段沿用模拟值，未读取任何手机内存。

| 对照 | 观察 |
| --- | --- |
| loglevel=6，虚拟串口 | Velox 内核标记和标准输出就绪，内核入口提示被过滤 |
| loglevel=7，虚拟串口 | 明确出现一次 Run /velox-init as init process，未运行 Android /init |
| 无串口，模拟匹配身份 | 关机后在虚拟 ramoops 控制台找到一次标记 |
| 无串口，轮次标识格式错误 | 记录一次 reject run id，未启动工作进程 |
| 无串口，缺少身份参数 | 记录一次 reject missing key，随后关机 |

无串口实验只检查 QEMU 临时内存文件中为本次测试保留的 256 KiB 控制台，退出后删除临时文件。地址为虚拟机专用。实验未证明真机内存跨重启保留或 Recovery 有读取权限。未附轮次标识的记录无法区分不同轮次。

[Recovery 只读检查器](../tools/07-m1/recovery_logs.py)要求单一已授权的 recovery 传输、匹配的内核和主板属性。在设备端比对六个配置项并检查上一轮控制台的内核、重启和 PID 1 结果。只返回预设类别，不导出日志。无法进入 Recovery shell 时停止。工具没有重启、刷写或修改授权的功能。由 Android 发起的 Recovery 往返不算独立救援。

## 实机 Recovery 往返

[本次实测](07-m1/recovery-visit.json)由正常运行的 B 槽发起。机主授权后使用 ADB 重启到现有 Recovery，待机主在菜单允许 ADB 后，核对了内核和六项 ro.boot 属性。Recovery 与正常 Android 的可见 init、console、loglevel 和 bootconfig 标记一致。此处仅核对筛选出的字段。

Recovery 提供 UID 2000 的 shell，SELinux Enforcing。pstore 已挂载，但 shell 无权访问目录，/proc/bootconfig 也不可读。unknown 表示无法核实，不代表没有日志或缺少参数。没有提权、读取原始分区、修改挂载或加载测试镜像。

ADB 正常重启返回 crDroid 12.11，确认 sys.boot_completed=1、ro.bootmode=normal、槽位为 B。重启前后设备清单逐字节相同，重新采集的早期参数检查结果一致。未读取或验证用户数据内容。可用[离线比对器](../tools/07-m1/recovery_visit.py)复核本轮 before.json、recovery-final.json 和 after.json。此路径依赖可启动的原系统，不能计入 H1。后续不应依赖普通 Recovery ADB 直接读出 Velox 标记。

## 驱动接口检查

[静态检查器](../tools/07-m1/target/interfaces.py)在临时目录中解析已核对摘要的 vendor_boot 内存盘。按 modules.dep 计算 USB、UFS 和正常启动列表的依赖，另检查全部模块。各组存在重叠。逐项比较模块 __versions 要求的 CRC 与内核 vmlinux.symvers 或同组模块 __kcrctab 中的导出 CRC，单独报告缺失、多个候选和不一致。各项计数为引用次数。同一个符号可被多个模块引用。

| 范围 | 模块数 | 内核引用匹配 | 模块间引用匹配 | 有差异的模块 |
| --- | ---: | ---: | ---: | ---: |
| USB | 53 | 2596 | 187 | 0 |
| UFS | 33 | 1884 | 102 | 0 |
| 正常启动依赖 | 124 | 4822 | 540 | 0 |
| 全部 vendor_boot 模块 | 374 | 16413 | 1960 | 0 |

内核导出 15576 个符号，module_layout CRC 为 0xea759d7f。此检查仅覆盖声明版本的符号。没有插入模块，也没有验证签名、命名空间、初始化次序、设备树绑定、实际供电、存储写入行为和驱动运行。内核源码 kernel/module/version.c 的 same_magic 在有 CRC 时单独处理版本前缀，不能只看版本字符串判断兼容性。

## 本地复现

先按[内置入口实验](07-builtin.md)准备两份核对过摘要的源码归档和构建镜像。以下命令从仓库根目录运行，RUN/images 中应有已核验的 boot、init_boot、vendor_boot 和 dtbo 镜像。首次创建工具镜像需要联网，其余编译和验证在断网容器内运行。请依次运行两个实验，它们共享编译缓存。

```sh
mkdir -p out/07m1/target
docker tag "$(cat out/07m1/builtin/builder.id)" velox-local:kernel-lab-cfe37658
docker build --pull=false --iidfile out/07m1/target/builder.id - < tools/07-m1/target/Dockerfile
tools/07-m1/target/run "$RUN/images"
python3 -B -m unittest discover -s tools/07-m1
```

对已有实验记录，TARGET 指向与 target.json 摘要一致且含 board.dtb 的构建输出目录。执行以下离线对照，无需接手机。

```sh
tools/07-m1/target/replay "$TARGET" "$RUN/images"
```

不得把本地 Image 作为真机启动包。引导器分区标记的潜在更新、独立救援和真机早期日志读取仍待核实。

## 不依赖 Recovery 的启动回执实验

[七组测试记录](07-m1/acm.json) · [虚拟串口实现](../platform/oneplus12/ram/acm_lab.h) · [日志检查](../tools/07-m1/acm/check.py)

使用同一份 normal.initrd 和精简 ARM64 虚拟内核。PID 1 确认根目录只读、存储隔离和降权工作进程就绪后，通过 ConfigFS 在 dummy_udc.0 上注册 ACM。虚拟主机分两次发送带 128 位随机值的请求，核对带原值的 worker-ready 回执并确认。检查器还要求串口枚举、应答、断开和关机顺序正确。随机值用于区分测试轮次，不能认证设备身份。

缺少 bootconfig 或工作进程启动失败时不得枚举。非法字符、请求不完整、主机预期值不匹配和错误确认均不得产生成功记录。收发两端都在同一虚拟机内，测试结果由 QEMU 串口日志核对。实验用 USB 标识只用于虚拟总线，编译时禁止与 VELOX_WAFFLE_PROBE 同时启用。

复用上文已准备的源码卷和目标构建目录，在项目根目录执行

```sh
tools/07-m1/acm/run "$TARGET"
```

两个内核配置都内置了 ConfigFS 和 ACM 所需的七项功能。目标配置没有虚拟控制器，USB_DWC3_MSM 为模块。仍需验证一加 12 在没有 Android 服务时能否初始化控制器、进入设备模式并对外枚举。此次实验没有加载厂商模块，也没有验证物理 USB 或真机返回路径。

## OTA 驱动加载对照

[十八次启动记录](07-m1/phy.json) · [测试入口](../tools/07-m1/target/phy.py) · [虚拟机模块清单](../platform/oneplus12/ram/phy_lab.h)

用 crDroid 原内核和现有 Velox 目标内核分别启动无磁盘 ARM64 virt。为运行专用测试入口，实验在外部 normal.initrd 前加了只包含 /velox-init 的内存盘片段。原内核额外指定 rdinit。两套内核文件均保持原样，测试不验证引导器会接受该片段。复用目标构建目录和已核验的 OTA 镜像目录执行

```sh
tools/07-m1/target/phy "$TARGET" "$RUN/images"
```

| 每套内核的场景 | 观察结果 |
| --- | --- |
| 物理层及依赖 | 9 个模块加载成功。sysfs 显示 msm-usb-ssphy-qmp、msm_eusb2_phy、eusb2-repeater 三个平台注册记录。 |
| 扩展依赖 | 共加载 41 个模块。除物理层外，还核实了 pmic_glink 和 ucsi_glink 的平台注册。两套内核的 DebugSymbol 都找不到对应硬件节点。 |
| 41 个模块后直接尝试开关和控制器 | 两次加载均返回 ENOENT。内核分别报出两个缺失的充电通知接口和两个缺失的开关接口。 |
| 完整 USB 依赖 | 53 个模块按顺序加载成功。wcd-usbss-i2c-driver 和 msm-dwc3 均完成注册。sysfs 核验两者都未绑定设备，UDC 列表为空。 |
| 加入板级资源 | 在 41 个模块之后、充电管理和开关之前加载额外的 19 个模块。两套内核均加载全部 72 个模块，控制器仍未绑定。 |
| 先加载资源驱动（staged） | 先加载基础模块、时钟、供电、总线和物理层，再加载最后 12 个模块。核对实机记录的 14 个驱动目录及其中 12 个模块链接。均未绑定实际设备，UDC 列表为空。 |
| 等待硬件绑定（wait-board） | 仅加载前 60 个模块。虚拟机上 11 个前置节点都未绑定，超时后在充电管理、开关和主控制器加载前停止。 |
| 单独加载 ucsi_glink | 两套内核均拒绝加载，报告缺少三个 PMIC GLINK 和三个 IPC 日志接口。 |
| 省略 repeater | 两套内核均报告缺少 usb_add_repeater_dev 和 usb_remove_repeater_dev，拒绝加载中继器。 |

原内核在 /sys/kernel/btf 下列出全部测试模块。Velox 目标内核仅列出 vmlinux，同时报告 BTF 类型信息不匹配。模块成功注册不能证明调试类型信息或运行时行为一致。未调整内核校验选项。后续需对照构建工具链和内核类型布局。

在 41 个模块的基线上，wcd_usbss_i2c 需要 oplus_chg_v2 提供 register_chg_glink_notifier 和 unregister_chg_glink_notifier。开关加载失败会让 dwc3_msm 缺少 wcd_usbss_dpdm_switch_update 和 wcd_usbss_switch_update。两套内核的反向测试均复现了这四个缺失符号。完整实验按顺序补齐依赖，未使用替代函数或强制加载。

充电管理初始化报告发现 60 个子模块。日志还包含 optiga 初始化的 ERROR 级别 start 信息以及关机时的 feedback 空指针提示，详见 JSON 中的 diagnostics。虚拟机没有一加 12 的板上设备，无法判断实际回调、供电、USB 角色以及 [NVMEM 和固件路径](07-m1/controller-modules.json) 的行为。真机入口编译时排除该测试。独立救援与安全返回仍待验证。

## base2 与 board11 的 USB 资源

[设备树检查结果](07-m1/usb-resources.json) · [解析代码](../tools/07-m1/target/resources.py)

按实机记录的项目号 22825，在内存中合并 OTA 的 base2 和 board11。解析控制器、PHY、中继器、开关及其 I²C 总线的时钟、复位、互连、IOMMU、DMA 和供电引用。每条引用按提供者声明的参数个数解析，保留互连两端和共享时钟。未把手机设备树交给 QEMU 执行。

在原 53 个模块之外，找到 10 个候选资源驱动和 9 个附加依赖。新增模块中，i2c_msm_geni 和 msm_gpi 不在 vendor_boot 常规 modules.load 的依赖集合中。72 个模块的 3,665 个版本化符号引用全部匹配。记录中的 symbol_order_after_usb 只描述相对于原集合的符号依赖顺序。虚拟机还单独验证了把这些模块提前到第 41 个模块之后的顺序。

of_alias 表示模块别名匹配，module_string 只表示模块内含兼容字符串。ancestor 为真时，匹配发生在祖先节点。固定时钟和 GENI 总线仅核对了内核配置与内核镜像中的兼容字符串。实际驱动探测仍取决于板上的电源、时钟、固件和总线状态。下文记录了 crDroid 实机绑定对照。

复核时从项目根目录运行

```sh
tools/07-m1/target/resources "$RUN/images" "$TARGET" > "$RUN/usb-resources.json"
diff -u docs/07-m1/usb-resources.json "$RUN/usb-resources.json"
```

### 正常系统只读对照

在机主同意并接好已授权的手机后，从项目根目录运行 `PYTHONPATH=tools/07-m1 python3 -B -m target.bindings`。检查前后均核对 crDroid 构建、内核、B 槽及设备树编号。脚本仅对预设的总线设备路径读取设备树链接和驱动链接。只有设备树完整路径相同时才记录驱动名。空值表示无法确认，可能是权限或设备命名差异。模块目录可见也不能单独证明设备绑定成功。

[实机驱动记录](07-m1/crdroid-bindings.json)来自正常运行的 crDroid B 槽。普通 ADB 无法用 readlink -f 跟随 of_node，改为在主机上根据设备链接还原相对路径，核实 14 个节点的驱动名称。12 个节点可读到模块链接，dwc3 和 geni_se_qup 的模块链接为空。普通 shell 无权列出 /sys/class/udc。

WCD 开关绑定 wcd-usbss-i2c-driver。其所在的 a8c000 总线绑定 i2c_geni，设备树的 tx 和 rx 均指向 a00000 的 gpi_dma，实机模块分别是 i2c_msm_geni 和 msm_gpi。两者均保留在 72 模块测试中。这次检查不能确认启动时序、DMA 实际传输、Velox 原生绑定或 USB 枚举。

### 先验证资源驱动，再检查设备绑定

[加载顺序](../tools/07-m1/target/stages.py)取自离线模块依赖和设备树资源分析。脚本核对实机的驱动与模块对应关系，以及 I²C 的两条 DMA 通道。每增加一个模块，都检查已有内核和模块能否提供它所需的版本化符号。这个顺序是实验方案，实机读取的链接无法还原 crDroid 的启动时序。

两组实验各自从冷启动开始。staged 只对照注册情况，不能作为硬件就绪条件。wait-board 在加载前 60 个模块后检查 11 个前置节点，约一秒内最多检查 21 次。检查器按 sysfs 目录的设备号和 inode 核对模块、设备树节点与驱动回链，要求恰好一个匹配。超时时间只用于虚拟机测试。这个用例专门验证缺少硬件时停止，即使检测到意外绑定也不会继续加载。主机端用临时目录另外验证了匹配、缺失、错误和重复链接。

这两组实验只编入无磁盘虚拟机测试入口。实际一加 12 的供电时序、设备探测、充电回调、USB 枚举和安全返回仍待验证。

## PID 1 超时和虚拟机重启

[双启动实验记录](07-m1/restart.json) · [测试入口](../tools/07-m1/target/restart.py) · [内存回执](../platform/oneplus12/ram/return_lab.h)

PID 1 使用单调时钟，最多等待工作进程 3 秒。超时后发送 SIGKILL，再给内核 500 毫秒回收进程。若仍未退出则报告清理失败。读取就绪文件时禁止跟随符号链接，使用非阻塞模式，仅接受降权用户创建的普通文件，并核对长度和内容。这些时限只覆盖子进程等待，无法处理内核本身卡死或无法返回的驱动调用。

双启动用例仅在无磁盘 ARM64 virt 中运行。使用同一份外部内存盘，前置专用实验入口，以 QEMU 预留的 2304 KiB RAM 保存内核控制台。每轮使用新生成的随机值标识本次结果。首次进入时检查结果并请求重启。再次进入同一实验入口时读取上一轮控制台，核对随机值、结果和记录唯一性，随后关机。读到不匹配的旧记录会拒绝重启。若重启后保留内存完全丢失，无法据此区分首次启动，宿主为每组设置了 55 秒超时。

| 首次启动场景 | 重启前的预期结果 |
| --- | --- |
| 工作进程正常完成 | 确认就绪并卸载临时目录 |
| 找不到工作进程 | 拒绝执行 |
| 工作进程停止响应 | 超时并回收子进程 |
| 就绪路径为命名管道 | 拒绝异常文件 |
| 等不到硬件绑定 | 在加载充电管理之前停止 |

分别使用 crDroid 原内核和重建的 Velox 目标内核。每组要求恰好两次进入 /velox-init、一次重启、一次关机。第二次进入时不得重复加载测试模块。复核命令如下。

```sh
tools/07-m1/target/phy "$TARGET" "$RUN/images" --restart
```

真机入口不编入本实验的重启逻辑。实验未切换系统、启动 Android 或访问手机。它不能证明引导器能安全临时加载，也不能证明一加 12 在失败后可以返回 crDroid。

### 按一加 12 的 PSCI 调用方式复测

[十组重启记录](07-m1/restart-smc.json) · [设备树与日志检查](../tools/07-m1/target/smc.py)

OTA 的 base2 与 board11 合并后，/soc/psci 节点声明 arm,psci-1.0 和 smc，目标内核内置 ARM_PSCI_FW。为匹配该调用方式，给 QEMU virt 开启 virtualization，并检查实际生成的 /psci 节点。实验只使用虚拟机自己的设备树，未加载 qcom_dload_mode 或 qcom_reboot_reason 模块。

两套内核各复测上表五个场景。每次重启前后都从设备树初始化 PSCI，虚拟固件报告 PSCI 1.1，上一轮结果均可读回。未跟踪具体固件调用。此结果不能证明手机的固件实现、内存保留、启动槽选择或 crDroid 返回行为。

```sh
tools/07-m1/target/phy "$TARGET" "$RUN/images" --restart-smc
```

## 一加 12 的 v4 启动载荷对照

[镜像检查记录](07-m1/image-v4.json) · [封装与解包检查](../tools/07-m1/target/image_v4.py)

使用已核验的 boot、vendor_boot、init_boot 和 dtbo。先用原版内核和原版头中的系统版本字段重新生成 v4 头、内核区和对齐填充。结果与 OTA 的 boot 有效载荷逐字节一致。原始边界取自已核验镜像的 AVB 页脚。实验在内存里换用 Velox 内核，没有复制原版校验数据、签名或分区尾部，也没有导出可刷写的镜像。

| 项目 | 原版 | Velox |
| --- | ---: | ---: |
| v4 有效载荷（字节） | 35,647,488 | 35,975,168 |
| ARM64 内核文件（字节） | 35,641,856 | 35,969,536 |
| 内核头声明的内存占用（字节） | 36,306,944 | 36,634,624 |

两份内核各自的 ARM64 头和 EFI 头给出的内存范围一致。Velox 的内存占用比文件长度多 665,088 字节，比原版内存占用多 320 KiB。载荷小于已记录的下载和分区大小上限。上述上限没有说明引导器给内核分配的实际内存范围。

从实验载荷中重新取出内核并核对摘要。校验 vendor_boot 的单个通用内存盘片段，拼接 init_boot 和启动配置，核对外部内存盘摘要。QEMU 直接加载解包后的内核，沿用虚拟硬件和模拟的主板身份。五组串口测试中仅匹配场景进入 Velox 工作进程就绪状态，槽位错误、覆盖编号错误、芯片版本错误和身份缺失均未发出成功标记。另三组关闭串口，分别验证正常就绪、缺少身份字段和覆盖编号不符。

本实验没有运行一加引导器，无法验证它是否接受载荷、实际装载地址、槽位标记变化或安全返回。复现时使用上文的目标内核输出目录和 OTA 镜像目录。

```sh
tools/07-m1/target/image-check "$TARGET" "$RUN/images"
```

### 一加 12 的启动内存布局

[离线计算记录](07-m1/placement.json)使用同一份 OTA 的 ABL、boot、vendor_boot、init_boot、dtbo 和目标 Image。可选的第三个参数指向本地提取的 abl.img。工具只读取并解压 ABL，核对分区和 PE 摘要，不执行固件。保留原有两参数用法时只运行镜像和虚拟启动检查。

```sh
tools/07-m1/target/image-check "$TARGET" "$RUN/images" "$ABL_IMG"
```

以下数值仅适用于已核对的普通 v4 分拆启动输入、未压缩 ARM64 Image 和当前模拟启动配置。所有偏移都相对内存窗口起点。计算假设地址无回绕，备用基址的 0x80000 位为零。

- ABL 的 0x745c 至 0x7504 尝试取得 KernelBaseAddr 和 KernelSize。查询失败时，ARM64 备用窗口为 86 MiB，内核偏移为 512 KiB。查询成功时，0x768c 至 0x76b0 对这两份 Image 采用头部的零偏移。
- 0x76b4 至 0x76f8 从窗口顶部扣除合并内存盘向上对齐到 4 KiB 后的长度，再扣一页。设备树起点在内存盘之前 2 MiB 加一页。0x7a18 至 0x7a2c 比较内核运行时长度与设备树起点到内核起点的距离。
- 本次将 base2 和 board11 合并压紧后为 980,473 字节。设备树间隔余量为 1,120,775 字节。两个内存盘合计 20,203,857 字节，加上含尾部的 351 字节模拟配置后余量为 5,456 字节。真机追加的属性、配置和其他保留区未测量。

| 内核 | 动态路径最小窗口（字节） | 备用路径内核至设备树余量（字节） |
| --- | ---: | ---: |
| crDroid OTA | 58,617,856 | 31,035,392 |
| Velox | 58,945,536 | 30,707,712 |

备用路径下两者均可容纳。动态窗口若介于两个最小值之间，原内核可容纳而 Velox 会重叠。当前 PJD110 在 crDroid B 槽正常运行时，普通 USB 调试 shell 无法读取设备树 chosen 下的 linux,initrd-start、linux,initrd-end 或 /proc/iomem。尚未确认实际窗口、所选路径和固件追加内容。本次未重启手机，未验证真机启动或返回。

### 用 XBL 配置交叉检查主板保留区

在仓库根目录运行下列命令。传入与 receipt.json 摘要一致的完整 OTA ZIP。此模式同时执行上面的 ABL 检查、八组常规虚拟启动、七组固定地址关机和三组固定地址故障复位实验，额外生成 [download.json](07-m1/download.json)、 [window.json](07-m1/window.json) 和 [direct.json](07-m1/direct.json)。

```sh
tools/07-m1/target/image-check "$TARGET" "$RUN/images" --ota "$OTA"
```

工具在无网络容器内校验 ZIP、ABL、UEFI 和 xbl_config 的摘要，临时提取三个固件分区，不执行固件。该版本 xbl_config 中第二棵设备树的 /soc/memorymap 下，MemLabel 为 Kernel 的唯一节点声明了 256 MiB 区间 `[0xa8000000, 0xb8000000)`。前一段 UEFI_RESV 结束于起点，后一段 DXE_Heap 从终点开始。整个窗口与其余 24 个 XBL 区间、base2 与 board11 合并后的 39 段固定保留区均无重叠。边界恰好相接可通过，重叠一个字节就会中止检查。

若 ABL 取得的 KernelBaseAddr 和 KernelSize 与这份配置相同，并沿用本次内存盘与模拟启动配置，则有以下布局。地址只用于离线比对。

| 项目 | 条件推算值 |
| --- | --- |
| Velox 内核末端（不含） | `0xaa2f0000` |
| 设备树起点 | `0xb6ab9000` |
| 内存盘起点 | `0xb6cba000` |
| 内核末端到设备树起点 | 209,489,920 字节 |

合并后的 /memory 仍为零值。另有 15 个按大小动态申请的保留节点、2 个全零占位项，无法据此确定运行时内存图。尚未确认已安装固件与 OTA 一致，也没有观测到实际参数传递。该结果不能证明临时启动安全、引导器接受镜像或手机能返回原系统。

### 从 UEFI 传参到固定地址虚拟启动

在相同 OTA 的 UEFI 分区中，检查首个 gzip 固件卷内的 QcomBds 模块。下列地址为各自 PE 内的相对地址。

- QcomBds 在 0x6744 至 0x6758 查询 Kernel 区域。成功分支在 0x6794 至 0x67e0 将区域记录偏移 32 和 40 处的两个 8 字节字段分别传给 SetVariable，变量名为 KernelBaseAddr 和 KernelSize。
- ABL 查询这两个变量时使用相同的厂商 GUID。0x7490 至 0x7494 合并两个返回状态，均为零才进入动态路径。静态检查无法确认区域查询和两次写入在手机上成功，也无法排除固件在运行时调整区域。

上面的 `--ota` 命令还会按 XBL 配置推算的三个地址，使用 QEMU 通用加载器分别放置解包后的 Image、虚拟设备树和外部内存盘。入口代码仅用于虚拟机，传入设备树指针并清零 x1 至 x3，然后跳转至 Image。设备树保留 virt 的 CPU、内存和外设，填入模拟主板身份、启动参数和内存盘边界。实验没有执行一加固件。

三组开启串口的固定地址实验均读取 331 字节的启动配置，执行 /velox-init 并正常关机。模拟 B 槽时工作进程就绪，改为 A 槽后入口拒绝不匹配的输入且未发出就绪标记。该结果验证目标内核可以在虚拟机的这组物理地址上运行。真机实际地址、固件是否接受载荷和返回 crDroid 的能力仍未验证。

### 固定地址启动后的主动关机

[七组固定地址实验](07-m1/direct.json)在 QEMU 上开启 EL2，分别检查 OTA 合并后的主板设备树和虚拟设备树都启用了 PSCI，且调用方式为 SMC。三组串口日志按顺序确认 PSCI 初始化、所有 CPU 从 EL2 启动、受保护的 KVM 初始化、执行 `/velox-init` 和关机。另四组关闭串口，从虚拟内存中核对启动结果。八组常规启动保留默认的 HVC 作为对照。

七组实验均要求 QEMU 记录的最后一次异常为从 EL2 到 EL3 的 SMC，且由 PSCI 处理。QMP 还必须报告客体主动关机（`guest-shutdown`）。这样可以排除启动早期的 PSCI 调用、客体重启和宿主机关闭虚拟机造成的误判。检查没有读取调用号寄存器，也没有验证一加固件响应或关机后能否重新进入 crDroid。

### 在 Velox 入口运行前发生故障

一加 12 正常运行 crDroid 时，[只读检查](07-m1/early-args.json)确认内核配置为 `CONFIG_PANIC_TIMEOUT=-1`，可见命令行无 `panic=`。普通 USB 调试 shell 无法读取运行时的 `/proc/sys/kernel/panic`。目标内核的 derived.config 与[构建记录](07-m1/target.json)中的摘要一致，编译默认值也为 -1。之前虚拟启动中的 `panic=1` 是测试参数。

[三组故障实验](07-m1/root-fault.json)沿用缺失外部 /init 的内存盘，仅在虚拟设备树末尾追加 `rdinit=/missing`，让内核无法进入内置的 /velox-init。虚拟机没有可挂载的根磁盘，内核报根文件系统挂载失败并停止其他 CPU。串口和无串口各一组保留 `panic=1`，日志出现一秒倒计时。第三组关闭串口并移除该参数，日志中没有倒计时。三组均观察到末次 SMC 由 PSCI 处理，QMP 报告 `guest-reset`。QEMU 在请求复位时退出，没有执行下一轮启动。原有七组关机实验仍要求 `guest-shutdown`，并检查内核实际收到的入口和超时参数没有被覆盖。

Recovery 只读检查仅在 PID 1 结果不明确且日志可读时进一步筛查。若根挂载故障后出现停止其他 CPU 的记录，且没有冲突的入口、故障或关机标记，报告 `previous_console_fault=root-mount-panic`。该字段无法确认日志属于哪次启动，也不能证明发生了复位。手机上只检查了正常系统配置，未触发故障、重启或验证日志保留。

### 临时启动载荷与无串口对照

使用上文的第三参数 ABL 模式或完整 `--ota` 模式即可复核 [CmdBoot 记录](07-m1/download.json)。检查器只在内存中解析本次编码和回读过的 v4 载荷，使用已有的 Fastboot 只读记录。未连接手机、发送下载命令或执行固件。

- 在这版 ABL 中，0x25b28 至 0x25b2c 要求下载长度大于 1,631 字节。0x25ba0 至 0x25bac 对版本 3 及以上的头将偏移 1,579 处清零。Velox 载荷长 35,975,168 字节，该位置已为零。
- 加载和认证调用成功后，0x25c1c 至 0x25c44 检查返回的镜像长度不超过下载长度，并将该长度减去 4,096 后与内部上限比较。离线模型只接受未发生截断或下溢的长度。假设长度保持不变，比较值为 35,971,072 字节。模型使用此前记录的 805,306,368 字节下载上限作参照，未观测内部上限和加载后的真实长度。
- 槽位处理在加载与认证之前，检查通过仍可能有[槽位元数据更新](07-start.md)。本实验无法确定固件是否会加载候选内核和完整外部内存盘，也未验证认证结果。

完整 OTA 模式还会在相同候选地址上分别模拟 B 槽和错误槽位，关闭串口，保留 loglevel=6 和 console=ttynull。每次以独立临时 RAM 文件承载虚拟机，关机后读取虚拟设备树追加的 256 KiB 控制台，再删除临时文件。B 槽出现一次工作进程就绪标记，错误槽位为零。两者均只有一次关机记录。错误槽位必须出现一次 reject slot，不能仅凭缺少就绪标记推断故障原因。该内存地址仅属于虚拟机，真机日志读取仍未验证。

### 缺少 init_boot 时的早期诊断

旧版目标内核只内置 /velox-init。虚拟机保留厂商内存盘和主板启动配置、移除 init_boot 通用内存盘后，内核提示无法打开初始控制台。虽然 /velox-init 仍被执行，日志没有显示拒绝原因。

新版目标内核额外内置 /sys、/dev、/dev/console 和 /dev/kmsg。构建检查限定目录权限、设备类型、属主和设备号。PID 1 通过主板与存储隔离检查后，如发现外部 /init 不存在，向内核日志写入一次 `VELOX07 waffle pid1 missing external init`，拒绝启动工作进程并请求关机。此信号只说明文件缺失，无法单独断定引导器跳过了哪个分区。

完整 OTA 模式在同一组虚拟地址上移除 2,927,987 字节的通用内存盘，保留原有厂商片段和模拟 B 槽配置，缩短设备树中的内存盘末端地址。固定地址便于单独比较输入变化，未模拟引导器可能重新分配的地址。[串口摘录](07-m1/target-serial.txt)显示诊断后正常关机。[关闭串口的对照](07-m1/direct.json)中缺失标记出现一次，就绪标记为零。正常输入和错误槽位均未触发缺失标记。未执行 Android /init，也未验证手机上的日志能否跨重启读取。

### 无串口时识别 PID 1 的退出原因

目标入口在主板和存储隔离检查通过后打开 /dev/kmsg。工作进程执行新程序时关闭这个描述符。PID 1 在关机前写入一条固定结果，字段值和设备标识不会写入这条记录。平台或存储检查在日志设备打开前失败时没有该标记。

| 虚拟机输入 | 关机前的内核日志结果 |
| --- | --- |
| 主板身份匹配，工作进程就绪 | `root-ro worker-ready` |
| 槽位与 B 槽不符 | `reject slot` |
| 设备树覆盖编号不符 | `reject overlay` |
| 身份字段缺失 | `reject missing key` |
| 缺少外部 /init | `missing external init` |

[常规启动记录](07-m1/image-v4.json)和[固定地址启动记录](07-m1/direct.json)中的无串口用例都将同一份虚拟控制台交给 Python 检查器和 Recovery 使用的 shell 过滤器。两者必须识别出预期的唯一结果，且结果必须早于关机记录。重复、冲突或无法识别的标记不作为成功证据。

Recovery 检查器只在有读取权限时检查上一轮控制台。`previous_pid1_category` 为 `unavailable` 表示不可读取，`absent` 表示没找到标记，`ambiguous` 表示检测到冲突、故障或不完整记录。即使结果为 `board`，固定标记也无法确认是哪一轮启动，真机验证字段仍保持为假。本轮没有连接或重启手机。

### 按轮次核对无串口日志

完整 OTA 模式下，三个带标识的固定地址无串口实验各生成一个新的 128 位随机标识。检查器仅在内存中修改 v4 头的空命令行字段，写入 `VELOX_RUN=` 和 32 个小写十六进制字符，复核修改范围与下载长度，再把读出的参数传给虚拟设备树。标准载荷摘要仍对应没有标识的原始实验载荷。各轮标识只保存在本地实验目录的 `virtual-run-ids.json` 中，不提交到仓库。

PID 1 通过内核传递的初始环境取得标识，格式错误时拒绝启动工作进程。未传入标识时保留原有行为。对于带标识的记录，Recovery 只读检查器通过 `--run-id` 接收预期值，只返回类别和匹配状态。没有读取权限、未提供预期值、标识不符、重复记录或缺少关机记录时，均不能确认匹配。未带标识的旧记录仍可分类，但不会设置 `run_id_matched`。

[固定地址实验](07-m1/direct.json)在主板匹配、槽位错误和外部 /init 缺失三种情况下，都对同一份虚拟控制台分别验证了正确标识、仅一位不同的标识和不提供标识。仅第一种核对通过。[启动参数重放](07-m1/entry-replay.txt)还覆盖了格式错误的标识。

标识仅用于关联记录，不能证明设备身份或阻止重复使用同一份载荷。QEMU 模拟了命令行转交，未运行手机引导器。尚未验证实际 ABL 是否保留该参数、手机内存是否跨重启保留以及 Recovery 是否能读取这段日志。

### 核对 v4 命令行传递顺序

[本版 ABL 的静态检查](07-m1/download.json)使用 OTA 分区和解压后的程序摘要限定适用版本。下列偏移为程序内相对地址。检查器不执行固件。

- 0x75a8 至 0x7600 的 v4 路径先读取 vendor_boot 头偏移 28 的命令行，追加一个空格，再追加 boot 头偏移 44 的命令行。初始缓冲区为 3,584 字节。本次厂商参数占 63 字节，轮次参数占 42 字节，加上空格和结尾零字节，共 107 字节。
- 0x10c54 读取上下文偏移 208 的初始命令行。非空时，0x1257c 至 0x12590 的路径把它复制到后续缓冲区。0x8a58 至 0x8a64 将上下文偏移 192 的结果传给设备树更新例程。0x49464 至 0x494b0 涉及 /chosen 的 bootargs 属性。静态检查只核对这些路径，无法证明实际启动会经过全部步骤或保留每个参数。

早期实验把轮次参数放在全部模拟参数末尾。当前实验按上述顺序拼接两个头部字段，再追加模拟的 loglevel、init 等参数。初始缓冲区长度检查仅覆盖前两段。无串口实验同时核对虚拟内核实际打印的参数顺序、PID 1 的结果及 Recovery 过滤器的匹配状态。

[丢失标识对照](07-m1/direct.json)保持同样的内核、内存盘和地址，只从模拟传参中移除轮次标识。工作进程仍然就绪，但带预期标识的检查器拒绝将它算作本轮启动。此处被拒绝的是日志归属。尚未在手机上验证命令行传递。
