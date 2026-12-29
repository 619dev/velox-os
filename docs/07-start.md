# 一加 12 启动验证 · 独立 PID 1

[当前计划](plan-0.7.md) · [M1 真机记录](07-m1.md) · [串口摘录](07-m1/start-serial.txt)

本实验在 QEMU 的 ARM64 virt 板上使用 crDroid 12.11 OTA 的一加 12 内核。没有使用 Android init、磁盘、网络、模拟 USB 控制器或手机。M1 仍未完成。

## 复现

在项目根目录使用既有 ARM64 Docker 构建环境（镜像 ID 位于 out/05m6/builder.id）。传入[已校验的镜像目录](07-m1.md#只读检查)中的 boot.img，同目录需有 vendor_boot.img 和 init_boot.img。

```sh
tools/07-m1/ram/start "$RUN/images/boot.img"
python3 -B -m unittest discover -s tools/07-m1
```

[测试程序](../tools/07-m1/ram/start.py)按仓库记录核对三个镜像的 SHA-256。每次创建独立输出目录，保留完整日志和测试用内存文件系统。不要刷入或在手机上加载这些产物。

## 结果

[启动进程](../platform/oneplus12/ram/start.c)只接受虚拟板，检查块设备，将根目录绑定为只读并尝试写入确认 EROFS。在 /run 挂载 1 MiB tmpfs，启动降权子进程，读取就绪记录后卸载。没有启动桌面或完整系统服务。

| 场景 | 观察结果 |
| --- | --- |
| first | PID 1 启动，子进程就绪并关机 |
| missing | 子进程可执行文件缺失，报告 reject exec 后关机 |
| vendor | 厂商模块清单存在且大小匹配，Velox 子进程就绪，未加载厂商模块 |
| restart | 新建虚拟机再启动成功，不计为手机重启 |

初次将厂商 legacy LZ4 片段与 gzip 格式的 Velox 包直接拼接时，内核报告 Decoding failed，随后无法挂载根目录。改用两个连续的 legacy LZ4 流后通过。vendor 场景只包含 vendor_boot 的 ramdisk 片段和 Velox 自己的归档，未引入 init_boot 中的 Android /init。

## 同时保留 Android 与 Velox 入口

使用同一 OTA 的 boot 内核、vendor_boot 厂商内存盘、命令行和 232 字节 bootconfig，以及 init_boot 原始内存盘。测试程序按 4 KiB 对齐跳过设备树和分片表，给配置附上长度、字节和与尾标。设备树仍由 QEMU 提供。追加包只有 /velox-init 一个文件，不覆盖原有 /init。用 QEMU 命令行显式传入 rdinit=/velox-init，子进程重新执行相同的 Velox 入口。

| 场景 | 结果 |
| --- | --- |
| stock-only | 只加载厂商和 init_boot，指定 /velox-init，内核在 PID 1 前因找不到根文件系统而停止（预期失败） |
| stock-first | 厂商、init_boot、Velox 依次加载，进入 Velox |
| stock-last | 厂商、Velox、init_boot 依次加载，进入 Velox |
| no-config | 移除 bootconfig，PID 1 拒绝启动子进程并关机 |

两次成功均要求内核只报告一次启动入口。PID 1 检查原 /init 和模块清单的类型和大小，从只读 proc 读取实际解析出的硬件名及 USB 控制器名，再运行降权子进程。没有启动 Android 服务。拒绝结果只覆盖已进入 Velox 的情况。如果引导器丢弃 rdinit 或不加载追加包，Velox 无法控制内核选择。这些测试文件仅供虚拟机使用。

## 重启后取证

场景 [warm](../tools/07-m1/ram/warm.py) 使用同一虚拟机连续启动两次。先在虚拟设备树中保留 2304 KiB（控制台 256 KiB、pmsg 2048 KiB），第一次由 PID 1 写入固定内核日志标记并请求重启，第二次以只读方式挂载 pstore，从 console-ramoops-0 找回标记后关机。日志中有 deflate 压缩大小为 0 的警告，验收只覆盖控制台标记。虚拟地址 0x70000000 仅用于 QEMU，不能用于手机。手机设备树使用动态分配，是否能原址保留仍未知。

## 手机只读检查

在正常运行的 crDroid 上执行 `python3 -B tools/07-m1/boot_path.py`。工具固定单一 USB transport，前后比对启动身份，不读取日志内容。[实测回执](07-m1/boot-path.json)记录 B 槽、内核及配置匹配，系统属性报告 dtb_idx=2、dtbo_idx=11、prjname=22825，与[离线候选](07-m1/controller-trees.json)中 base2.dtb 和 board11.dtbo 一致。后续优先验证这组配置。未读取实际分区，未独立确认充电属性，charger_enhance_seen=false 不能证明该特性关闭。

手机上 ramoops 已绑定，pstore 已挂载。普通 ADB shell 无法列出 /sys/fs/pstore，也无法读取设备树属性值。不能把日志通道视为已打通。未使用 root，未重启。下次实验前须先确定能从恢复环境或获授权的日志接口只读取得单次启动标记，不能仅依赖 USB 枚举。

本轮复查时，系统诊断服务的 SYSTEM_LAST_KMSG 查询为空，普通 shell 无法读取 /proc/last_kmsg，logcat -L 也未提供可用记录。仅在手机端过滤状态，未保存日志正文。OTA 中的 Recovery 初始化脚本含挂载 pstore 的指令，尚无证据表明 Recovery 菜单能导出上次控制台标记。

## OTA 引导器核查

[离线检查器](../tools/07-m1/boot_selection.py)只读整包和六份本地镜像。先核对 ZIP 和分区摘要，再将 ABL 单独提取到临时目录，核对固件卷和解压后程序的摘要。仅适用于本版，不执行固件，不调用 ADB 或 Fastboot。复现命令如下。

```sh
python3 -B tools/07-m1/boot_selection.py "$OTA" "$RUN/images" > "$RUN/selection.json"
cmp docs/07-m1/boot-selection.json "$RUN/selection.json"
```

[检查结果](07-m1/boot-selection.json)仅覆盖 OTA 副本。固定版本的人工核查和自动复核区分三个问题。

- 命令表中有 boot 处理程序。手机实际安装的 ABL 未逐字节核对，运行时注册状态未验证。
- 该处理程序在加载镜像前有条件调用 ClearUnbootable。它查找活动槽，处理 boot 条目标志，再进入含 GPT 更新逻辑的例程。不能承诺没有持久化副作用，也没有证据表明本机已改写槽位。A 槽仍不作回退路径。
- 在成功读到 init_boot 且其头版本至少为 4、内存盘非空时，有设置分离式启动标志的路径。后续代码按该标志和 boot 头版本选择内存盘来源。当前 OTA 满足这些头部条件。尚未证明真机临时启动一定进入此分支，或会额外拼接下载包里的内存盘。

stock-only 是无盘虚拟机的失败对照。缺少 /velox-init 时，内核在 prepare_namespace 阶段停止，既未运行 Velox，也未观察到 Android /init 兜底。不能据此预测手机实际错误。stock-first 和 stock-last 只证明入口已送达时能够运行。后续[内核内置入口实验](07-builtin.md)已在虚拟板验证 /velox-init 能在原有内存盘加载后保留。尚未验证真机引导。

### 槽位标志与分区表更新条件

[槽位检查记录](07-m1/slot-guard.json)只适用于已核验摘要的 OTA 引导器。处理程序进入 ClearUnbootable 并成功找到活动 boot 条目时，会清除属性中的第 55 位（从 0 起）。随后更新例程比较内存中的两份表，每份 33,792 字节。若相同，该例程直接返回。若不同，会继续执行更新逻辑，是否发生物理写入还取决于后续条件。这里比较的两份内存数据不能直接等同于磁盘上的主、备 GPT。

在这版 OTA 中，Fastboot 发布 `current-slot` 时通过 0x274e0、0x135a4 调用 0x13684。临时启动的 ClearUnbootable 通过 0x170a8、0x18854 进入同一函数。两条路径都受前置条件限制。这里核对的是变量发布过程，不能据此推断每次读取变量都会重新选槽。

[选槽模型](../tools/07-m1/slot_scan.py)假定两个 boot 条目都能找到，槽位后缀复制成功。按 A、B 顺序检查属性第 50 位已置位的条目。第 48 至 49 位表示的数值必须严格超过当前最高值，初值为零，因此两槽同为正值且相等时保留 A。若没有候选，函数再检查 A。仅当 A 的第 48、49、50、54、55 位都为零时才走初始化分支，在 0x13844 将内存中 A 条目偏移 54 的字节设为 0x3f，复制成功后在 0x13a6c 调用表更新例程。这一步在前述清除第 55 位之前。

[Fastboot 记录](07-m1/fastboot.json)中 A 的成功和不可启动标志均为 yes，B 分别为 yes 和 no。对应第 54、55 位固定后，各槽该字节还剩六位未知。枚举 4,096 对合成输入得到 A 1,344 对、B 1,152 对、无候选 1,600 对，初始化 A 为零对。若同时要求与当时的 `current-slot=b` 相符，仅保留 B 的 1,152 对。计数只表达约束关系，不能估算概率。没有证据表明变量发布和将来临时启动时的表内容相同。

### 内存快照与主、备分区表的写入条件

[离线检查](../tools/07-m1/slot_update.py)核对了这版 OTA 的表地址和调用路径。分区枚举例程在 0x13e04 至 0x13e18 将工作表（0xa2d48）复制到参考表（0xb7188），共 33,792 字节。假设这份快照直到清除标志前仍与工作表一致，且查找和复制成功，前述符合 B 槽记录的 1,152 组输入都会在 0x1404c 提前返回。这个条件只覆盖本次更新调用。

若两份内存表不同，模式 1 会在每次读取后重新设置“无变化”标志。对于同一 UFS 逻辑单元内按位置配对、分区类型匹配的条目，0x143b0 比较完整的 64 位属性。任一条目属性不同就会清除标志。0x14434 在没有变化时跳过该副本的写入。否则，条目区不超过 32,768 字节且两次 CRC 计算成功后，流程可到达 0x14540 的写入调用。两轮正常结束后都会到达 0x145cc 的刷新调用，即使没有写入。

[合成对照记录](07-m1/slot-guard.json)固定 B 槽，只让另一个分区的属性与参考快照不同。假设读写及校验服务成功，主、备副本都与工作表相符时只刷新，仅一份不符时只有该份进入写入分支，两份都不符时两份都进入。模型只处理同一逻辑单元内已配对的非空条目，其他字段保持一致。未读取或修改手机分区表。

### 加载阶段还会再次检查活动槽

[真机只读记录](07-m1/boot-storage.json)来自正常运行 crDroid 的 PJD110 B 槽。[采集器](../tools/07-m1/boot_storage.py)核对了启动属性、设备链接和只读 UFS 属性，没有读取分区内容。八个分区节点都属于 `ro.boot.bootdevice` 报告的 `1d84000.ufshc` 控制器。下表中的编号取自 sysfs 设备路径里的 SCSI 地址。

| 分区 | A 槽 SCSI 逻辑单元 | B 槽 SCSI 逻辑单元 |
| --- | ---: | ---: |
| xbl、xbl_config | 1 | 2 |
| abl、boot | 4 | 4 |

本地内核源码 `drivers/ufs/core/ufs-sysfs.c` 将 `attributes/boot_lun_enabled` 定义为控制器的当前启动选择，将 `unit_descriptor/boot_lun_id` 定义为单个逻辑单元的启动编号。普通 ADB 调试在采集前后都未读到当前选择，也未读到三个单元的启动编号。报告中的 null 表示无法读取。即使 xbl_b 的 SCSI 地址末位为 2，也不能据此确认当前启用的启动单元为 2。

[加载阶段检查](../tools/07-m1/slot_handoff.py)仅适用于上述 OTA。即使 ClearUnbootable 的表比较提前返回，加载例程在多槽标志有效时仍会从 0x32cc4 调用 FindBootableSlot，再次选择槽位。若该槽已成功且未标记为不可启动，0x1739c 至 0x173ec 的路径跳过重试次数递减。后续还有两个条件。

- 在所查 UFS 路径中，固件比较所选 boot 和 abl 条目的前 16 字节（分区类型 GUID）。两者相同时进入错误路径。类型不同并成功取得启动逻辑单元后，0x179b4 至 0x179f0 将 A 对应到 1、B 对应到 2。这个编号来自固件检查，尚未在手机上读到实际值。
- 匹配后，0x1746c 调用 0x16930。它遍历工作表，给名称以所选槽后缀结尾的条目设置属性第 50 位，清除其余条目的该位，再从 0x169e4 进入模式 1 更新例程。该步骤涉及 boot 之外的条目。

在 0x17954 的调用点，0x18bc4 将操作参数设为 1。协议版本大于 0x10002 时，0xd82c 至 0xd840 选择读取回调。写入回调在另一个分支。这里仅核对这一处调用，不代表整个引导过程只读。

读取回调返回非零时，0xd844 跳到 0xd8ec，外层函数仍返回零。调用者在 0x17484 将输出初始化为零。如果回调失败且没有更新输出，零值无法匹配 B 槽要求的 2。如果回调失败却留下 2，编号比较仍可能通过。[查询模拟](07-m1/slot-guard.json)分别记录编号是否匹配和回调是否确认该值。两种失败情形都是合成输入，没有观测到手机固件回调。

[模拟结果](07-m1/slot-guard.json)假设再次选中 B、所有前置校验成功、其他分区活动位已符合 B 槽要求。1,152 对输入中，768 对的两个 boot 条目都不变，384 对需要清除 boot_a 的活动位。活动位与不可启动标志是不同的位。上述计数只描述内存变化，实际写入仍取决于表比较和介质状态。不能将 384 对解释为真机写入概率。

这台手机上次报告 B 槽成功且未标记为不可启动。即使清除该标志本身没有改变 B 槽条目，其他条目或字段仍可能不同。离线测试用合成表覆盖了该情形。没有读取手机的运行时表，也未核实手机实际安装的 ABL 与 OTA 完全一致。仍不能排除持久化写入，不能据此放行临时引导。

```sh
python3 -B tools/07-m1/boot_selection.py --slot-review "$OTA" > "$RUN/slot-guard.json"
cmp docs/07-m1/slot-guard.json "$RUN/slot-guard.json"
```

## 实机前还缺什么

优先确认独立救援和备份恢复，再核实引导器是否支持临时启动、如何选取 init_boot 和厂商片段，以及如何在手机上取得启动日志。虚拟板没有验证实际设备树、bootconfig、UFS、USB、屏幕或供电。不得据此认定 M2 通过。
