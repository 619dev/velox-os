# D 外部开发者执行手册

使用[工作表](records.md)记录每个批次。先独立执行，再查看作者结果。下文引用已有工具，所有目录相对各自解压根。普通系统、诊断系统和旧版资料分区存放，不能共用活动磁盘。

## D01–D02 取件与离线准备

- 通过已确认身份的第二渠道核对标签提交和 [8 项摘要](inputs.sha256)。从[发布页](../releases/v0.4.0-rc.2.md)下载表中同名附件，排除 GitHub 自动生成的源码归档。另记文件长度、下载 UTC、来源 URL。先核对 SHA256SUMS 自身，再逐件比对另外七件及内部清单。摘要相同只能说明内容一致，仍需验证来源。
- system.tar.gz 用于普通启动，developer.tar.gz 用于构建签名，contracts.tar.gz 用于独立契约编译，diagnostic.tar.gz 仅供隔离测试，review.tar.gz 提供驱动，evidence.tar.gz 用于离线引用和历史证据，04-m7-offline.md 为操作入口。任一缺失、解压路径越界或摘要异常立即隔离。
- 按[发布手册](../04-m7-offline.md)准备 macOS ARM64、Node 26.15.0、Python 3.13.13、uv、随包 pnpm 10.28.2、Docker Linux ARM64 [构建器 ID](../../tools/04-m0/builder.id)。记录镜像实际 ID 和来源。镜像不在八件内，无法取得时先记录环境阻塞，不能静默改用其他版本。准备 QEMU 10.0.13、GTK、Xvfb、xauth、xdotool 和文件系统工具。单次解包至少预留 12 GiB，另计并存镜像、日志和备份。
- 在临时目录预热 uv 缓存，丢弃预热工作区。新建私有空目录，记录目录初态、网络配置、系统架构、CPU、内存、磁盘及版本。构建离线，普通和应用容器禁网，模拟转发仅限回环。退出登录同步和云备份。若需要联网补件，登记缺件并从新环境重来。

## D03–D08 独立运行

| 编号 | 操作和通过条件 | 必交证据 |
| --- | --- | --- |
| D03 | 仅解压 contracts，在根执行 `bash tools/04-m7/check-contracts`。禁网、只读挂载，生成物校验、Rust 类型和 HAL 编译通过。电池 40、姿态 36、异常 9，Linux 与受控源断连各 30 轮，末行 HAL contract PASS | 环境、挂载、输出、退出码 |
| D04 | 单独解压 evidence，在根执行 `python3 tools/04-m7/check-links.py`。rc.2 应为 69 份文档、798 处引用、缺失 0。按[旧清单](../releases/v0.4.0-rc.1-check/evidence-links.txt)相对源文档定位 53 项、47 个目标。断网人工打开报告、图片、手册及工具说明 | 汇总、抽查路径。网页、锚点另记 |
| D05 | 按手册在空盘上手动运行普通系统，核对两份内部清单。默认 GTK 不调整窗口，解锁、进设置、正常关机。只读查盘、稀疏备份，校验副本摘要，在独立目录用副本验证恢复 | 画面、关机行、进程退出、查盘与恢复结果 |
| D06 | 按 [REVIEW 第 1 步](../../tools/04-m7/REVIEW.md)执行 cycles。连续 15 GTK、15 无窗口新盘，再初始化一个卷并完成 10 次同盘读回。41 次逐轮查锁屏、桌面、设置、关机、卷及文件系统。超时、内核异常、意外重启或标记错误失败 | report、逐轮时间与日志摘要、31 个卷的匿名编号。失败另批从头计数 |
| D07 | 按 REVIEW 第 2 步在 check-kit.local 解压 SDK，按附件手册冻结安装、执行 motion、验签。检查 2,959 项内部摘要、React 两版与 Vue 一版、两套新身份。检验导入与验签包散列一致 | 工具版本、安装摘要、三包版本及指纹 |
| D08 | 在新诊断副本运行 `bash tools/04-m7/lab devices`。React 未声明拒绝、同签名升级、拒绝再允许、撤权、Vue 独立申请、取消、恢复、回收和卸载。两框架均有 Diagnostic 与 Cancelled，HAL UI PASS 和批次退出 0 | host 与串口事件对照、审批前后策略差异 |

## D09 旧 Notes 兼容必做

这一步需补取 [0.3 rc.2](https://github.com/619dev/velox-os/releases/tag/v0.3.0-rc.2) 的 system.tar.gz 与 developer.tar.gz，按[旧清单](../../tools/04-m0/rc2.sha256)对应行核验，严禁与同名 0.4 文件混放。在另一份干净的 0.4 evidence 解压根操作，先完成 D04。

1. 将旧系统的 Image、initrd.img、root.raw、SHA256SUMS 解至 out/04m0/source。旧 SDK 解至 out/04m0/check-kit.local，确认 developer/examples 下的 developer.json 与 public/1.vapp 存在。记录原签名、版本与包摘要，禁止重签。
2. 在 out/04m7 解压 0.4 diagnostic，确认 lab/SHA256SUMS 已存在再启动，避免脚本等待。执行 [bash tools/04-m7/notes](../../tools/04-m7/notes)。只有测试工具和镜像副本进入容器。复核 write.log、read.log、write 和 read 子目录的串口与画面。
3. 0.3 写入测试内容后正常关机，0.4 读取前盘副本。核对同一签名与版本、storage.get 成功、UTF-16 长度 2、写读画面内容一致且未获得设备授权。长度相同不能证明逐字一致。画面无法判定时保留待复核，不沿用作者结论。

## D10–D12 诊断恢复

- D10 在 review 根执行 `python3 -B tools/04-m7/test-recovery.py`，三项均通过。检查首帧前失败后的重试、恢复探测、已完成步骤不重复和无有效事件不推进。只算工具测试。
- D11 按 REVIEW 第 3 步依次启动 m7negative 与 m7lab。每批启动后在另一终端运行 lab wait，确认容器仍在运行时仅中断等待端，记录状态和容器代号。看到 ready 后分别运行 negative.py 和 smoke.py。前者覆盖拒绝、重放、超时、断连和重新配对，后者见 Revoked 后按第 5 步写 stop 结束。重新 wait，核对同一容器结果、PASS、result 为 0、正常关机和 complete.sha256 列出的批次、串口、控制日志及磁盘四项。两批共八项。关闭端口，销毁实验密钥。
- D12 在一次性 m7negative 副本移出 result，lab wait 必须失败。恢复记录后改动副本 host.log，phone-check 必须在该文件校验时失败。仅看到非零退出不足以通过。另核原件摘要未变。没有手机轮次不能把整个 phone-check 签为通过。
- 不在本方案中默认授权手机操作。按[候选实测](../releases/v0.4.0-rc.2-check/README.md)核对 04-05B 的构建、三轮有效区间、异常和清理。相关二进制、配置或转发链变更、证据不足时，先取得机主新授权，再按[原计划](../plan-0.4.md)和 REVIEW 第 3–5 步完整重测。缺授权则保持阻塞。
