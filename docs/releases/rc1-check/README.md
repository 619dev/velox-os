# v0.3.0-rc.1 · GitHub 下载交付复验

2026-12-19（UTC+8）复验 [GitHub Pre-release](https://github.com/619dev/velox-os/releases/tag/v0.3.0-rc.1)，标签提交 a72a0f5。**附件完整，SDK 和签名应用流程通过，默认 GTK 首启未通过。** 本机调整窗口后可以使用。建议修正默认启动后重新验收，不据此冻结。原标签、附件和独立签署表保持不变。

[校验及串口摘录](checks.txt) · [报告文件摘要](SHA256SUMS) · [公开启动说明](../v0.3.0-rc.1.md) · [独立复验方案](../../03-review/README.md)

## 1. 输入与隔离

在新建空目录执行以下命令，五个输入全部来自 GitHub。先将每个附件的字节数和 SHA-256 与 GitHub API 的 size 和 digest 比对，再校验归档。系统与开发包还核对了[先前公布的候选摘要](../../03-m7-delivery.md)。同一分发渠道的摘要不提供独立身份认证。

```bash
set -eu
gh release download v0.3.0-rc.1 --repo 619dev/velox-os --dir files
(cd files && shasum -a 256 -c SHA256SUMS)
for name in developer review evidence; do tar xzf "files/$name.tar.gz"; done
for dir in developer docs evidence; do (cd "$dir" && shasum -a 256 -c SHA256SUMS); done
```

| 附件 | 实测 |
| --- | --- |
| SHA256SUMS | 325 字节，覆盖四份归档，均匹配 |
| system.tar.gz | Linux 空目录解压，Image、initrd.img、root.raw 逐项匹配，开发和发布信任表均为空 |
| developer.tar.gz | 2953 项通过，CLI 可执行，4 个公开样包验签通过 |
| review.tar.gz | 11 项通过，实施方案、密钥流程、26 项清单和签署模板可读 |
| evidence.tar.gz | 71 项通过，含阶段记录、交付日志和模拟截图 |

沿用宿主 macOS ARM64 账户，新建 HOME、工程、uv 缓存和虚拟环境。准备阶段联网下载附件、按下载包的 uv.lock 预热新缓存，并在 Debian ARM64 构建器副本中安装 GTK、Xvfb、xdotool 与 xauth。随后用 macOS 禁网沙箱执行 uv 离线同步、构建、签名和验包。Linux 每轮使用新容器和禁网参数，来宾无网卡。没有复用原镜像、SDK、测试身份或旧数据盘。复用了本地测试驱动和宿主工具。属于作者侧回下载复验，未更换人员或创建独立 OS 账户。

## 2. 默认启动阻断及对照

Debian ARM64、QEMU 10.0.13、virt-9.2、TCG、2 核、3072 MiB、GTK、Xvfb 1280×1800×24。首次仅挂载下载的系统包与测试输出目录，在容器内空目录解压并执行原版 `./start`。另外导出未修改的校验通过的系统文件供隔离对照使用。

| 轮次 | 窗口与操作 | 结果 |
| --- | --- | --- |
| gtk | 默认 GTK 窗口 640×505 | 内核和 systemd 启动，合成器报 missing portrait mode，显示服务触发重启限流，未到桌面。后续触发来宾重启退出 |
| resize | 原版启动器，新盘，开机时调整至 720×1465 | 锁屏和桌面出现。退出时无正常关机标记，只读盘检提示跳过日志恢复，不计完整通过 |
| resize2 | 同样调整，回车解锁，在 Machine 菜单选择 Power Down | 来宾约 36.43 秒到达 Home，54.44 秒记录 Power down，QEMU 正常退出且 e2fsck -fn 通过 |

合成器在 [KMS 模式选择](../../../shell/src/bin/compositor/kms.rs)中要求 720×1440。默认窗口下没有匹配模式。对照支持窗口尺寸影响显示模式的判断，尚未验证其他桌面环境。此前无窗口冷启动结果不能覆盖这个 GTK 问题。

**临时操作**：本次 X11 环境菜单栏占 25 像素。启动后立即将客户区调整为 720×1465，使显示区域为 720×1440。使用独立 X 显示且仅运行一台 QEMU 时，可在另一终端执行以下命令。不同菜单高度或缩放下要相应调整。触发限流后应从新的测试副本重新启动。

```bash
win=$(xdotool search --sync --onlyvisible --name QEMU | head -1)
xdotool windowsize "$win" 720 1465
```

<img src="home.png" width="32%" alt="调整窗口后从下载包原版 start 进入桌面">

## 3. SDK、签名、安装及重启

Node 26.15.0、pnpm 10.28.2、uv 0.11.6、CPython 3.13.13。依据 review 包内手册创建两个 React 工程及一个 Vue 工程。修改可见标题和版本，离线完成 init、build、public、index、check、sign、pack、trust、verify。两对临时 Ed25519 密钥经 OpenSSL 新生成，私钥仅经进程内存和管道传递。K1 签署三个导入包，K2 另签 React v2 作宿主对照。未登记、范围不符及撤销策略共四次拒绝均为 UNTRUSTED_SIGNER。未在本次重新执行全套密钥轮换演练。

应用测试在系统副本登记 K1 和两个应用 ID，回读策略并检查文件系统。单张只读导入盘按 1、2、3 排列。此处使用无窗口 QEMU 和外部 QMP 驱动桌面按键及触摸，使用下载的 volume.py 建盘，与 GTK 启动单独计数。没有将源码或开发服务器挂给来宾。

| 批次 | 结果 |
| --- | --- |
| journey | org.example.review v1 新装、同签名 v2 更新、org.example.reviewvue v1 安装，分别核对版本、首帧、握手及关闭，再切回 React v2 |
| restore | 从关机后数据盘副本重启。两款应用均启动，分别切到原生任务并恢复前台 |
| reject | 再次重启，导入 React v1 和重复 v2 均返回 VERSION_CONFLICT。原 v2 可重新打开 |

三轮均正常关机，文件系统检查通过。前一轮输出盘与下一轮输入盘 SHA-256 一致。三次关机后安装状态摘要相同，序号为 3，保留两个应用，记录的包摘要与签名身份一致。详情见 checks.txt 中各批次。未重跑历史 30 轮冷启动、手机输入或整套稳定性测试。

<img src="R1.png" width="23%" alt="React v1"> <img src="R2.png" width="23%" alt="React v2"> <img src="V1-returned.png" width="23%" alt="Vue 恢复前台"> <img src="downgrade.png" width="23%" alt="降级被拒">

## 4. 交付改进清单

1. **阻断**。在默认 GTK 下保证首启能得到可用显示模式。下一候选需从全新下载包、不手工调整窗口通过锁屏、解锁、桌面、正常关机、持久盘重启，同时保留无窗口回归。
2. 复验材料仍写“尚无公开 Release”，部分历史报告写“未发布”。应区分历史构建状态和当前预发行状态。SDK 内手册是早期快照，按发布说明优先用 review 包。
3. 离线文档存在包外引用，如 developer/docs/sdk.md 的 architecture.md 和复验计划的 release-0.2.json。建议补入必要参考材料，或标注仓库外链及版本。核心步骤可按现有手册执行，但仍需预备 Python 依赖和 GTK 环境。
4. 后续应将默认 GTK 实机窗口条件和异常退出后的磁盘检查纳入发布门槛。本次不修改已发布附件，不作为独立开发者或密钥管理评审签署。
