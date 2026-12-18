# 0.3 M7 本地模拟独立开发者复验

**作者侧模拟，未完成外部签署。** 2026-12-19（UTC+8），候选 9b1c2f4，实施方案 80616ce。没有变更系统、SDK、安装策略实现或发布状态。[外部验收表](../cases.csv)仍为空白模板。

## 输入和隔离

- 原始归档按[交付记录](../../03-m7-delivery.md)比对 SHA-256，系统包 8773831d…、开发包 7a78b91a…。在新目录解压开发包，内部 2953 行校验清单通过。系统从独立归档恢复，核对 Image、initrd.img 和 root.raw，两份初始策略均为空。内部文件校验与解压在宿主完成。
- 使用现有 macOS ARM64 账户和已预热离线缓存。uv 0.11.6、Python 3.13.13、Node 26.15.0、pnpm 10.28.2、OpenSSL 4.1.1。新建虚拟环境和工程，uv 同步、构建、签名与宿主验包用 sandbox-exec 禁网，未使用作者工程副本或现存签名凭据。没有模拟另一台物理签名机、独立审批人或全新 OS 账户。
- Docker 构建器 e27c71a04f4c…，禁网。每轮复制原始系统盘，仅替换 /etc/developer.json 并读回比对，检查文件系统。QEMU ARM64 TCG virt-9.2，Cortex-A57 双核、3072 MiB、无网卡、系统盘快照、32 MiB 只读导入盘、256 MiB 独立持久盘。按[操作手册](../../03-m7-review.md)使用 QMP 键盘和触摸操作真实桌面。各轮按需挂载目标包，冲突轮同时放入 R1、R2。没有浏览器调试或测试服务注入。
- 开发者代号 SIM-D，签名用途 vapp。本次进程内生成两对临时 Ed25519 密钥，PKCS#8 经管道传入 CLI。仅在工程构建完成后签名。记录完整原始公钥 SHA-256。签名进程退出，未导出私钥，未验证物理介质销毁。在 closed 用例中用 策略同时撤销两把钥。保留的旧策略仅作隔离历史样本，不能用于后续登记。

| 身份 | 指纹 | 适用范围 |
| --- | --- | --- |
| K1 | `8d8e77aacc788fb268cb81ca071d614b6d136a05009bab3b789182e539ff8694` | org.example.review 及 org.example.reviewvue |
| K2 | `685f1508b42420a534b7a60431327267f2b3372690215b17be1a89e6b7d0e088` | 仅 org.example.review |

## 应用与持久化

从 SDK 模板分别 init，React 可见标题改为 REVIEW-R1、REVIEW-R2，Vue 为 REVIEW-V1。R2 的 versionCode 与 versionName 分别为 2 和 2.0。三次初始化至构建完成约 5、4、5 秒。清单检查 appId、版本、空权限及签名身份，按 index、check、sign、pack、verify 流程生成四份包。K2 对相同 R2 资源重新生成清单并签名。

| 轮次 | 结果 | 预览至确认成功 / 首次打开至首帧 |
| --- | --- | --- |
| seed2 | K1 React v1 新装，状态序号 1 | 28.768 s / 18.027 s |
| update | 从 seed2 数据盘副本更新到 K1 v2，序号 2 | 22.800 s / 12.603 s |
| vue | 在 update 副本安装 K1 Vue v1，序号 3。切换到 Vue 再回 React | 20.431 s / 16.655 s |
| restore | 从关机后的 vue 备份重新启动，两款应用分别启动、切换原生任务再恢复，状态摘要不变 | 非安装轮 |

耗时取宿主日志相邻事件时间差，包含界面等待。首帧后另核对已安装包版本和 W2 握手。两款 Web 应用通过 Next app 依次打开，各自与原生应用进行前后台切换。未验证两个 Web 进程同时驻留。

<img src="seed2-R1.png" width="23%" alt="React v1"> <img src="update-R2.png" width="23%" alt="React v2"> <img src="restore-V1-returned.png" width="23%" alt="Vue 返回前台"> <img src="restore-R2-returned.png" width="23%" alt="React 返回前台">

## 身份与异常处理

| 轮次 | 条件 | 实测 |
| --- | --- | --- |
| unknown / dual | seed2 副本，K2 未登记 / 双钥均登记 | 分别拒绝 UNTRUSTED_SIGNER、SIGNER_MISMATCH，K1 v1 仍可用 |
| conflict | update 副本，导入 v1 和重复 v2 | 两次 VERSION_CONFLICT，保留 v2 |
| old | seed2 副本，K1 撤销后重启 | 更新及打开旧应用均返回 UNTRUSTED_SIGNER，无应用首帧，安装记录未清除 |
| rev / scope | 空盘，撤销 K1 / K1 仅允许 Vue | 发布模式和开发模式均拒绝 React 新装 |
| fresh | 新盘只信 K2 | K2 v2 新装和启动成功。未迁移旧数据 |
| closed | 两把钥均撤销 | 来宾拒绝 K2 新装，宿主分测两把钥均拒绝 |
| damaged | 将 K1 v2 截断至 120 字节 | BAD_CONTAINER，K1 v1 仍能运行 |
| sampleReact / samplevue | 专属示例策略和各自空盘 | SDK 示例 1、4 安装启动及握手，4 份公开样包均通过宿主验包 |

<img src="dual-blocked.png" width="23%" alt="换钥被拒"> <img src="conflict-downgrade.png" width="23%" alt="版本冲突"> <img src="damaged-rejected.png" width="23%" alt="损坏包"> <img src="fresh-K2.png" width="23%" alt="新钥安装">

所有拒绝分支均从独立副本开始。关机后校验 state 内部摘要、安装包哈希、签名身份、版本和父盘关联。拒绝操作未改变已安装盘的 state 摘要。ext4 盘可因挂载而改变，不能以整盘哈希代表应用内容相等。撤销只验证更新离线策略并重启后的行为，不覆盖在线撤销、运行中强制终止或策略防回滚。

## 证据与限制

- [逐轮记录](rounds.jsonl)按用例列出父盘、导入顺序、策略、输入输出盘摘要、状态、宿主单调时钟和来宾事件。blank 为新盘。共 15 轮通过，均正常关机并检查文件系统。首次驱动超时另列。
- [验包对照](host-check.txt)各列为策略、包、先前 K1 版本（0 表示未安装）、实际结果、进程退出码。12 次中 2 次成功、10 次按预期拒绝。
- [输入与日志摘要](inputs.txt)含首次 seed 失败记录。该轮已出现 React 首帧和关闭事件，但驱动等待普通镜像未输出的 W1 present home，超时后终止。改为核对真实桌面焦点及进程退出，重建空盘从头执行 seed2。未修改候选二进制。宿主驱动仅作本次实验证据。
- [旧应用启动拒绝](old-denied.png) · [React 笔记](sampleReact-notes.png) · [Vue 笔记](samplevue-notes.png)。不提交原始磁盘、私钥、未脱敏串口或可复用的开发信任配置。
- 本轮没有独立人员、双人授权、真实失窃响应或生产托管审计。仍需按[实施方案](../README.md)由外部开发者与安全评审人分别签署。不得以此记录冻结或发布。
