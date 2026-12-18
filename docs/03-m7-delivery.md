# Velox OS 0.3 M7 候选版本交付复验记录

[实施方案](03-review/README.md) · [密钥生命周期](03-review/keys.md) · [26 项验收清单](03-review/cases.csv) · [结论单](03-review/decision.md)

2026-12-18 至 19 日，基于 ba8f16a 和本次布局修复。**自动化批次和一加 12 实时输入通过，未冻结、未发布。** 按[放行条件](plan-0.3.md)，独立开发者复验及密钥管理评审待完成。保留 0.2 回退包，避免旧系统写入 0.3 数据盘。

[逐轮事件、日志摘要及重启计数](03-m7-delivery.jsonl) · [归档摘要、矩阵、故障与断电记录](03-m7-delivery.txt) · [外部复验表](03-m7-review.md)

## 放行检查

| 项目 | 状态 | 核对依据 |
| --- | --- | --- |
| 本机技术复验 | 通过 | 85 条逐轮记录及单独的故障、验包、断电和压力测试结果 |
| 03-F 独立开发者复验 | 待完成 | 未参与实现的开发者在干净环境完成 React 新装、更新和 Vue 安装运行，记录包摘要、环境、耗时、卡点及结论。作者自测不计入此项 |
| 密钥管理评审 | 待完成 | 记录评审人、适用构建、测试与发布身份隔离、密钥保管与访问权限、轮换和撤销流程及评审结论。仅记录公开指纹，不提交密钥材料 |

主分支保存候选源码、复验工具和脱敏证据。下列摘要用于识别本次本地候选包，未作为 GitHub Release 附件发布。当前正式发布版本仍为 v0.2.0。

| 本地产物 | SHA-256 |
| --- | --- |
| system.tar.gz | `8773831d11ad994d4366e7065044cec14820070a4aabc1368bc5fb1969a10277` |
| developer.tar.gz | `7a78b91a431f5f0fa5e1983d8029c43e786f0201f39a38cf34621b50c02c33be` |

## 构建与复现

旧构建器在 Docker 恢复后不可用。联网取回 tools/m0/base.lock 指定的 Debian 基础镜像后，用本地 debs.lock 依赖和 tools/m0/m0 build 断网重建。verify 核对 installed.lock 并通过 ARM64 启动探针。原 tools/m6/builder.id 保持不变。本次 M7_BUILDER 指向报告第 3 行的新镜像 ID，仅适用于本机该镜像。两份系统在独立禁网容器构建，前端在 macOS 禁网沙箱构建两次，使用同一本地测试身份。两份前端清单一致。系统的内核、initrd、包列表、Velox 和 Chromium 组件摘要一致。ext4 UUID、创建时间、目录哈希种子均不同，不保证整盘逐字节一致。交付包取自 a，诊断版 lab 单独构建。

沿用[构建说明](03-m7.md)，新批次设空输出树 M7_OUT 和 M7_LAB=lab。先执行 frontend、system lab lab、system a normal、system b normal、audit。再执行 pair-media pair、kit、check-kit、package、check-system unpack。手机使用 run live lab live 3。其余核心命令如下，均从仓库根目录运行。

```sh
tools/03-m7/recheck check lab prepare
tools/03-m7/load burst check lab pair
python3 tools/03-m7/layout-report.py check burst
tools/03-m7/run cold archive cold 30
tools/03-m7/regress m7delivery
tools/03-m7/serial serial lab check pair
tools/03-m7/development a dev
tools/03-m7/run absent dev absent 1
tools/03-m7/corpus a corpus
out/03m3/venv/bin/python -IB tools/03-m7/corpus.py "out/$M7_OUT/corpus"
tools/03-m7/recovery
tools/03-m7/permissions
python3 tools/03-m7/evidence.py lab check serial pair a dev cold absent
python3 tools/03-m7/report.py >"out/$M7_OUT/events.jsonl"
python3 tools/03-m7/delivery.py "out/$M7_OUT" <"out/$M7_OUT/events.jsonl"
```

## 验收范围

- 旋转时立即发送配置，等待新布局期间只提交一次遮挡帧，避免重复绘制。桌面壁纸快速路径通过像素对照。保留 2 秒上限。用新合成器、桌面和任务服务替换 M2 夹具对应二进制，并核对回读。并发双来宾两组各 5 轮，窗口事件均位于伴随应用活动期间，布局中位数 214516 微秒，最大 255580 微秒。串行另跑 10 轮，每轮 20 次桥接。3 轮故障注入均恢复应用、显示、会话和桌面，随后触发限流。
- 无源码解包两次启动，数据卷摘要一致。分发归档独立冷启动 30 次均关机，服务意外重启为零。诊断版离线笔记连续 10 轮及第 11 次读回通过。一加 12 经 ADB 转发页面触摸 3 轮，每轮 5 步。手机未刷机。
- 混合任务 100 次含重叠 20 次。拒绝、后台、锁屏、采集中撤权分别 10 次，撤权后可重新授权。无相机开发副本 10 次均未授权。串行和两组并发的双应用测试均包含初始种子及双向各 10 次，包服务每组注入 21 次重启。58 个包在宿主验证，并在来宾重复 3 次。更新与卸载 8 个中断点各 5 次，恢复与再次启动共 80 条检查一致。
- 100 篇笔记，首次初始化单列，首次打开到首帧 16.749 秒。后续 30 组无缺失。QEMU TCG 冷启动、恢复、切换的 P95 分别为 34.599、3.331、4.697 秒。真机性能未测。0.2 基线与冒烟通过，Chromium 1、3、5 实例各 3 轮通过。
- 早期磁盘空间不足、Docker 中断、镜像缺失均未计入成功批次。首次 kit 的 tar 参数错误已修正后重跑。原串行队列在锁屏阶段中断，容器退出 0 但批次日志不完整，保留在 interrupted 下。重新执行 run serial-locks lab locks 1 后校验通过。85 条记录仅统计 run 批次，其他夹具独立列证。原始日志、手机令牌、测试私钥不随报告分发。
