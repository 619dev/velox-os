# M7 复验入口

从仓库根目录执行，使用新输出目录和隔离测试盘。先阅读[离线交付手册](../../docs/05-m7-offline.md)。完整重建依赖 M0 至 M6 的离线缓存与原签名资产，不能仅靠克隆仓库复现。运行已打包的回归可直接使用手册列出的附件。

1. 准备 out/05m6/builder.id 记录的 M6 构建器和 out/05m7/gui 的 Debian 包。运行 bash tools/05-m7/restore-gui，然后 bash tools/05-m7/build a lab b。每个工作区均从空容器开始，只读挂载源码。普通镜像按组件比较，另用 debugfs 的 rdump 导出普通文件，按相对路径排序计算 SHA-256。
2. 执行 M7_OUT=05m7 bash tools/03-m7/frontend，再按顺序用 Bash 运行本目录的 compare、sdk、package、cycles、keys。兼容性脚本 compat 按 seed、notes、motion 三种参数顺序运行。复验包已提供合成 seed，直接从 notes 开始。
3. 用 phone 执行 regression 和 soak，第二参数留空才启用电话实验端口。实机另行取得同意后使用 M6 的 apk、relay.py、control.py 以及本目录的 faults.py。每次只在信号就绪后提示一次动作。真机测试结束必须移除本次定向转发及临时应用。原始日志保存在本地，禁止加入版本库。
4. kits、contract-check、extract 分别构建工具及诊断附件、核对契约和全新解压回归。evidence 是本次运行的归档脚本，固定使用 m7c、m7e、m7reg、m7load5 和实际配对序号，其他批次需根据实际日志重新映射。不要把失败批次拼成通过记录。用 delivery 和已审核的 Git 树生成证据快照及外部 SHA256SUMS。快照内 artifacts.sha256 排除证据包本身，避免循环引用。

脚本中 soak、soak.py 和 extra 是组装时插入的片段，不单独执行。若测试失败，先保存脱敏故障阶段，关闭该次虚拟机，在新批号重新执行。外部评审请使用[独立清单](../../docs/05-m7/review.md)。

## 权限补测

在源码仓库根目录执行 `bash tools/05-m7/permission-check`。需已安装 SDK 依赖、out/03m3/vendor、out/04m1/vendor 和 M6 构建器。相机补测使用另行解压的复验目录，按离线手册准备诊断包。将当前仓库 tools/05-m7 下的 phone 与 privacy.py 复制到该目录的同名位置，在复验目录运行 `bash tools/05-m7/phone m7privacy privacy`，重跑需换新批号。privacy.py 会拼入 M5 驱动，只连接虚拟客体。核对 host.log 的 M57 privacy PASS、boot.log 的 PASS 1 和串口关机记录。不得修改原交付归档。
