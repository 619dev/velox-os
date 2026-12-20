# Velox OS v0.4.0-rc.2 发布附件回下载复验

**本地离线与 QEMU ARM64 交付复验通过。** 本次从 [GitHub Pre-release](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2) 新建目录下载全部附件，与[发布前验收](../v0.4.0-rc.2-check/README.md)分开计数。未连接手机，未进行外部独立签署。

## 可复现条件

1. 用 `gh release download v0.4.0-rc.2 -R 619dev/velox-os` 下载，核对 GitHub 返回的 8 个文件名、大小、SHA-256 和发布说明。SHA256SUMS 与[标签清单](../v0.4.0-rc.2.sha256)逐字节相同，按清单验证其余 7 件。[附件结果](assets.txt)
2. 按[离线手册](../../04-m7-offline.md)及包内 [REVIEW.md](../../../tools/04-m7/REVIEW.md) 分目录解压。复用 ARM64 Mac 的 Docker 构建器与 uv 缓存，使用全新虚拟环境、临时签名身份与数据盘。宿主保留联网能力，构建使用离线参数。契约、普通系统和应用测试容器禁网，转发测试只发布本地回环端口。客体没有网卡，启动未挂载仓库源码。
3. Linux ARM64、QEMU 10.0.13。普通包执行 cycles，诊断副本执行 lab devices。模拟转发依次运行 m7negative 和 m7lab，分别使用 negative.py 和 smoke.py。仅检查模拟链路，未用模拟数据代替 phone-check 的真机测量。

## rc.1 三项问题

| 项目 | 实测结果与边界 |
| --- | --- |
| [HAL 契约](hal.txt) | 只读挂载独立契约包执行 check-contracts。无需补源码，协议检查及 Rust 编译成功。40 组电池、36 组姿态、9 组异常，Linux 和受控后端各 30 次断连恢复通过。 |
| [离线引用](links.txt) | 单独解压 evidence，check-links.py 检查 69 份文档、798 处本地引用，缺失 0。逐条回查 rc.1 的 53 处缺失引用，47 个目标全部存在。范围为文件路径，不检查网页和页内锚点。 |
| [中断恢复](recovery.txt) | 两个批次各终止一次宿主 lab wait（143），随后 docker inspect 均返回 true。模拟拒绝、允许、重放、静默超时、断连和重新配对通过。第二批模拟流结束后串口出现 Revoked。重新 wait 均返回 0，正常关机，逐批核对 batch.log、串口、控制日志和数据盘摘要，8/8 一致。 |

在一次性副本移走 result，wait 非零退出。还原后改动 host.log，phone-check 非零退出并准确指出摘要不符。[拒绝记录](reject.txt)中 PASS 仅为批次退出状态，不能单独证明完整性。[三项重试单测](retry.txt)通过。恢复范围是容器继续运行时的等待端中断。容器丢失且没有完整结果时仍须重跑，USB 实物插拔不在本轮范围。

## 系统与应用

- [41 轮启动](cycles.csv)均完成锁屏、解锁、进入设置、关机和文件系统检查。15 次 GTK 默认窗口均为 640×505，15 次无窗口冷启动。第 31 轮初始化新卷，随后 10 次同盘重启读回变化标记。核对 31 个卷身份、两项设备服务启停及每轮串口摘要，未发现布局超时或异常重启。
- [SDK 与应用](apps.txt)使用 Node 26.15.0、Python 3.13.13 和随包 pnpm。SDK 内 2,959 项校验通过。按手册运行 motion，React 初版、同签名升级版及另一身份 Vue 共三个 VAPP 验签成功，导入摘要一致。安装、升级、授权、取消订阅、恢复、卸载及正常关机通过，两种框架均出现 Diagnostic 和 Cancelled，最终 HAL UI PASS。

本次未发现上述三项问题复现。保留原候选版，不变更发布附件或冻结状态。
