# 0.4 设备接口迁移指南

## 从 0.3 升级

保持 VAPP 格式 1、桥接协议 1.0 和原安装目录。没有设备需求的应用无需修改清单、重签或迁移数据库。使用设备的新版应用应提升 versionCode，在签名前将 battery.read 和 sensors.accelerometer 加入 permissions。本版提供一项组合授权，面板同时说明电池和运动数据。缺少任意一项都会得到 NOT_DECLARED。不要为了探测支持而请求这两项权限。

优先检查 session.capabilities.operations 是否同时列出 device.request、device.release、battery.snapshot、sensors.subscribe、sensors.drain 和 sensors.cancel。新 SDK 遇到旧宿主的缺项会在本地返回 UNSUPPORTED。旧版验包器可能直接拒绝新权限声明，应继续提供不含设备能力的旧版安装包。任何失败都不能自动重试授权。

## 仅在用户激活时请求

在 React 的点击处理器或 Vue 的点击事件中调用 session.request("device.request", {})。禁止在挂载、恢复、定时器或渲染期间触发面板。用户可允许本次前台访问、拒绝或取消。不得缓存 handle 和 stream 到浏览器存储、日志、URL 或持久化记录。

| SDK 操作 | 参数 | 结果 |
| --- | --- | --- |
| device.request | 空对象 | 随机会话 handle 与按能力划分的 source |
| battery.snapshot | handle | 百分比 percent、外部供电 powered、充电状态 state、采样时间 at、年龄 age、过期标识 expired 和设备代次 generation |
| sensors.subscribe | handle、hz | stream、实际接受的 hz、generation。重复订阅更新频率并替换令牌 |
| sensors.drain | handle、stream | 丢弃数 lost 和有界 frames，空数组表示还没有新帧 |
| sensors.cancel | handle、stream | 停订完成，尚未再次订阅时可重复取消 |
| device.release | handle | 主动释放整个授权并关闭代理 |

每个 Web 授权一次使用一条运动流。可选 10、25 或 50 Hz。时间均为服务内单调纳秒的十进制字符串，不能跨服务比较。三轴包含重力，单位 m/s²，自然方向 X 向右、Y 向上、Z 朝外，屏幕旋转不改变轴。accuracy、percent 和 powered 用 -1 表示未知。来源 Controlled 必须明确标为诊断数据，不应据此做真实电量提醒。若需要每批回调，使用 [watchMotion](../sdk/core.ts)，它串行排空并返回异步取消函数。框架卸载时调用该函数并释放授权。

## 终止和错误

用 session.onRevoked 监听 device.request 的失效通知。立即清空 UI 读数、停止计时器并丢弃未完成结果。在 session.app.subscribe 的焦点或可见性变化时同步清理本地状态。离开前台、锁屏、冻结、进程回收、应用更新或卸载后，不可复用原有凭据。恢复后等待新的用户操作。

| 错误 | 应用处理 |
| --- | --- |
| NOT_DECLARED、UNSUPPORTED | 隐藏入口，提供兼容功能或提示需升级 |
| DENIED、CANCELLED、NOT_FOREGROUND | 停止本次操作，保持内容可用 |
| UNAVAILABLE、DISCONNECTED、TIMEOUT | 显示设备不可用或连接中断，保留手动重试 |
| EXPIRED | 丢弃旧凭据，不自动恢复流 |
| BUSY、LIMIT_EXCEEDED | 先结束在途请求，避免无界重试 |
| INVALID_ARGUMENT | 检查参数类型和频率，不重复发送错误请求 |

完整类型见 [contracts.ts](../sdk/contracts.ts)。应用不能直接连接系统总线、选择其他应用身份、向授权面板发送决定或提供设备路径。
