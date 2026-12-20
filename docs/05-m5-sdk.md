# 0.5 M5 · Web 应用接入指南

## 从 API 1 升级

保留 VAPP 格式 1、原应用 ID 和签名身份，提高 versionCode。新增音频或网络声明时同时将 minApi 和 targetApi 设为 2。旧包可继续使用 API 1 和空 origins。既有 camera.capture 仅表示单次拍照，不能获得实时像素、麦克风或录像能力。升级前结束会话，升级后每次操作均须用户主动确认。应用不要持久化句柄。

按 [签名样例](../tools/05-m5/sign.py) 生成清单。只声明实际需要的权限。声明 network.request 时 origins 必须恰有一个 HTTPS 来源，否则必须为空。当前接入子集使用小写字母和数字组成的点分域名，来源最长 52 字符。测试端口仅为 velox.test:8443。生产网络服务还要求管理员配置 [M3 策略](05-m3.md)，签名声明无法放宽系统策略。

连接 [Session](../sdk/core.ts) 后逐项检查 capabilities.operations。协议仍为 1.0，安装级别与桥接协议分别协商。缺少操作就禁用对应入口并显示原因。每个弹窗请求须由前台点击触发，禁止在加载、轮询或重新聚焦时自动申请。任一时刻最多一个面板。确认总时限 120 秒，资源句柄最长 60 秒，设备或网络代次变化可能提前失效。

| 声明 | 调用顺序与数据边界 |
|---|---|
| audio.playback | audio.play 只接受签名清单内的 app/ 路径。示例使用 48 kHz、单声道、16 位 PCM WAV，包内限 46–192044 字节。确认本机输出和 25% 初始音量后取得 handle。用 audio.status 或 watchPlayback 观察帧数和暂停状态。audio.pause、audio.resume 及 audio.stop 使用同一 handle。取消监听和停止播放分开执行 |
| network.observe | network.observe 获取观察句柄，network.snapshot 返回客体链路状态、代次和未知计费值。network.unwatch 释放。watchNetwork 封装订阅，按 400 ms 间隔查询并合并相同状态，支持 AbortSignal 和重复取消 |
| network.request | network.get 接受 origin 和以 / 开头的单段 path，后续字符限 ASCII 字母、数字、短横线和下划线，最长 256 字符。readNetwork 封装 network.poll、network.read 和 finally 中的 network.cancel。成功须为 200，最多 1 MiB。响应交付后仍须释放。无任意请求头、Cookie 或重定向 |
| camera.capture | 系统面板确认打开、快门、检查照片、分享。仅分享后返回 JPEG 文件引用。取用 files.read，保留时先 storage.commit，最后 files.release。撤权不会抹除之前主动保存的私有附件 |

## 失败处理

| 代码 | 建议 |
|---|---|
| UNSUPPORTED、UNAVAILABLE | 查宿主操作列表、设备与系统策略。禁用缺失功能 |
| NOT_DECLARED、INVALID_ARGUMENT | 修正签名声明、资源或参数，不重试 |
| DENIED、CANCELLED、NOT_FOREGROUND | 返回原界面，等待新的用户操作 |
| BUSY、TIMEOUT | 结束等待，避免重复弹窗。需要时由用户重试 |
| EXPIRED、DISCONNECTED | 丢弃凭据、停止订阅。连接失效时重建会话，再由用户发起 |
| LIMIT_EXCEEDED、QUOTA_EXCEEDED、NO_SPACE | 减小响应或清理应用私有存储 |
| CONFLICT、STORAGE_OFFLINE | 重新读取修订号或等待存储恢复，不覆盖现有版本 |

网络失败可能归并为 UNAVAILABLE，代理断开可能归并为 DISCONNECTED。监听 onRevoked 清理视图。组件卸载时取消计时器、订阅和待处理请求。已拿到句柄后应显式调用对应的释放方法。页面关闭时调用 Session.close。

## 离线示例

在已有 M0 冻结依赖、0.3 前端产物与开发工具的工作区执行 `bash tools/05-m5/check-sdk` 和 `bash tools/05-m5/media`。后者用本地 sdk/node_modules、out/03m3/venv 和 out/03m7/frontend-a 中的图标构建 [React](../sdk/media/react-test.tsx) 与 [Vue](../sdk/media/vue-test.ts)，共享[交互逻辑](../sdk/media/session.ts)。生成 out/05m5/media 下三个 VAPP 和 developer.json。每次生成两把新临时密钥，只导出公钥，重建后须使用匹配的干净数据盘。不要将测试身份用于发布。

主按钮按播放、观察、HTTPS、拍照依次推进，成功后释放。第二按钮用于保留本次授权，便于操作原生停止栏并观察 Revoked。示例依赖隔离测试站点、虚拟声卡和 vivid，页面标注 QEMU。普通版本不会配置实验站点。
