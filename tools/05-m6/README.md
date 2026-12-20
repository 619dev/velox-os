# M6 一加 12 诊断工具

仅供本机测试。需要单独同意安装、低音量输出、网络状态变化与测试卡拍摄，见[实施边界](../../docs/plan-0.5.md)。不可将含手机适配的诊断构建用于普通系统。平台权限由机主授予。先确认只有本次测试设备且未安装同包名客户端。

- apk 使用 Android 36 SDK 和一次性签名。手机通过本地抽象套接字接收 shell UID 的连接。无需互联网、存储、麦克风权限。音频只接受固定的 48 kHz 单声道 PCM 测试段。网络只回传类型和已验证标记。相机需要机主在手机上打开并逐张操作。
- build 编译 phone-lab 验包服务及 web-test 宿主。vappd 的前台身份和应用权限检查在委托之前执行。诊断后端通过 root 专用 Unix socket 连接客体适配器。按 sysfs 名称选择专用 virtio 端口。容器禁网，宿主通过 docker exec 连接 QEMU 本地 Unix socket。
- run 使用同一组 M5 签名附件和信任记录，以名称区分批次。先检查摘要。relay.py 使用同一批次名，每次只为本次 USB 设备分配临时端口。每次配对重新启动客户端。禁止直接部署控制脚本到手机。control.py 只驱动固定的 QEMU 操作。
- 在应用里用保留授权按钮启动限时测试。原生栏用于提示来源和停止。M5 示例将 Guest 来源写死，因此手机链路采用受监管委托内采样。不能将其描述为原包已能解析 Phone 来源。受控 HTTPS 仍在 QEMU 进行。
- 每轮结束需检查临时转发、应用、进程和数据盘。不要提交私钥、端口记录、拍照原件、图像摘要或原始设备日志。测试照片只应进入内存及临时客体盘。正常退出后 Docker 自动移除容器和其中的实验盘。

## 重跑顺序

从仓库根目录运行。要求有 0.5 M5 输出、out/04m7/lab、冻结的 Rust vendor、USB 授权、Android 36 SDK、JDK 21、macOS 和 ARM64 Docker。请使用普通 Python 解释器，禁止 -O 跳过断言。M6 使用临时开发身份。更换签名包或重建 M5 不能复用旧结果。

1. 检查 `adb -d get-state`、机型 PJD110、Android 版本及 `adb -d shell pm path org.velox.medialab`。已有同包名应用则停止，不覆盖。运行 `bash tools/05-m6/apk`。获得本次安装、转发和各域许可后使用 `adb -d install --no-streaming out/05m6/lab.apk`。脚本采用 Android SDK 默认路径。
2. `bash tools/05-m6/build` 默认使用 tools/04-m0/builder.id。若旧镜像不在，先 `bash tools/05-m6/restore`，再 `M6_BUILDER=$(cat out/05m6/builder.id) bash tools/05-m6/build`。恢复脚本需下载锁定的 Debian 基础层并挂载本地 out/m0/debs，不修改原锁文件。
3. 每批选未使用的小写字母数字名称，如 c、d、e。终端一执行 `bash tools/05-m6/run c`。待 out/05m6/c/1 出现后，在终端二执行 `python3 -Bu tools/05-m6/relay.py c >out/05m6/c/usb.log`，等待 1/host.log 出现 READY。每个客体只启动一次中继。未选择的域走 M5 虚拟设备。不要使用未授权手机做模拟。
4. 终端三执行 `python3 -B tools/05-m6/control.py c pair-audio deny sound`，手机静音通过后，由机主点允许。再执行两次 `python3 -B tools/05-m6/control.py c restart pair-audio sound`。网络接着使用 `python3 -B tools/05-m6/network.py c 3`。每次看到快照数增加时由机主关闭 Wi-Fi 数秒再恢复。通过保留授权按钮观察，普通 HTTPS 不交给手机。
5. 手机权限页用 `adb -d shell am start -S -n org.velox.medialab/.Lab --es mode permission`，机主在 Android 手动确认。新批次 d 每轮执行 `python3 -B tools/05-m6/control.py d pair-camera camera pictures pair-off`，共三轮。机主对准非私密测试卡，点打开后置取景，每次按钮可用时拍摄一次。两次拍摄之间可能等待约 40 秒。先取消再确认，重复五组。单次等待 100 秒。超时先取消或关闭会话，未核实的输入不能计数。
6. 用 `python3 -Bu tools/05-m6/faults.py d network revoke exit >out/05m6/d/fault-network.log`。同理逐批执行 lock、usb。新客体 e 使用 camera、audio。每次均使用不同的 fault-*.log 文件。机主操作前等 READY，音频在第 2 段、相机在预览打开后、网络在开始计数后切断。6 秒后恢复。相机故障轮禁止拍照。客户端退出只停止本次实验包。补测用 M6_COUNT 指定次数，首次执行保留默认 5 次。末轮恢复执行 `python3 -B tools/05-m6/control.py e pair-audio restart deny sound pair-network link`，等至少 10 个快照后执行 `python3 -B tools/05-m6/control.py e stop`。
7. 每批完成后向该批次目录的 gesture 写入 off，等待关机和文件系统检查。若异常，先结束临时客户端，关闭本次容器和转发。用 `adb -d uninstall org.velox.medialab` 卸载，检查 pm path、pidof、adb forward --list 和 Docker 容器；若存在本次遗留映射仅按具体端口移除。不要使用全局清理命令。
8. 按顺序用 `python3 tools/05-m6/report.py c d`、`python3 tools/05-m6/audit.py d e`、`python3 tools/05-m6/finish.py e` 检查。仅将脱敏输出存档，关闭后清理临时日志和配对材料。report.py 按前三轮正式配对读取，若插入调试轮要单独记录有效编号。audit.py 会排除自然到期和已播完的记录。单独运行 `bash tools/05-m6/run regression regression` 验证不接手机的 M5 兼容性。

## 消息约束

Android 侧每次只接受一个 UID 2000 的连接，序号从 1 严格递增，最多 7200 帧控制消息。请求为大端 u32 序号、u8 操作码及固定参数。0 保活，1 静音，2 固定 96000 字节 PCM，3 链路，4 申请拍摄，5 拉取已拍单帧。回包为相同序号、u32 长度及载荷。相机载荷最多 754688 字节，前 230400 字节为由同张 JPEG 生成的 320×240 RGB 缩略图。宿主额外处理客体操作 6 关闭配对，返回时附能力域和本次配对编号。控制通道只用于隔离开发机，不提供跨网身份认证。不要暴露 Docker、QMP、ADB 或传输端口给外部网络。
