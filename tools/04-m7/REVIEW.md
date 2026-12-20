# 0.4 本地复验

按 docs/04-m7-offline.md 预热缓存。另需预置 tools/04-m0/builder.id 所列 Linux ARM64 Docker 镜像。全部工作在 review 目录执行。解包前在附件目录验证 SHA256SUMS。不要挂载开发机源码启动。

1. 将 system.tar.gz 复制到 out/04m7/。在该子目录从已验证的外部 SHA256SUMS 取出 system.tar.gz 一行保存为 system.sha256。回到 review 执行 `bash tools/04-m7/cycles`。检查报告的 1–30 次新盘和 31–41 次同盘，31 为初始写入。一个批次只运行一次，复测另解包。
2. 在 out/04m7 下解压 diagnostic.tar.gz，保留 lab 目录。另建 out/04m7/check-kit.local，在其中按离线手册解压 SDK，运行到完成 motion 签名和验签。回到 review 运行 `bash tools/04-m7/lab devices`。检查 devices/1/host.log 中两种框架的 Diagnostic、Cancelled 和 HAL UI PASS 以及 batch.log 的 PASS。仅在私有副本登记本次公钥，应用测试临时添加测试日志标志和压力服务。
3. 手机实验须另获设备所有者同意，仅限 USB 一加 12 PJD110。预装 Android SDK 36、build-tools 36.0.0、JDK 17 及 adb。使用单独终端启动 `bash tools/04-m7/lab phone m7negative`，等待 1/host.log 出现 ready，执行 `python3 tools/04-m5/negative.py m7negative`。运行 `bash tools/04-m7/lab wait m7negative` 核对正常退出，再运行 `bash tools/04-m7/lab phone`。等 m7lab 就绪，再执行 `python3 tools/04-m5/smoke.py m7lab`，等待 Revoked。仅宿主回环开放 6425，客体无网卡。
4. 确认 USB 授权、机型、解锁状态，确保 org.velox.motionlab 未安装、tcp:26425 未占用。运行 `bash tools/04-m5/apk phone`，用 adb -d install --no-incremental 安装 out/04m5/org.velox.motionlab.apk。以 `python3 tools/04-m5/relay.py m7lab` 为前缀，依次追加 probe 1、round 2 1、round 3 2、round 4 3。每次按页面完成六面各 15 秒，余下时间平放。依次执行 exit 10 5、revoke 25 5、lock 40 5、usb 55 5。每次出现提示才做一次锁屏或拔线，等 6 秒后恢复，关闭 USB 弹窗。遇中断按下方步骤续测，保留失败记录。
5. 结束或中断时停止转发，卸载本次安装的 org.velox.motionlab，核对包、进程与本次 reverse 已清除。写入 `echo stop >out/04m5/m7lab/control`，用 `bash tools/04-m7/lab wait m7lab` 等正常关机。执行 `bash tools/04-m7/phone-check`，只归档脱敏摘要。销毁本次 keys 与 lab.jks。不得发布实验盘或私钥。

## 断点与重试

- 在 macOS ARM64 宿主运行。先用 `python3 -B tools/04-m7/test-recovery.py` 验证重试与续测。不要以 Python 优化模式运行验收脚本。每个批次使用空目录。
- 手机实验以独立容器运行，启动命令返回后等待 out/04m5 下相应批次 1/host.log 中出现 ready。终端关闭后重新进入同一 review 目录，不要重复启动容器。用 lab wait 查询结束状态。容器内部写 batch.log，正常结束后记录日志和数据盘摘要，最后原子写入 result。没有退出记录或摘要不符时不得签署通过。
- exit、revoke、lock 和 usb 在每次有效操作后保存进度。若中断，重新执行原命令，已完成的步骤会跳过。每步和最后的恢复探测分别最多尝试六次。重连期间若出现 USB 选项，关闭弹窗，保持原连接模式。若上一轮已记入第五次断连，只剩探测，请勿再次拔线。使用新配对编号的独立探测示例为 `python3 tools/04-m5/relay.py m7lab usb 80 0`。
- 单次 probe 和 round 中途失败时选未使用的编号重新配对，不能拼接不足十分钟的片段。编号 1–99，used-N 表示已消耗。若需重做一整批，先清理设备、关闭旧实例并保留失败记录，另解包到新目录。容器或 Docker 本身停止且未生成成功结果时必须重跑。
