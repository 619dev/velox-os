# 0.4 本地复验

按 docs/04-m7-offline.md 预热缓存。另需预置 tools/04-m0/builder.id 所列 Linux ARM64 Docker 镜像。全部工作在 review 目录执行。解包前在附件目录验证 SHA256SUMS。不要挂载开发机源码启动。

1. 将 system.tar.gz 复制到 out/04m7/。在该子目录从已验证的外部 SHA256SUMS 取出 system.tar.gz 一行保存为 system.sha256。回到 review 执行 `bash tools/04-m7/cycles`。检查报告的 1–30 次新盘和 31–41 次同盘，31 为初始写入。一个批次只运行一次，复测另解包。
2. 在 out/04m7 下解压 diagnostic.tar.gz，保留 lab 目录。另建 out/04m7/check-kit.local，在其中按离线手册解压 SDK，运行到完成 motion 签名和验签。回到 review 运行 `bash tools/04-m7/lab devices`。检查 devices/1/host.log 中两种框架的 Diagnostic、Cancelled 和 HAL UI PASS 以及 batch.log 的 PASS。仅在私有副本登记本次公钥，应用测试临时添加测试日志标志和压力服务。
3. 手机实验须另获设备所有者同意，仅限 USB 一加 12 PJD110。预装 Android SDK 36、build-tools 36.0.0、JDK 17 及 adb。使用单独终端启动 `bash tools/04-m7/lab phone m7negative`，等待 1/host.log 出现 ready，执行 `python3 tools/04-m5/negative.py m7negative`。正常退出后运行 `bash tools/04-m7/lab phone`。等 m7lab 就绪，再执行 `python3 tools/04-m5/smoke.py m7lab`，等待 Revoked。仅宿主回环开放 6425，客体无网卡。
4. 确认 USB 授权、机型、解锁状态，确保 org.velox.motionlab 未安装、tcp:26425 未占用。运行 `bash tools/04-m5/apk phone`，用 adb -d install --no-incremental 安装 out/04m5/org.velox.motionlab.apk。以 `python3 tools/04-m5/relay.py m7lab` 为前缀，依次追加 probe 1、round 2 1、round 3 2、round 4 3。每次按页面完成六面各 15 秒，余下时间平放。依次执行 exit 10 5、revoke 25 5、lock 40 5、usb 55 5。每次出现提示才做一次锁屏或拔线，等 6 秒后恢复，关闭 USB 弹窗。遇中断保留失败记录，重新配对用未使用的编号。
5. 结束或中断时停止转发，卸载本次安装的 org.velox.motionlab，核对包、进程与本次 reverse 已清除。写入 `echo stop >out/04m5/m7lab/control`，等正常关机。执行 `bash tools/04-m7/phone-check`，只归档脱敏摘要。销毁本次 keys 与 lab.jks。不得发布实验盘或私钥。
