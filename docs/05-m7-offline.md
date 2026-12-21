# Velox OS 0.5 M7 离线交付与回退

本地工程验收版。未冻结、未发布。普通系统使用 QEMU ARM64，手机维持原厂 Android。所有命令从独立副本执行，避免旧磁盘、同名目录或历史完成标记影响结果。

## 校验与启动

将六个压缩包、本文及 SHA256SUMS 放在同一个空目录。先从可信渠道核对清单，再运行以下命令。摘要只校验内容一致性，不证明发布者身份。

    sha256sum -c SHA256SUMS
    mkdir system
    tar -xzf system.tar.gz -C system
    cd system
    sha256sum -c components.bundle
    sha256sum -c SHA256SUMS
    ./start

普通系统需要 Linux ARM64、Bash、Python 3、coreutils、util-linux、e2fsprogs 和带 GTK 的 QEMU 10.0.13。为单次解压预留至少 12 GiB，客体分配 3072 MiB。默认 GTK 自动适配窗口。回车解锁，连续四次 Tab 再回车进入设置。通过 QEMU 的电源按钮请求正常关机，等待串口出现 reboot: Power down。进程退出后运行 `e2fsck -fn data.raw`。自动化可用 `./start --headless`，测试控制需要显式设置 VELOX_TEST_QMP=1，只允许可信本地用户访问 control 套接字。普通包默认无网卡、无手机转发和实验信任根，不会自动使用宿主摄像头或麦克风。

## 数据迁移和回退

1. 关机后确认 data.lock 未被占用，检查卷标 VELOX_DATA 及文件系统。使用 `cp --sparse=always data.raw ../data.before.raw` 留存副本，分别计算摘要并比对。保留旧系统全套文件。
2. 在新目录解压并校验系统，只把备份的工作副本放到新目录的 data.raw。首次开机检查应用身份、原有笔记、附件和授权提示。不得用诊断包信任文件覆盖用户策略。已测范围限合成数据与指定旧版签名样例。
3. 发现校验失败、数据缺失、反复重启或越权时停止迁移。关机，另存故障盘，在旧系统目录恢复迁移前副本。复查摘要与文件系统，启动后核对正文与附件。回退不会自动合并迁移后的写入。

## 其余交付物

- developer.tar.gz 解压后按 developer/README.md 执行。复验使用 macOS ARM64、Node 26.15.0、pnpm 10.28.2、uv 和 Python 3.13.13。pnpm store 随包提供，Python 依赖需要同平台预热 uv 缓存。签名测试在临时目录执行，每次创建新身份。
- contracts.tar.gz 包含电池和运动接口生成物、Linux HAL、音频网络相机资源服务接口与 TypeScript 向量。独立解压后在根目录运行 `(cd tools/04-m1 && python3 generate.py)` 和 `rustc --edition 2021 --cfg 'feature="diagnostic"' tools/04-m3/contract.rs && ./contract`。此程序覆盖旧 HAL，媒体部分另由系统编译及端到端测试验证。
- review.tar.gz 放入新目录解压。将 diagnostic.tar.gz 解到该目录的 out/05m7，得到 lab。执行 `(cd out/05m7/lab && shasum -a 256 -c SHA256SUMS)`。需预载 out/05m6/builder.id 对应的 ARM64 Docker 镜像、OpenSSL 3、Python 3.11 以上及 Bash。宿主使用 macOS 的 sed。运行 `bash tools/05-m7/phone m7check regression` 校验签名样例，运行 `bash tools/05-m7/phone m7long soak` 执行长测。两条命令均不连接手机。每次使用新的 m7 开头小写字母数字批号。查看 out/05m6 下对应批次的 boot.log 和 1/host.log。启动包复测另将 system.tar.gz 和 system.sha256 放入 out/05m7，预载 gui.id 对应镜像并运行 `bash tools/05-m7/cycles`。可用 `shasum -a 256 system.tar.gz >system.sha256` 从已校验包生成内部清单。
- 诊断系统包含测试身份、受控站点、虚拟音频与 vivid 图像输入。不得用作日常系统，不得接入个人数据盘。实机复验另行逐项征得机主同意，严格按证据包内 docs/plan-0.5.md 和 tools/05-m6/README.md 执行。禁止上传原图、图像摘要、私钥、设备标识、端口和原始日志。
- evidence.tar.gz 是含文档、源代码与脱敏结果的快照。解压后在根目录运行 `python3 tools/04-m7/check-links.py`。运行 `python3 tools/05-m7/verify.py 交付目录` 复核六包和手册。若中断，退出残留测试实例，保留失败日志，使用新批号重新开始。校验脚本会重新计算全部摘要，忽略过期或破损的 verified.json。缺件、坏包先从可信副本恢复，再重验。切勿跳过校验或拼接压力测试时长。

## 许可与分发

Velox 源码采用 AGPL-3.0，见 LICENSE。Debian 清单见普通与诊断包的 packages.txt，各包许可在客体 /usr/share/doc 下的 copyright 文件。字体另见 /usr/lib/velox/wqy-copyright。Chromium、Linux、Rust、npm 和 Python 组件保留上游许可，前端清单参考 tools/03-m0/web-licenses.txt。外部分发前重新核对源代码提供方式、许可证和第三方声明。本次不批准公开分发。
