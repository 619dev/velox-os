# 一加 12 · 内核内置 Velox 启动入口实验

[启动链与失败对照](07-start.md) · [0.7 计划](plan-0.7.md)

**已在 ARM64 虚拟机验证内置入口。未在手机启动。** 实验程序只接受 linux,dummy-virt，生成的 Image 不适用于手机。没有刷写、切槽、修改引导器或发送启动镜像。

[四组结果与摘要](07-m1/builtin.json) · [串口摘录](07-m1/builtin-serial.txt) · [配置差异](07-m1/builtin-config-delta.json)

| 场景 | 受控条件 | 实际观察 |
| --- | --- | --- |
| ota | 原内核，虚拟机显式传入 rdinit | 无盘环境找不到根文件系统，在 PID 1 前停止 |
| control | 同一实验配置，归档中仅将程序命名为 /unused-lab | 同样在 PID 1 前停止 |
| builtin | 归档中名为 /velox-init，入口由内核默认命令行指定 | 解析 232 字节厂商配置，启动 PID 1，确认只读根、临时目录和降权子进程就绪，正常关机 |
| no-config | 同一个内置内核，外部内存盘去掉 bootconfig | 进入 Velox 后拒绝继续，正常关机 |

前三组外部内存盘与此前 stock-only 的 SHA-256 一致。control 与 builtin 使用相同配置，内置归档除文件名外逐字节一致。两个失败对照只描述虚拟机行为。未执行 Android /init 或加载手机驱动。

## 实验范围

目标是在引导器只提供原有 vendor_boot 和 init_boot 内存盘的条件下，让内核自己携带 /velox-init。使用 [crDroid SM8650 源码](https://github.com/crdroidandroid/android_kernel_oneplus_sm8650/commit/f870a38a253682fa9cedc3c2982b30b18e26836a)，提交前缀与内核版本 6.1.174-gf870a38a2536 一致。外部 Kconfig 来自 [crDroid Android 16 的 OPlus 子目录](https://github.com/crdroidandroid/android_kernel_oneplus_sm8650-modules/tree/690cda3570b1087fe69ff9f906dfe34eced7ed7a/oplus)，按 2026-07-03 UTC 零时前该目录的最近一次提交选择。仅凭版本号不能证明源码、工具链、配置和原厂二进制完全相同。

[实验配置](../tools/07-m1/builtin/virt.config)仅用于 QEMU virt。内核的初始归档只允许一个 root 所有、权限 0500 的 /velox-init 文件。内核默认命令行选择此入口。厂商镜像保持原样，不改写 Android 的 /init。外部归档若包含同名路径可能覆盖内置文件，后续固件需重新检查。手机实际引导参数还可能覆盖入口。

## 本地复现

在仓库根目录运行。需要现有项目的 ARM64 构建镜像、Docker 和已校验的 [OTA 镜像目录](07-m1.md#只读检查)。首次获取源码和构建工具需要联网，编译和启动测试使用断网容器。以下命令不调用 ADB 或 Fastboot。

```sh
base=out/07m1/builtin
mkdir -p "$base"
rev=f870a38a253682fa9cedc3c2982b30b18e26836a
curl -fLsS "https://codeload.github.com/crdroidandroid/android_kernel_oneplus_sm8650/tar.gz/$rev" -o "$base/kernel.tar.gz"
modules=690cda3570b1087fe69ff9f906dfe34eced7ed7a
curl -fLsS "https://codeload.github.com/crdroidandroid/android_kernel_oneplus_sm8650-modules/tar.gz/$modules" -o "$base/oplus.tar.gz"
docker tag "$(cat out/05m6/builder.id)" velox-local:kernel-base-53d4164e
docker build --pull=false --iidfile "$base/builder.id" - < tools/07-m1/builtin/Dockerfile
tools/07-m1/builtin/run "$RUN/images"
python3 -B -m unittest discover -s tools/07-m1
```

[配置比对](../tools/07-m1/builtin/config.py)从 OTA 内核提取配置，校验与手机记录一致。只指定内置文件列表和附加 rdinit 参数，在单独目录执行 olddefconfig，记录额外变化。此配置不用于构建实验镜像。

[构建脚本](../tools/07-m1/builtin/build)将源码和中间目标缓存到本机 Docker 卷。每次运行新建输出目录，保存实验镜像、内置归档、配置差异及串口日志。[验收脚本](../tools/07-m1/builtin/check.py)核对三份镜像的摘要，检查内核中归档与用户程序一致，再运行无磁盘、无网络的虚拟机。不要向手机加载这些产物。


## 真机前的差距

手机原内核使用 Android Clang 21。当前实验使用 Debian Clang 19，仅编译虚拟板配置。手机配置经 olddefconfig 另有 16 项差异，涉及编译器、BTF、pahole、Rust 探测和内存盘默认值。日志还报告上游设备树构建目标重复定义，实验使用 QEMU 提供的设备树，没有构建手机 DTB。后续[目标内核实验](07-target.md)已按手机配置另行构建，完成设备树身份模拟和模块接口静态核对。独立救援、真机启动取证和 ABL 对槽位的潜在影响仍未解决。
