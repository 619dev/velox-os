# Velox OS 0.1 · QEMU ARM64

在装有 QEMU 10.0.13、GNU tar、gzip、sha256sum 的 Linux 环境解压，进入 bundle 目录后运行 `./boot --verify`。预期在串口上看到 VELOX-M1 PASS 和关机。运行 `./boot` 可停留在串口登录提示，未配置登录口令，按 Ctrl+C 结束模拟器。启动器校验摘要，使用临时写入层，退出丢弃所有更改。损坏时重新解包。

启动参数以 boot 文件为准。virt-9.2、GICv3、TCG、两核 Cortex-A57、3072 MiB、无网卡，PL011 使用标准输入输出。直接加载 Image 和 initrd.img，整盘 /dev/vda 为 ext4，先只读后读写。保留 VirtIO GPU、键盘和绝对指针，M1 和 M2 不提供桌面。请预留 8 GiB 磁盘空间，使用支持稀疏文件的解包工具。禁止用于手机刷机。

系统包与版本见 packages.txt，组件许可见客体 /usr/share/doc 下各包的 copyright。开发验证包不提供安装服务或安全更新保证。

可选环境变量 VELOX_QMP 指定仅当前用户可访问的本地 Unix 套接字路径。验收时通过该通道查询运行状态与 CPU 数，不开放 TCP 端口。
