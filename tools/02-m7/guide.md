# Velox OS 0.2 ARM64 候选包

Linux 上使用 QEMU 10.0.13、TCG、2 vCPU、3072 MiB RAM。解压后进入 bundle，执行 sha256sum -c SHA256SUMS，然后执行 ./boot。有图形窗口时按回车解锁，F7 草稿、F8 计数、F9 列表，F2 主页、F3 最近、F10 锁屏。无窗口时设置 VELOX_VNC 为私有目录内的 Unix 套接字路径。使用 QEMU 电源按钮关机。根盘为快照，关机后更改丢弃。

自动检查使用 ./boot --verify，连接当前目录 display.sock 后解锁并按 F12 请求检查服务和关机。异常退出后在新目录重新解压并校验。无网络、无手机刷写支持。仅供开发验证。
