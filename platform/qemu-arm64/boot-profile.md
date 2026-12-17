# Velox OS · QEMU ARM64

## 0.2 M1 开发配置

当前源码构建在键盘、绝对指针旁新增 virtio-multitouch-pci。F6 顺时针转动一档，物理扫描输出保持 720 × 1440，应用视口在 360 × 720 和 720 × 360 逻辑像素之间切换。模拟器前端须能发送多点事件，普通 VNC 鼠标只覆盖指针路径。以下 0.1 操作适用于既有归档。

## 0.1 基线

在有 QEMU 10.0.13、GNU tar、gzip 和 sha256sum 的 Linux 机器上解包。请预留 8 GiB 空间。仅用于模拟器，禁止刷入手机。包内 packages.txt 记录系统包版本，许可文件在客体 /usr/share/doc 中。

进入 bundle 后运行 `./boot`。启动器先校验摘要，使用临时写入层，退出丢弃所有更改。出现校验错误请重新解包。没有默认登录密码。M1 和 M2 只有串口。M3～M5 默认使用宿主 QEMU 的图形前端，需要安装相应的 GUI 后端。无图形环境可将 VELOX_VNC 设置为用户私有目录中的 Unix 套接字绝对路径，并用支持本地套接字的 VNC 查看器连接。不要直接开放公网端口。

M3 首次显示锁屏后按回车或点击 Unlock。Tab 和方向键移动焦点，回车或空格确认，Esc 返回或锁定。桌面工具栏可启停无界面探针、切换主题、查看系统信息及锁屏。M4 和 M5 将第一个入口替换为 Counter。点击或按回车打开，回车或空格执行当前操作，Tab 切换操作，Esc 关闭。退出普通模式可终止本次模拟器进程。当前不保存设置。

自动验收使用 `./boot --verify`。M1 与 M2 自检后自动关机。M3～M5 会先复验基础服务，再打开本地 display.sock 等待输入。手动验收可用 VNC 查看器连接该套接字，在桌面按 F12 完成验证并关机。完整的键盘和指针注入、截屏核验由仓库内 tools/m3/m3 verify 、tools/m4/m4 verify 或 tools/m5/m5 verify 执行。VELOX_QMP 可指定私有 QMP Unix 套接字路径。

启动参数以 boot 为准。virt-9.2、GICv3、TCG、两核 Cortex-A57、3072 MiB、无网卡，PL011 使用标准输入输出。直接加载 Image 和 initrd.img，整盘 /dev/vda 为 ext4，先只读后读写。M3～M5 请求 VirtIO GPU 720 × 1440 竖屏与 VirtIO 键盘、绝对指针。开发验证包不提供生产安全保证。

M5 的 tools/m5/m5 faults 仅用于独立开发客体，主动终止进程。正常使用时请直接运行 ./boot。桌面达到重启限制时会保持保护画面。开发包可退出模拟器后重新启动，临时写入会丢失。

## Velox OS 0.1 · M6

在 Linux ARM64 上准备 qemu-system-aarch64 10.0.13、sha256sum、tar、gzip 和 QEMU 图形后端。先在归档所在目录执行 `sha256sum -c archive.sha256`，再执行 `tar -xzf velox-0.1-arm64.tar.gz && cd bundle && ./boot`。解包请预留 10 GiB 空间。无图形后端时使用上文的 VELOX_VNC。验收配置使用本地 Unix VNC 和 QMP，不开放 TCP。桌面与 Counter 操作沿用 M4。正常模式关闭模拟器后丢弃写入，验收模式在返回桌面后按 F12 正常关机。M6 的常规验收只检查会话状态，不主动终止服务。

仅限 QEMU 开发测试。锁屏没有口令认证，合成器故障时上一帧可能短暂残留。单应用、英文、固定竖屏，不可刷写手机。Velox 代码许可见 LICENSE，Rust 组件许可与上游见 crates.txt，系统组件版本见 packages.txt，Debian 组件版权见客体 /usr/share/doc/<包名>/copyright。源码与构建说明见 https://github.com/619dev/velox-os 及 docs/m6.md。
