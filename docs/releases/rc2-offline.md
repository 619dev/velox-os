# Velox OS v0.3.0-rc.2 离线交付指南

本版为 GitHub Pre-release。0.3 未冻结，供 QEMU ARM64 复验，不能刷入手机。交付包仅含开发环境，使用合成数据。没有预装测试应用或登记签名公钥。本文优先于旧报告与 SDK 内的历史手册。

## 联网备料和信任边界

1. 下载同一标签下的 system.tar.gz、developer.tar.gz、review.tar.gz、evidence.tar.gz、SHA256SUMS。不要混入 rc.1 文件或 GitHub 自动生成的源码包。经独立渠道核对版本和摘要，SHA-256 只校验内容一致性。先在空目录完整校验，再把需要的归档搬到各自平台并复核。
2. 系统侧用 Linux 图形会话、Bash、GNU tar、coreutils、Python 3、e2fsprogs、util-linux、支持 virt-9.2 与 GTK 的 qemu-system-aarch64。参考平台为 Debian ARM64、QEMU 10.0.13、X11。每个解压目录预留至少 12 GiB，来宾占用 3072 MiB 内存。另备一份开发副本时再预留一份空间。用 `qemu-system-aarch64 -display help` 确认含 gtk。Debian 拆分包需安装 qemu-system-gui。日常启动不需要 Docker、Xvfb、xdotool 或项目源码。
3. SDK 侧使用 macOS ARM64、Node 26.15.0、CPython 3.13.13、uv、支持 Ed25519 的 OpenSSL。使用归档中的 pnpm 10.28.2 与前端缓存。系统组件、Python 解释器和 uv 缓存须另备。准备机与离线机平台保持一致。不要复制开发者的账户目录、虚拟环境或私钥。

```bash
set -eu
# Linux。macOS 将 sha256sum 换为 shasum -a 256
sha256sum -c SHA256SUMS
tar xzf review.tar.gz
tar xzf evidence.tar.gz
(cd docs && sha256sum -c SHA256SUMS)
(cd evidence && sha256sum -c SHA256SUMS)
```

在 macOS 联网准备机的空目录解开已校验的 developer.tar.gz。先核验开发包，再创建独立缓存。仅搬运 uv-cache 与已验证归档，离线机预先安装相同版本的 Python。

```bash
set -eu
tar xzf developer.tar.gz
(cd developer && shasum -a 256 -c SHA256SUMS)
export UV_CACHE_DIR="$PWD/uv-cache"
UV_PROJECT_ENVIRONMENT="$PWD/warm" uv sync --project developer/tools/03-m3 --python 3.13.13 --frozen
```

## Linux 独立启动

断网后从包含系统归档的目录执行。首次测试不要挂载旧数据或导入盘。

```bash
set -eu
mkdir system
tar xzf system.tar.gz -C system
cd system
sha256sum -c SHA256SUMS
./start
```

- 等待锁屏后回车进入桌面。启动器请求 720×1440 竖屏模式，GTK 按窗口缩放，默认小窗口两侧留黑属于正常现象。无需手工调整几何尺寸。可按需放大。终端会持续输出串口日志。
- 关闭时使用 **Machine → Power Down**，等待串口出现 `reboot: Power down` 且进程退出。不要直接 Quit、关窗口或强杀进程。正常关机后执行 `e2fsck -fn data.raw`，再于同目录执行 `./start`。首次创建的 256 MiB data.raw 应继续使用。根盘为临时快照。
- 关机后将 data.raw 及其 SHA-256 另存到受控位置。恢复前备份现盘，在同版本的新解压目录中校验并放入备份副本，检查文件系统再启动。检查失败时保留原件，勿在唯一副本上修复或格式化。不要混用 0.2、rc.1 或其他身份的数据盘。
- 若提示缺少 GTK，先确认图形会话与 QEMU 显示模块。若出现 missing portrait mode，核对压缩包外部摘要、启动器版本和串口内核参数。仅校验内部 Image、initrd.img、root.raw 无法区分 rc.1 和 rc.2。请记录 QEMU 版本、显示后端、窗口尺寸和首次错误。

## macOS 开发与 Linux 安装

在新目录解压 review.tar.gz 和 developer.tar.gz，验证两份内部清单。将预热缓存放到当前目录下，再断网执行。

```bash
set -eu
export UV_CACHE_DIR="$PWD/uv-cache"
(cd docs && shasum -a 256 -c SHA256SUMS)
cd developer
shasum -a 256 -c SHA256SUMS
mkdir -p out/03m3
UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
for file in examples/public/*.vapp; do
    tools/03-m3/vapp verify "$file" examples/developer.json
done
```

保持在 developer 工作目录，按[独立复验方案](../03-review/README.md)和[密钥流程](../03-review/keys.md)完成 React v1、v2 与 Vue v1。签名命令参见[CLI 手册](../03-m3.md)。只传递公开材料到 Linux，按[登记与导入步骤](../03-m7-review.md)在另一份原始系统包解压副本登记公钥与应用范围。不要改写原包或发布信任表。使用只读 import.raw，开发模式不能替代验签。若依赖缺失，记录失败并回到联网备料阶段，不能跳过校验。

## 材料入口

review 包的 docs 目录是本次离线阅读入口，含开发、签名、安装、备份和判断标准。developer 包内仅附部分早期说明，请在 docs 中查阅同名文件。历史报告与源码引用用于追溯，仓库路径、外部标准和在线链接不属于断网操作依赖。evidence 包含本轮回归和历史对照，二者分开计数。独立开发者与安全评审人填写各自副本，提交前清理凭据、序列号、用户路径和真实内容。本机技术复验不替代独立签署。
