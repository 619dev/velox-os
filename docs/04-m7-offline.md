# Velox OS 0.4 M7 离线交付手册

范围为 ARM64 模拟器。普通包不含手机采集器、诊断开关或开发者授权。不要写入手机分区。实验用测试公钥只登记在一次性系统副本中。

## 运行普通系统

1. 准备 Linux ARM64、Bash、GNU tar、gzip、coreutils、Python 3、util-linux、e2fsprogs 和带 GTK 支持的 QEMU 10.0.13。建议宿主至少 8 GiB 内存，单次解压预留 12 GiB 磁盘。GTK 需要可用的图形会话。无桌面的自动测试需要 Xvfb、xauth 和 xdotool，或直接使用无窗口模式。
2. 经可信渠道核对 SHA256SUMS。在附件目录运行 `sha256sum -c SHA256SUMS`，只在全数成功后继续。用 `mkdir os && tar xzf system.tar.gz -C os && cd os` 解压到可写的空目录。执行 `sha256sum -c components.bundle && sha256sum -c SHA256SUMS`。组件清单中的文件位于客体根分区。
3. 运行 `./start`，维持默认窗口，等待锁屏，回车解锁，按四次 Tab 再回车进入设置。通过 QEMU 菜单 Power Down 关机，等串口出现 `reboot: Power down` 且进程退出。系统根盘使用快照，应用盘 data.raw 在首次运行时创建。每次启动均检查镜像和应用盘，8 GiB 根盘计算摘要需要时间。
4. 无窗口测试用 `VELOX_TEST_QMP=1 ./start --headless`，在仅本人有权限的目录用本地 QMP 客户端连接 control，协商 qmp_capabilities 后用 send-key 输入，最后发送 system_powerdown。不要把控制套接字转发到网络。运行期间禁止另开实例共用盘。
5. 关机后 `e2fsck -fn data.raw`，返回 0 后用 `cp --sparse=always data.raw backup.raw` 保存独立备份并记录摘要。出错时保存原盘和日志，停止写入。回退到旧包须另建目录，核对旧包和对应版本备份，在副本上恢复。不要让旧系统直接写 0.4 数据盘。

## 开发者离线复验

构建环节使用已预热的 macOS ARM64 环境。提前安装 Node 26.15.0、uv、Python 3.13.13。联网准备时在同平台使用随包锁文件执行一次下列 uv sync（去掉 --offline），保留 uv 缓存。pnpm 10.28.2 及其 store 随 SDK 交付。其他平台的原生前端依赖需要自行预热。离线后在新目录执行：

```bash
tar xzf developer.tar.gz
cd developer
shasum -a 256 -c SHA256SUMS
UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
export npm_config_offline=true
(cd sdk && ../out/03m0/web/node_modules/.bin/pnpm install --offline --frozen-lockfile --ignore-scripts --store-dir ../out/03m0/store)
bash motion
for f in out/04m4/media/*.vapp; do
  tools/03-m3/vapp verify "$f" out/04m4/developer.json
done
```

每次运行 motion 生成两套临时 Ed25519 身份，私钥仅在进程内使用，公钥写入 out/04m4/developer.json。1、2 是同签名 React 初版、升级版，3 为另一签名 Vue。初版未声明设备能力，升级版和 Vue 申请 battery.read 与 sensors.accelerometer。不要用测试身份发布应用。模板与编译器沿用 0.3 版本字段，能力以此包的 contracts.ts 和 core.ts 为准。

## 兼容性和许可

| 输入 | 行为与边界 |
| --- | --- |
| 0.3 VAPP 1、Notes | 保留应用身份与原签名，迁移前先备份。旧应用没有新增设备权限 |
| 0.4 React / Vue | 系统原生界面授权，撤销或断开后重新申请。普通 QEMU 缺少物理设备时允许返回 UNAVAILABLE |
| 一加 12 | 单独的前台 Android 公开 API 实验，仅限电池与加速度。未证实厂商 HAL 直接兼容，不支持 APK 运行 |
| 诊断包 | 仅限隔离测试，包含测试输入与诊断接口，禁止作为普通系统使用 |

Velox 源码按 AGPL-3.0 分发，见归档 LICENSE。Debian 组件名称、版本和架构见 packages.txt，许可见客体 /usr/share/doc 下各软件包 copyright 和 /usr/lib/velox/wqy-copyright。Chromium、字体、Rust crates、npm 与 Python 依赖保留各自许可，公开再分发前需审查对应源码与声明。

## v0.4.0-rc.2 契约与离线资料

校验附件后将 contracts.tar.gz 独立解压到空目录。在解压根目录执行 `bash tools/04-m7/check-contracts`。要求 Docker 中已预置 tools/04-m0/builder.id 指定的 Linux ARM64 构建器。脚本禁网并只读挂载契约包，校验协议和生成物，再以 diagnostic 配置编译并运行 HAL 测试。成功末行是 HAL contract PASS。无需另取仓库源码。

evidence.tar.gz 含本版跟踪的源码与文档快照，请单独解压。在根目录打开 docs/releases/v0.4.0-rc.2-check/README.md 查看本次结果。执行 `python3 tools/04-m7/check-links.py` 复查本地相对链接。外部网站及 GitHub 下载链接仍需联网。复验工具的操作顺序和中断恢复见 review.tar.gz 中的 review/REVIEW.md。SDK 内随附的是原版环境说明，复验时以本独立手册为准。
