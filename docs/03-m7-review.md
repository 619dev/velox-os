# Velox OS 0.3 外部复验手册

[实施方案](03-review/README.md) · [密钥生命周期](03-review/keys.md) · [26 项验收清单](03-review/cases.csv) · [结论单](03-review/decision.md)

这是 M7 的开发材料。请由未参与实现的开发者独立执行。保留原始结果，失败时记录第一个失败步骤和错误码。不得把本地自测填写成独立复验。

## 开始前

按 [rc.2 离线交付指南](releases/rc2-offline.md)备料。开发侧使用干净的 macOS ARM64 测试账户、Node.js 26.15.0、uv、CPython 3.13.13 和支持 Ed25519 的 OpenSSL。系统启动侧另备 Linux QEMU 主机。用 SDK 包附带的 pnpm 10.28.2 和离线缓存。Python 的 uv 缓存需提前按 uv.lock 准备，缺少依赖时记录阻塞，禁止跳过校验。另准备临时 Ed25519 开发身份和可丢弃的测试数据盘，勿使用生产凭据。

从独立渠道核对分发摘要。解压 developer.tar.gz，在 developer 目录执行以下步骤，记录开始时间。此包按 macOS ARM64 缓存构建。全程禁用网络。

```bash
shasum -a 256 -c SHA256SUMS
mkdir -p out/03m3
UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
v=tools/03-m3/vapp
for file in examples/public/*.vapp; do "$v" verify "$file" examples/developer.json || exit 1; done
```

## 复验任务

1. 按 [CLI 手册](03-m3.md) 从空目录创建 React 工程，标识用 org.example.review。将首页标题改成独立可辨认的合成文本。离线构建，复核清单后签名和验包。记录首次安装、桌面启动及前台状态。
2. 使用同一身份和标识，将 versionCode 改为 2、versionName 改为 2.0，修改标题后重新构建。输出到新文件。先验证原包仍可用，然后通过 Apps 更新，记录界面变化与旧版本拒绝结果。
3. 另用 org.example.reviewvue 和 --framework vue，从新目录构建并签名。确认两者可独立启动，分别切后台再返回。开发者模式下用 Next app 切换。
4. 使用 examples/public 中的笔记包交叉核对 React 和 Vue 安装体验。导入盘必须只读。诊断与普通盘分开，新建空白持久盘，禁止使用 0.2 用户数据盘。

普通候选盘的发布、开发信任表都为空。独立开发者需要在自己控制的离线开发副本中登记公钥和包名范围。验签策略由 vapp trust 生成。私钥只经标准输入进入签名工具，不能交给评审者或写入分发包。不得改写原始候选盘。

## 交回记录

| 项目 | 由执行者填写 |
| --- | --- |
| 复验者角色、未参与实现声明、日期及环境 | 待填写 |
| 工具包、系统盘、样包 SHA-256 | 待填写 |
| React 新装、更新和 Vue 启动的逐项耗时、结果码 | 待填写 |
| 操作不清晰之处、失败证据、复测版本与结果 | 待填写 |
| 是否需要口头协助 | 待填写 |

如需口头补充，整理为书面步骤，换干净环境重新计时。证据只含合成内容，删除用户标识、设备序列号、凭据和触摸轨迹。

## 独立密钥管理评审

另由安全评审者检查签名密钥生成与授权、隔离保管、清单审阅、签名机输入、发布与开发信任域区分、撤销与密钥丢失、降级与换钥处理、回退及应急演练。确认候选盘没有测试根、模拟设备、故障入口、调试监听或私钥。逐项记录证据摘要、残余风险、阻断项和复核结论。未签署前不能冻结。

## 在 Linux QEMU 主机登记复验身份

另备带 GTK 且支持 virt-9.2 的 QEMU、Python 3、e2fsprogs、util-linux 以及至少 12 GiB 空间。核对系统包外部摘要，解压到空目录。保留原包，以下操作只针对可丢弃副本。复制经复核的 React 开发策略到 review.json，两份应用使用同一测试密钥。将依次签好的 React v1、React v2、Vue v1 放入独立目录 media，文件名依次是 1.vapp、2.vapp、3.vapp。逐包复验签名。示例笔记另开副本使用其专属策略。

```bash
set -eu
sha256sum -c SHA256SUMS
python3 - <<'PY'
import json
p=json.load(open("review.json"))
k,=p["keys"]
assert k["apps"]==["org.example.review"] and not k["revoked"]
k["apps"].append("org.example.reviewvue")
with open("local.json","x") as f:
    json.dump(p,f,separators=(",",":"))
PY
debugfs -w -R 'rm /etc/developer.json' root.raw
debugfs -w -R 'write local.json /etc/developer.json' root.raw
debugfs -R 'cat /etc/developer.json' root.raw | cmp - local.json
e2fsck -fn root.raw
mv SHA256SUMS original.sha256
sha256sum Image initrd.img root.raw >SHA256SUMS
truncate -s 32M import.raw
mkfs.ext4 -q -m0 -d media import.raw
./start
```

回车解锁。进入 Apps，启用开发模式并确认，选择导入包、核对权限和版本再安装。从桌面启动，返回 Apps 后切换到下一个导入包。记录开发副本摘要，禁止将新生成的 SHA256SUMS 用作原包校验依据。使用 Machine 菜单的 Power Down 正常关机，等进程退出后完整备份 data.raw 与 SHA-256。恢复时关停来宾，先备份现盘，校验备份和文件系统后在同版本独立目录用备份副本重新启动。若要回退 0.2，使用原 0.2 启动包和其独立数据盘。
