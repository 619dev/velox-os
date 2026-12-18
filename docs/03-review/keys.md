# 测试签名身份与密钥管理评审

适用于 v0.3.0-rc.2，签名实现沿用 9b1c2f4。以下为本项目拟执行的操作规程。生命周期设计参考 [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)，生成命令参考 [OpenSSL genpkey](https://docs.openssl.org/3.5/man1/openssl-genpkey/)。验包行为以候选 tools/03-m3/vapp.py 和 verifier/src/main.rs 为准。

## 身份边界

- 测试身份由批次、开发者代号、用途 vapp、两个精确 appId、原始公钥指纹和有效窗口组成。K1 用于同批次 React 新装、更新和 Vue，K2 仅用于换钥演练。不得共享私钥、使用通配符或借用样包身份。身份与真实姓名的映射由交接方另行保管。
- D 提出申请，A 经第二渠道核对完整指纹，批准开始和截止 UTC，登记策略摘要。仅对本批次离线副本生效，结束或到期以先到者为准。时间限制由人员执行，现有策略没有自动过期机制。未批准不得登记。
- 原系统两份策略 /etc/release.json 和 /etc/developer.json 均应为 keys 空数组、installed 空对象。S 在未修改副本用 debugfs 只读核对，并与开发副本比较。只改变开发策略。开发模式关闭时测试包不得以发布身份安装。应用权限撤回与签名身份撤销分别验证。
- 生产发布身份不在本批次生成、导入或启用。后续生产方案应使用独立发布信任域、受控硬件签名、双人审批、审计和经演练的恢复机制。现有 CLI 读取无口令 PEM，不能据此宣称已接入硬件签名或具备生产密钥托管能力。

## 生成、使用与销毁

D 在专用断网签名账户中进入已核验的 developer 目录。先挂载受保护、加密、排除同步与自动备份的临时卷。下例 PRIVATE_DIR 指向该卷内新建的空目录，EXCHANGE 指向独立公开交换目录。两者由操作员预先设置为绝对路径。确认不录屏、不开 shell 跟踪。生成前核对 OpenSSL 版本及 CLI 摘要。

```bash
set -eu
umask 077
: "${PRIVATE_DIR:?}" "${EXCHANGE:?}"
test -d "$PRIVATE_DIR" && test -d "$EXCHANGE"
mkdir "$PRIVATE_DIR/K1" "$EXCHANGE/K1"
chmod 700 "$PRIVATE_DIR/K1"
v=tools/03-m3/vapp
key="$PRIVATE_DIR/K1/signing.pem"
pub="$EXCHANGE/K1/public.bin"
openssl genpkey -algorithm ED25519 -out "$key"
chmod 600 "$key"
openssl pkey -in "$key" -check -noout
"$v" public "$pub" < "$key"
test "$(wc -c < "$pub")" -eq 32
shasum -a 256 "$pub"
"$v" trust "$pub" org.example.review "$EXCHANGE/K1/review.json"
"$v" trust "$pub" org.example.reviewvue "$EXCHANGE/K1/vue.json"
```

signerId 是 32 字节原始公钥的 SHA-256 小写十六进制值。策略 public 是原始公钥的十六进制编码。禁止对 PEM 文本取摘要充当 signerId。A 比对转移前后公钥、策略、清单中的绑定和登记表。密钥只由 D 读取，禁止通过聊天、环境变量值、命令行参数、构建缓存或容器挂载传递私钥内容。

签名时只接收待审清单和独立构建记录。D 与 A 核对 appId、版本、入口、权限、资源逐项摘要、signerId 及审批单。check 只做结构检查。每次使用新的签名输出路径，记录 UTC、审批代号、输入输出摘要及 verify 结果。

```bash
: "${MANIFEST:?}" "${SIGNATURE:?}"
"$v" check "$MANIFEST"
shasum -a 256 "$MANIFEST"
# 完成人工比对后再单独执行以下命令
"$v" sign "$MANIFEST" "$SIGNATURE" < "$key"
shasum -a 256 "$SIGNATURE"
```

使用后卸载加密卷。临时身份不做私钥备份，丢失即撤销并重建测试环境。批次结束先撤销信任、核查所有副本，再按临时卷方案销毁解密材料并注销访问。D 与 A 登记时间、范围、例外和见证。删除文件不能证明 SSD 上的副本已清除。不能确认销毁时按泄露处置。只归档公钥、策略变更、审批与审计摘要。

## 轮换与撤销演练

1. **建立基线。** 关机备份已装 K1 React v1 的测试盘并校验。每个分支从相同基线副本开始，原始盘保持只读。另备 K1 的合法 v2。对照更新应成功。验证器的 trust 输出默认 installed 为空，测试冲突时必须在宿主策略副本里填入真实先前状态。来宾通过实际安装建立状态。
2. **计划轮换。** 到期、人员变动或申请范围改变时暂停签名。重复生成步骤，将 K1 目录换为 K2，独立审批并核对新旧指纹不同。使用 K2 重新 index、签名和打包同 ID 的 v2。在只信 K1 的副本先验证拒绝。另备同时信任两个不同公钥且范围正确的策略副本，验证 K2 无法覆盖 K1 已装应用。再次打开 K1 v1 核对原状态。
3. **切换。** 当前没有签名继承协议。仅在全新测试副本、新数据盘和 K2 专属策略下新装 K2 包。禁止改写旧盘 signerId、清空旧盘版本记录或借卸载绕过更新检查。保留原盘离线，任何真实数据迁移另行设计。新装成功不能记为原地升级成功。
4. **撤销。** 对 K1 策略副本设置 revoked 为 true，记录前后摘要与原因。关机后按手册的 debugfs 写入、回读、e2fsck 和副本校验步骤更新每个登记副本，重启后分别验证空盘新装和已装盘更新被拒。隔离未确认策略更新的离线副本。不得仅凭安装拒绝推断已安装应用立即停用、在线广播撤销或防策略回滚。逐项记录存量应用能否继续启动，风险未受控时保持副本断网停机。
5. **疑似泄露或丢失。** 发现人立即停签、隔离签名机、通知 A 和 S，记录最后可信时间、指纹、受影响包与副本范围。冻结分发并保全脱敏审计，逐盘执行撤销，核查可疑时间段的签名与安装，重新从可信源构建。不得重新启用旧钥或回滚到含旧信任的备份。S 核对所有接收方回执、旧钥拒绝和新钥正向测试后方可关闭事件。无法定位的副本列为未解决风险。

### 负例与预期

从 trust 生成的独立策略副本修改，保留原件。示例状态中的占位符须替换为实际 64 位十六进制指纹。每项只改变指定因素，使用独立报告文件执行 `"$v" --report "$REPORT" verify "$PACKAGE" "$POLICY"`。拒绝应为非零退出并核对错误码，文件缺失或解析失败不能算通过。来宾记录实际 UI 与服务结果，不要求界面显示内部错误码。

```json
{"installed":{"org.example.review":{"signerId":"<K1指纹>","versionCode":1}}}
```

上例只展示 installed 字段，保留策略原有 keys。

| 条件 | 输入 | 预期 |
| --- | --- | --- |
| 空信任、范围不含目标或 K1 已撤销 | K1 合法包 | 分别为 UNTRUSTED_SIGNER |
| 仅信 K1 | K2 同 ID v2 | UNTRUSTED_SIGNER |
| 两把钥均受信，已装 K1 v1 | K2 同 ID v2 | SIGNER_MISMATCH |
| 已装 K1 v2 | K1 v1 和 v2 | 均为 VERSION_CONFLICT |
| K1 未撤销且已装 K1 v1 | K1 v2 | 成功 |
| 新盘仅信 K2 | K2 v2 | 成功 |

S 另检查原包内无实际签名私钥、测试信任根注入、模拟相机、诊断控制服务和调试监听。区分 SDK 公开负例、测试公钥和系统信任根。核对启动参数、服务单元、运行时监听和已装策略，不能仅按文件名扫描。输出证据索引、限制、阻断项与明确签署结论。
