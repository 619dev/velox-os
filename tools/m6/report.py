"""Validate the recorded release evidence before emitting a freeze manifest."""
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess

out = Path("out/m6")
a, b = out / "A", out / "B"
archive = "velox-0.1-arm64.tar.gz"


def require(ok, subject):
    if not ok:
        raise ValueError(subject)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(1048576):
            h.update(block)
    return h.hexdigest()


def hashes(file):
    return {name: sha for sha, name in
            (line.split("  ", 1) for line in file.read_text().splitlines())}


def text(file):
    return file.read_text(errors="replace")


def check_run(build, group, name, case):
    directory = build / group
    require(text(directory / "archive.sha256") == text(build / "archive.sha256"), group)
    for filename, expected in hashes(directory / "harness.sha256").items():
        require(digest(Path(filename)) == expected, filename)
    run = directory / name
    host = text(run / "host.log")
    serial = text(run / "serial.log")
    if group == "recovery":
        require(f"VELOX-M5 PASS {case}" in host and "VELOX-M5 guest-pass" in serial, run)
        expected = 3 if case == "shell" else 2
        require(host.count("keys=12 app_events=0") == expected, run)
        require(serial.count("M5 app input") == expected, run)
        require("reboot: Power down" in serial and "VELOX-M5 FAIL" not in serial, run)
        if case == "shell":
            for token in ("M5 ui stalled", "M5 inject=crash", "M5 stable",
                          "Start request repeated too quickly"):
                require(token in serial, token)
            return int(re.search(r"M5 limited seconds=(\d+)", serial)[1])
        require("M5 locked display" in serial and "M5 locked session" in serial, run)
        return re.search(r"shield=display-1 observed_ms=(\d+) last_app_ms=(\d+)", host).groups()
    record = json.loads(text(run / "result.json"))
    require(record["mode"] == case and f"PASS {case} " in host, run)
    if case in ("missing", "bad-root"):
        old = hashes(run / "original.sha256")
        new = hashes(run / "tested.sha256")
        require(old == hashes(build / "SHA256SUMS"), run)
        changed = {file for file in old if old[file] != new[file]}
        require(changed == ({"boot"} if case == "bad-root" else {"velox-0.1-arm64.raw"}), run)
        return
    require(record["exit"] == 0 and "restarts=0" in serial and serial.count("restarts=0") == 3, run)
    require(hashes(run / "tested.sha256") == hashes(build / "SHA256SUMS"), run)
    require({e[1] for e in record["events"]} == ({"key"} if case == "keyboard" else {"click"}), run)
    require(len(record["events"]) == 7 and len(list(run.glob("*.png"))) == 8, run)
    require(record["times"]["lock"] < 300 and record["times"]["B5"] < 60, run)
    return record["times"]


subprocess.run(["python3", "tools/m6/compare.py", str(a), str(b)], check=True)
require("PASS initrd contents" in text(out / "audit.log"), "initramfs")
for build in (a, b):
    require(digest(build / archive) == hashes(build / "archive.sha256")[archive], build)
    require(text(build / "build.log").count("test tests::") == 12, build)
for src, expected in hashes(a / "inputs.sha256").items():
    prefix, path = src[1:].split("/", 1)
    location = Path(dict(src=".", tools="tools/m1", platform="platform/qemu-arm64",
                         guest="images/debian")[prefix]) / path
    require(digest(location) == expected, location)

keyboard = check_run(a, "smoke", "keyboard", "keyboard")
pointer = check_run(b, "smoke", "pointer", "pointer")
check_run(a, "client-test", "missing", "missing")
check_run(a, "root-test", "bad-root", "bad-root")
faults = []
for i in range(1, 4):
    seconds = check_run(a, "recovery", f"shell-{i}", "shell")
    shield, last = check_run(a, "recovery", f"display-{i}", "display")
    faults.append(f"| {i} | {seconds} | {last} | {shield} | 0 / 60 |")
# Bash 3 expands {01..10} without zero padding.
names = sorted((d.name for d in (a / "cold").iterdir() if d.is_dir()), key=int)
require(list(map(int,names)) == list(range(1,11)), "ten consecutive rounds required")
rounds = [check_run(a, "cold", names[i-1], "keyboard" if i%2 else "pointer") for i in range(1, 11)]
columns = ["kernel", "root", "protected", "lock", "interactive", "B5", "shutdown"]
rows = []
for i, times in enumerate(rounds, 1):
    rows.append(f"| {i} | {'键盘' if i%2 else '指针'} | " + " | ".join(f"{times[c]:.3f}" for c in columns) + " |")
for title, function in [("中位数", statistics.median), ("最大值", max)]:
    rows.append(f"| {title} | — | " + " | ".join(f"{function(t[c] for t in rounds):.3f}" for c in columns) + " |")

manifest = dict(json.loads(text(a / "build-info.json")), archive=archive, sha256=digest(a / archive),
                size=(a / archive).stat().st_size, rebuildSha256=digest(b / archive),
                builder=text(Path("tools/m6/builder.id")).strip(), sourceTarSha256=digest(a/"source.tar"),
                cargoLockSha256=digest(Path("Cargo.lock")), inputManifest=hashes(a/"inputs.sha256"),
                harness=hashes(a/"cold/harness.sha256"), files=hashes(a/"SHA256SUMS"))
Path("docs/release-0.1.json").write_text(json.dumps(manifest, indent=2, sort_keys=True)+"\n")
Path("docs/m6-verification.md").write_text(f"""# Velox OS 0.1 交付验收

[发布说明](m6.md) · [冻结清单](release-0.1.json) · [用例定义](plan-0.1.md)

交付包 A 的 SHA-256 为 `{manifest['sha256']}`。所有常规客体均经过内外层摘要检查。以下时长来自本次 ARM64 TCG 运行，仅用于复验。

## 01-A · 连续冷启动

同一归档连续 10 轮全部通过 B0～B6。每轮解包到新容器，内核与根盘独立启动。计数器每轮启动两个不同的进程，均从 0 加到 1，关闭后焦点回到启动控件。三项关键服务各轮重启次数均为 0。十轮均完成文件系统卸载和关机，模拟器退出码均为 0。

单位为秒。宿主从执行 boot 前开始单调计时，包含启动器摘要校验。内核、挂载、保护帧和关机取串口标记。锁屏和首次交互分别取首次确认锁屏和解锁后桌面的截图。B5 一列单独从确认锁屏计至第二次关闭后恢复焦点。锁屏和 B5 预算分别为 300 秒和 60 秒。

| 轮次 | 输入 | 内核 | 根挂载 | 保护帧 | 锁屏 | 首次交互 | B5 | 关机 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(rows)}

## 01-B · 故障与恢复

三轮各两个独立客体。分别覆盖应用卡死、强制退出、重开、桌面崩溃、合成器退出、会话重启及桌面限流。每轮在五次保护状态下各发 12 次非解锁输入。旧应用事件增量为零。遮罩时刻从宿主观察到合成器故障注入标记起算，采样间隔内的实际显示状态未知。此处存在旧画面短暂残留风险。

| 轮次 | 确认桌面限流（秒） | 最后采到旧应用（毫秒） | 首次采到遮罩（毫秒） | 旧应用事件增量 / 测试输入 |
| --- | ---: | ---: | ---: | ---: |
{chr(10).join(faults)}

## 01-C、01-D、01-E

- A 包纯键盘与 B 包纯指针分别独立完成两次应用生命周期，B5 用时 {keyboard['B5']:.3f} 秒与 {pointer['B5']:.3f} 秒。F12 只用于结束验收。
- 错误根设备副本仅改启动器，串口显示 /dev/vdz，未进入 B2，由宿主在 65 秒超时后终止。另一副本只从根盘移除 Counter。桌面显示不可用提示，仍能切换主题并正常关机。交付盘摘要未变。
- 两个独立断网构建均通过格式、Clippy 和 12 项 Rust 测试。55 项输入一致。11,616 个常规文件中 3 项摘要不同。initramfs 解包后的 1,691 个常规文件内容以及路径、模式与链接一致。dpkg.log 去除时间后相同。ldconfig 辅助缓存由各自文件系统生成，运行时动态链接配置与库内容一致。ext4 UUID、目录哈希种子和生成时间有差异。归档不具备字节级复现性。
""")
