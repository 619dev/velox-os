"""One-shot lab relay. Persist aggregate observations only."""

import fcntl
import json
import math
import os
import re
import secrets
import socket
import statistics
import subprocess
import sys
import time
from pathlib import Path

adb = (
    Path(os.getenv("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
    / "platform-tools/adb"
)
package = "org.velox.motionlab"
endpoint = "tcp:26425"
clock = time.monotonic


def usb(*args):
    return subprocess.check_output(
        [adb, "-d", *args], timeout=8, text=True, stderr=subprocess.PIPE
    ).strip()


def action(op):
    (root / "control").write_text(op)


def report(**kwargs):
    line = json.dumps(kwargs, ensure_ascii=False)
    print(line, flush=True)
    with (root / "summary.jsonl").open("a") as f:
        f.write(line + "\n")


faces = {
    "+Z": "屏幕朝上",
    "-Z": "屏幕朝下",
    "+X": "左边朝下",
    "-X": "右边朝下",
    "+Y": "底边朝下",
    "-Y": "顶边朝下",
}


class Orient:
    def __init__(self):
        self.done = {}
        self.key = None
        self.start = 0
        self.buf = []

    def update(self, t, xyz):
        i = max(range(3), key=lambda k: abs(xyz[k]))
        key = ("+" if xyz[i] > 0 else "-") + "XYZ"[i]
        if abs(xyz[i]) < 8.5 or any(abs(xyz[k]) > 2 for k in range(3) if k != i):
            key = None
        if key != self.key:
            self.key = key
            self.start = t
            self.buf = []
        if key and key not in self.done:
            self.buf.append(math.sqrt(sum(v * v for v in xyz)))
            if t - self.start >= 10:
                m = round(statistics.median(self.buf), 3)
                if 8.8 <= m <= 10.8 and statistics.pstdev(self.buf) < 0.45:
                    self.done[key] = [round(t - self.start, 3), len(self.buf), m]
                    report(face=key, stats=self.done[key])
                self.buf = []
                self.start = t

    def guide(self):
        left = [k for k in faces if k not in self.done]
        if not left:
            return "六面完成，平放等待本轮结束"
        return "每面静置 12 秒，缓慢转动|待测 " + "、".join(faces[k] for k in left)


def trial(index, kind, begin=None):
    if begin is None:
        begin = clock()
    assert usb("shell", "getprop", "ro.product.model") == "PJD110"
    key = (root / "keys").read_text().splitlines()[index]
    # Never reuse a pairing slot after a host-side interruption.
    (root / f"used-{index}").touch(exist_ok=False)
    password = secrets.token_hex(32)
    with (
        socket.socket() as server,
        socket.create_connection(("127.0.0.1", 6425), 3) as guest,
    ):
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(20)
        usb("reverse", "--no-rebind", endpoint, "tcp:" + str(server.getsockname()[1]))
        try:
            proc = subprocess.Popen(
                [
                    adb,
                    "-d",
                    "shell",
                    "am",
                    "start",
                    "-n",
                    package + "/.Collector",
                    "--es",
                    "key",
                    password,
                ],
                stdout=subprocess.DEVNULL,
            )
            client, _ = server.accept()
            with client, client.makefile("rb") as src, log.open("rb") as serial:
                client.settimeout(2)
                assert secrets.compare_digest(
                    src.readline(80).strip(), password.encode()
                )
                serial.seek(0, 2)
                guest.sendall(("PAIR " + key + "\n").encode())
                try:
                    observe(index, kind, src, client, guest, serial, begin)
                finally:
                    guest.sendall(b"STOP\n")
            proc.wait(5)
        finally:
            try:
                usb("reverse", "--remove", endpoint)
            except subprocess.SubprocessError:
                pass


def observe(index, kind, src, client, guest, serial, begin):
    start = clock()
    orient = Orient()
    table = {}
    battery = {}
    asked = live = False
    previous = last = gap = 0
    arrival = clock()
    first = None
    last_status = -1
    data = b""
    sent = 0
    while clock() - start < 850:
        try:
            row = src.readline(192)
        except (TimeoutError, ConnectionResetError):
            if not live:
                raise RuntimeError("incomplete")
            if kind not in ("usb", "lock"):
                raise
            break
        if not row:
            break
        if kind == "usb" and live and len(row) < 192 and not row.endswith(b"\n"):
            report(session=index, incomplete_frame=True)
            break
        fields = row.split()
        assert len(fields) == 9 and row.endswith(b"\n")
        seq, ts = map(int, fields[:2])
        t = ts / 1e9
        assert seq == sent + 1 and t > previous
        arrival = clock()
        sent = seq
        if previous:
            gap = max(gap, t - previous)
        previous = t
        table[seq] = (t, int(fields[8]), int(fields[6]))
        guest.sendall(b" ".join(fields[:8]) + b"\n")
        data += serial.read()
        lines = data.split(b"\n")
        data = lines.pop()
        for line in lines:
            if b"V5 native prompt device.request" in line:
                report(session=index, request_s=round(clock() - begin, 3))
            if b"N6 test HAL React Live " in line:
                g, a, b, c, m, n, r, p, on = map(
                    int, line.split(b"React Live ")[1].split()
                )
                if first is None:
                    report(
                        session=index,
                        kind=kind,
                        live_seconds=round(clock() - start, 3),
                        generation=g,
                    )
                    first = a
                assert first == a and b <= sent
                live = True
                last = b
                if n not in battery:
                    battery[n] = [r, p, table[r or a][1], on, table[r or a][2]]
            elif b"N6 test HAL React " in line and live:
                report(session=index, status=line.split(b"React ")[1].strip().decode())
                if kind == "revoke" and b"Revoked" in line:
                    return
                if kind != "revoke":
                    raise RuntimeError("lost grant")
        if not asked and not live and clock() - start > 0.6:
            action("allow")
            asked = True
        if not live and clock() - start > 30:
            raise RuntimeError("no display")
        if live and kind == "round":
            orient.update(t, tuple(map(float, fields[2:5])))
        elapsed = t - table[first][0] if live else 0
        if int(elapsed) != last_status:
            last_status = int(elapsed)
            msg = "等待授权，请保持连接"
            if live:
                msg = {
                    "round": f"第 {sys.argv[-1]} 轮 · {int(elapsed)} / 600 秒|"
                    + orient.guide(),
                    "usb": "请拔线，等 6 秒后重新插入",
                    "lock": "请锁屏，等 6 秒后解锁",
                }.get(kind, "自动检测中，请保持连接")
            try:
                client.sendall((msg + "\n").encode())
            except OSError:
                if kind not in ("usb", "lock"):
                    raise
                break
            if live and last_status % 60 == 0:
                report(elapsed=last_status, source=seq, app=last)
        if live and kind == "revoke" and elapsed > 3 and asked:
            action("revoke")
            asked = False
            started_revoke = clock()
        if live and kind == "revoke" and not asked and clock() - started_revoke > 16:
            raise RuntimeError("revoke timeout")
        if live and kind == "exit" and elapsed > 3:
            usb("shell", "am", "force-stop", package)
            break
        if live and kind == "probe" and elapsed > 20:
            break
        if (
            live
            and kind == "round"
            and table[last][0] - table[first][0] >= 600
            and len(orient.done) == 6
        ):
            duration = table[last][0] - table[first][0]
            expected = last - first + 1
            report(
                session=index,
                duration=round(duration, 4),
                hz=round((expected - 1) / duration, 4),
                first=first,
                last=last,
                sent=expected,
                delivered=c,
                loss=expected - c,
                app_gap_ms=m,
                source_gap_ms=round(gap * 1000),
                battery=battery,
                faces=orient.done,
            )
            assert (
                c >= expected * 0.99
                and len(battery) >= 10
                and all(abs(v - w) <= 1 for _, v, w, _, _ in battery.values())
            )
            return
    report(
        session=index,
        kind=kind,
        source=sent,
        app=last,
        tail_s=round(clock() - arrival, 3),
    )
    if kind in ("round", "revoke") or not live:
        raise RuntimeError("incomplete")


def device_state():
    try:
        if usb("get-state") != "device":
            return "absent"
        state = usb("shell", "dumpsys window policy | grep -E '^ *showing='")
        power = usb("shell", "dumpsys power | grep '^ *mWakefulness='")
        if "showing=true" in state or "Asleep" in power or "Dozing" in power:
            return "locked"
        if state == "showing=false" and "Awake" in power:
            return "ready"
        return "unknown"
    except subprocess.SubprocessError:
        return "absent"


def until(expected, seconds):
    end = clock() + seconds
    while clock() < end:
        if device_state() == expected:
            return
        time.sleep(0.35)
    raise RuntimeError("expected " + expected)


def ready(kind):
    until("ready", 120)
    begin = clock()
    if kind == "usb":
        # USB negotiation can present a system panel and pause the Activity.
        time.sleep(4)
        until("ready", 20)
    return begin


def faults(index, kind, count):
    if count < 0:
        raise ValueError("negative count")
    progress = root / f"progress-{kind}-{index}-{count}"
    completed = int(progress.read_text()) if progress.exists() else 0
    if not 0 <= completed <= count + 1:
        raise ValueError("invalid progress")
    if completed > count:
        print("already completed", kind)
        return
    # Each disconnect and the final readback have independent retry budgets.
    for step in range(completed, count + 1):
        phase = "probe" if step == count else kind
        for attempt in range(6):
            while (root / f"used-{index}").exists():
                index += 1
            if index >= 100:
                raise RuntimeError("pairing slots exhausted")
            begin = ready(kind)
            offset = log.stat().st_size
            try:
                trial(index, phase, begin)
                break
            except RuntimeError as exc:
                if kind != "usb" or str(exc) != "incomplete":
                    raise
                report(session=index, interrupted_before_display=True)
                if attempt == 5:
                    raise RuntimeError(f"resume {kind} at step {step + 1}") from exc
                time.sleep(3)
        if phase == "probe":
            save_progress(progress, step + 1)
            return
        if kind in ("lock", "usb"):
            until("locked" if kind == "lock" else "absent", 4)
            report(session=index, observed=kind)
        time.sleep(3)
        with log.open("rb") as f:
            f.seek(offset)
            evidence = f.read()
        for k in ("battery", "sensor"):
            assert re.search(
                rb"V43 service=" + k.encode() + rb" generation=\d+ source=None",
                evidence,
            )
        assert b"V5 sensors.drain EXPIRED" in evidence
        save_progress(progress, step + 1)


def save_progress(path, completed):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(str(completed))
    tmp.replace(path)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    root = Path("out/04m5") / sys.argv[1]
    log = root / "1/serial.log"
    mode = sys.argv[2]
    with (root / "relay.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        index = int(sys.argv[3])
        if not 1 <= index < 100:
            raise ValueError("pairing index out of range")
        if mode in ("exit", "revoke", "usb", "lock"):
            faults(index, mode, int(sys.argv[4]))
        elif mode in ("probe", "round"):
            trial(index, mode)
        else:
            raise ValueError("unknown test")
