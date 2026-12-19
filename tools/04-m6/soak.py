"""Diagnostic guest. Real system bus, real services and nine distinct kernel UIDs."""

import time
import subprocess
import sys
from pathlib import Path

now = time.monotonic
sleep = time.sleep
clients = {}
seq = 0
frames = 0
duration = int(sys.argv[1])


def event(*args):
    print("V46", round(now(), 3), *args, flush=True)


def open_client(i):
    p = subprocess.Popen(
        ["/usr/bin/velox-devices", "soak"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        user=60000 + i,
        group=60000 + i,
        extra_groups=[],
    )
    line = p.stdout.readline().split()
    assert line[0:2] == ["open", str(i)], line
    clients[i] = p
    event("identity", i, p.pid, *line[2:])
    return int(line[2]), int(line[4])


def close(i, kill=False):
    p = clients.pop(i)
    if kill:
        p.kill()
    p.stdin.close()
    assert p.wait(timeout=6) == (-9 if kill else 0)
    p.stdout.close()


def send(i, cmd):
    p = clients[i]
    p.stdin.write(cmd + "\n")
    p.stdin.flush()


def receive(i, cmd):
    global frames
    line = clients[i].stdout.readline().split()
    assert len(line) == 6 and line[0] == cmd, line
    frames += int(line[-1])
    return list(map(int, line[1:]))


def ask(i, cmd):
    send(i, cmd)
    return receive(i, cmd)


ids = range(21, 29)


def all_clients(cmd):
    global seq
    for i in ids:
        send(i, cmd)
    answers = [receive(i, cmd) for i in ids]
    if cmd == "add":
        seq += 1
        tokens = [n for row in answers for n in row[2:4]]
        assert len(set(tokens)) == 16
        event("grant", seq, "generation", answers[0][1], "ids", *tokens)
        ask(22, str(tokens[0]))


def sample(label):
    samples = []
    for _ in range(5):
        data = []
        for unit in ["velox-device@battery", "velox-device@sensor", "velox-bus"]:
            pid = subprocess.check_output(
                ["systemctl", "show", "-p", "MainPID", "--value", unit], text=True
            ).strip()
            d = Path("/proc") / pid
            kb = next(
                int(x.split()[1])
                for x in (d / "smaps_rollup").read_text().splitlines()
                if x.startswith("Pss:")
            )
            data.extend((kb, len(list((d / "fd").iterdir()))))
        samples.append(data)
        event(label, *data)
        sleep(1)
    return [sorted(col)[2] for col in zip(*samples)]


def empty():
    _, leases = open_client(29)
    assert leases == 0, leases
    close(29)
    sleep(1)


def start():
    epochs = {open_client(i)[0] for i in ids}
    assert len(epochs) == 1
    return epochs.pop()


def main():
    sleep(6)
    empty()
    base = sample("before")
    epoch = start()
    ask(21, "version")
    ask(21, "add")
    ask(21, "limit")
    ask(21, "drop")
    all_clients("add")
    open_client(29)
    ask(29, "limit")
    close(29)
    event("limits PASS app=3 global=17 version=99 foreign=denied")
    begin = now()
    stalls = deaths = cycles = reconnects = 0
    while now() - begin < duration:
        sleep(1)
        all_clients("drain")
        t = now() - begin
        if stalls < 20 and t >= 20 + stalls * 330:
            start_time = now()
            flag = Path("/run/stall-sensor")
            flag.touch()
            sleep(1)
            flag.unlink()
            while now() - start_time < 10:
                try:
                    new = int(Path("/run/velox-sensor/marker").read_text())
                    if new != epoch:
                        break
                except (OSError, ValueError):
                    pass
                sleep(0.1)
            else:
                raise TimeoutError("watchdog")
            registered = now() - start_time
            sleep(0.7)
            all_clients("old")
            for i in ids:
                close(i)
            epoch = start()
            assert epoch == new
            all_clients("add")
            stalls += 1
            event(
                "watchdog",
                stalls,
                epoch,
                round(registered, 3),
                round(now() - start_time, 3),
            )
            assert now() - start_time <= 15
        elif deaths < 20 and t >= 10 + deaths * 320:
            i = 21 + deaths % 8
            close(i, True)
            sleep(0.3)
            assert open_client(i) == (epoch, 7)
            ask(i, "add")
            deaths += 1
            event("death", deaths, i)
        elif reconnects < 20 and t >= 40 + reconnects * 320:
            flag = Path("/run/missing-sensor")
            flag.touch()
            sleep(0.8)
            all_clients("gone")
            flag.unlink()
            sleep(0.8)
            all_clients("add")
            reconnects += 1
            event("reconnect", reconnects)
        elif cycles < 80 and t >= 5 + cycles * 88:
            all_clients("drop")
            all_clients("add")
            cycles += 1
            event("cycle", cycles, frames)
    elapsed = now() - begin
    all_clients("drop")
    for i in ids:
        close(i)
    sleep(2)
    empty()
    event("drained", round(elapsed, 3), stalls, deaths, cycles, reconnects, frames)
    sleep(60)
    end = sample("after")
    empty()
    assert base[1::2] == end[1::2], (base, end)
    assert max(sum(base[::2]), sum(end[::2])) <= 48 * 1024
    assert sum(end[::2]) - sum(base[::2]) <= 8192
    if duration >= 7200:
        assert (stalls, deaths, cycles, reconnects) == (20, 20, 80, 20)
    event("PASS", duration, *base, *end)


try:
    main()
except Exception:
    event("FAIL")
    raise
