"""Compare orderly and unclean restarts of one disposable swtpm state directory."""
from pathlib import Path
import re
import subprocess
import sys
import time

from alternate import TRANSPORT, COUNTER, INDEX, ODD, active, stage
from tpm_status import status, Locked
from board_gate import wait_ready, clock_info

mode = sys.argv[1] if len(sys.argv) > 1 else "original"
if mode not in ("original", "control", "drain"):
    raise ValueError("expected control or drain")
del sys.argv[1:]
state_dir = Path("/tmp/chip")
state_dir.mkdir()


def run(command, *args, data=None):
    return subprocess.run([command, "-T", TRANSPORT, *args], input=data, check=True,
                          stdout=subprocess.PIPE, timeout=10).stdout


def start():
    for name in ("/tmp/tpm", "/tmp/tpm.ctrl"):
        path = Path(name)
        if path.is_socket():
            path.unlink()
    chip = subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=/tmp/chip",
                             "--ctrl", "type=unixio,path=/tmp/tpm.ctrl", "--server",
                             "type=unixio,path=/tmp/tpm", "--flags", "not-need-init,startup-clear"])
    for _ in range(100):
        if Path("/tmp/tpm").is_socket() and Path("/tmp/tpm.ctrl").is_socket():
            return chip
        time.sleep(.02)
    raise RuntimeError("simulator unavailable")


def stop(chip, clean):
    if clean:
        run("tpm2_shutdown", "-c")
        chip.terminate()
    else:
        chip.kill()
    code = chip.wait(timeout=5)
    if code != (0 if clean else -9):
        raise RuntimeError("unexpected simulator exit")


def check(label):
    state = status(TRANSPORT)
    if (state.limit, state.interval) != (baseline.limit, baseline.interval):
        raise RuntimeError("DA policy changed")
    info = clock_info(TRANSPORT)
    print(label, state.count, int(state.locked), info["reset_count"], info["restart_count"], flush=True)
    return state


chip = start()
for index in (INDEX, COUNTER, ODD):
    if index == COUNTER:
        run("tpm2_nvdefine", index, "-C", "o", "-s", "8", "-a", "ownerwrite|authread|nt=counter")
        for _ in range(2):
            run("tpm2_nvincrement", index, "-C", "o")
    else:
        run("tpm2_nvdefine", index, "-C", "o", "-s", "32", "-a", "ownerwrite|authread")
        run("tpm2_nvwrite", index, "-C", "o", "-i", "-", data=bytes(32))
    name, = re.findall(r"^  name: (.+)$", run("tpm2_nvreadpublic", index).decode(), re.M)
    sys.argv.append(name)

stage(2)
baseline = status(TRANSPORT)
print("threshold", baseline.limit, "interval", baseline.interval)
if not (1 <= baseline.limit <= 10 and 1 <= baseline.interval <= 1800):
    raise ValueError("unexpected simulator profile")
record = active(2).ready(2)
for clean in (True, False):
    for n in range(1, baseline.limit + 1):
        stop(chip, clean)
        chip = start()
        current = check(("clean-" if clean else "cut-") + str(n))
        if current.locked:
            if clean:
                raise ValueError("unexpected lock on clean restart")
            break
        if active(2).ready(2) != record:
            raise ValueError("changed checkpoint")
if not current.locked:
    raise RuntimeError("lockout not reproduced")
try:
    active(2).ready(2)
except Locked:
    print("protected read deferred")
else:
    raise RuntimeError("locked state accepted")
begin = time.monotonic()
wait_ready(TRANSPORT, baseline.interval + 120)
print("observed_wait_s", int(time.monotonic()-begin))
unlocked = check("recovered")
if mode != "original":
    if unlocked.locked or unlocked.count != baseline.limit - 1:
        raise ValueError("unexpected residual count")
    if mode == "drain":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m15"))
        from ready import ready
        try:
            ready(TRANSPORT, 0)
        except Locked:
            print("residual deferred")
        else:
            raise RuntimeError("residual accepted")
        ready(TRANSPORT, 2 * baseline.interval + 120)
        print("total_wait_s", int(time.monotonic()-begin))
        if check("drained").count or active(2).ready(2) != record:
            raise ValueError("drained checkpoint mismatch")
    else:
        if active(2).ready(2) != record:
            raise ValueError("control checkpoint mismatch")
    stop(chip, False)
    chip = start()
    post = check("extra-cut")
    if mode == "control":
        if not post.locked:
            raise RuntimeError("control did not relock")
        stop(chip, True)
        print("control relocked")
        sys.exit(0)
    if post.locked or post.count != 1:
        raise ValueError("unexpected post-cut state")
if active(2).ready(2) != record:
    raise ValueError("generation mismatch")
stop(chip, True)
chip = start()
check("clean-final")
if active(2).ready(2) != record:
    raise ValueError("generation mismatch on restart")
stop(chip, True)
print("generation 2 NV, data and slot state verified")
