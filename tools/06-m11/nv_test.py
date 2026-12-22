"""Only the ephemeral software TPM may be written by this test."""
import os
import signal
import subprocess
import sys

from nv_recovery import GuardedVault, read_nv, reconcile, transition
from nv_guard import INDEX

transport = "swtpm:path=/tmp/tpm"


def publish(value):
    subprocess.run(["tpm2_nvwrite", "-T", transport, INDEX, "-C", "o", "-i", "-"],
                   input=value, check=True)


def session():
    return GuardedVault("/tmp/media", "/tmp/trust", lambda: read_nv(sys.argv[1], transport))


def crash(step, expected):
    store = session()
    pid = os.fork()
    if not pid:
        def stop(point):
            if point == step:
                os.kill(os.getpid(), signal.SIGKILL)
        transition(store, lambda: store.recover(2), publish, stop)
        os._exit(1)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != -signal.SIGKILL:
        raise RuntimeError("missed interruption")
    if reconcile(session())["status"] != expected:
        raise RuntimeError("wrong NV selection")
    print("M611", step, expected, flush=True)


store = session()
if sys.argv[2] == "reopen":
    store.ready(2)
    print("M611 generation 2 verified after abrupt simulator restart")
else:
    record = store.ready(1)
    store.live.write_bytes(b"y" * 65536)
    transition(store, lambda: store.seal(2, record["hashes"], None, {}), publish)
    store.live.write_bytes(bytes(4096))
    transition(store, lambda: store.authorize(2), publish)
    crash("saved", "restoring")
    crash("replaced", "restoring")
    crash("published", "consumed")
    store.ready(2)
