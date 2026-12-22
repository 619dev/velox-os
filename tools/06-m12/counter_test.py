"""Fresh simulator only. Test a counter lag and rollback of the ordinary NV record."""
import hashlib
import subprocess
import sys

from hardware import pin, GuardedVault
from nv_guard import INDEX

tcti = "swtpm:path=/tmp/tpm"
profile = dict(nv_name=sys.argv[1], counter_name=sys.argv[2], generation=2)
store = GuardedVault("/tmp/media", "/tmp/trust", lambda: pin(profile, tcti))


def reject():
    try:
        store.ready(2)
    except ValueError as exc:
        if str(exc) == "stale or changing generation":
            return
        raise
    raise RuntimeError("unexpected acceptance")


if sys.argv[3] == "lag":
    reject()
    print("M612 counter lag denied")
elif sys.argv[3] == "reopen":
    store.ready(2)
    print("M612 dual NV readback after abrupt restart")
else:
    store.ready(2)
    current = pin(profile, tcti)
    old = store.head.parent / "generation-one"
    old_pin = hashlib.sha256(old.read_bytes()).digest()
    saved = store.head.read_bytes()
    store.head.write_bytes(old.read_bytes())
    subprocess.run(["tpm2_nvwrite", "-T", tcti, INDEX, "-C", "o", "-i", "-"], input=old_pin, check=True)
    profile["generation"] = 1
    try:
        pin(profile, tcti)
    except ValueError as exc:
        if str(exc) != "stale or changing generation":
            raise
    else:
        raise RuntimeError("counter rollback")
    print("M612 matching old head and NV digest rejected by counter")
    store.head.write_bytes(saved)
    subprocess.run(["tpm2_nvwrite", "-T", tcti, INDEX, "-C", "o", "-i", "-"], input=current, check=True)
