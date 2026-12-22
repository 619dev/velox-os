"""Exercise alternating NV records solely against the ephemeral simulator."""
import hashlib
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "06-m12"))
from hardware import GuardedVault, pin, COUNTER
from nv_guard import INDEX, read_nv
from selector import Selector, State
from migrate import checksum

TRANSPORT = "swtpm:path=/tmp/tpm"
ODD = "0x1500022"


def active(n):
    profile = dict(nv_name=sys.argv[1], counter_name=sys.argv[2],
                   odd_nv_name=sys.argv[3], generation=n)
    base = Path(f"/tmp/g{n}")
    return GuardedVault(base / "media", base / "trust", lambda: pin(profile, TRANSPORT))


def write(command, index, data=None):
    args = [command, "-T", TRANSPORT, index, "-C", "o"]
    if data is not None:
        args += ["-i", "-"]
    subprocess.run(args, input=data, check=True, timeout=10)


def stage(n):
    # Each generation has its own media snapshot. Only the final consumed head
    # is published here, after validating the recovery data.
    from vault import Vault
    base = Path(f"/tmp/g{n}")
    media = base / "media"
    media.mkdir(parents=True)
    v = Vault(media, base / "trust")
    v.provision()
    v.base.write_bytes(bytes(65536))
    root = media / "B.raw"
    root.write_bytes(b"fixture")
    hashes = {"B": checksum(root)}
    Selector(media, hashes).save(State("B"))
    for i in range(1, n+1):
        v.live.write_bytes(bytes([i]) * 65536)
        v.seal(i, hashes, None, {})
    v.live.write_bytes(bytes(4096))
    v.authorize(n)
    v.recover(n)
    v.ready(n)
    digest = hashlib.sha256(v.head.read_bytes()).digest()
    index = ODD if n % 2 else INDEX
    write("tpm2_nvwrite", index, digest)
    if read_nv(sys.argv[3 if n % 2 else 1], TRANSPORT, index=index) != digest:
        raise ValueError("staging readback")


def denied(n):
    try:
        active(n).ready(n)
    except ValueError as exc:
        if str(exc) == "stale or changing generation":
            return
        raise
    raise RuntimeError("unexpected generation admitted")


if __name__ == "__main__":
    phase = sys.argv[4]
    if phase == "prepare":
        stage(2)
        active(2).ready(2)
        stage(3)
        denied(3)
        print("M613 staged odd, uncommitted generation 3 denied")
    elif phase == "commit":
        active(2).ready(2)
        denied(3)
        write("tpm2_nvincrement", COUNTER)
        print("M613 restart retained generation 2, advanced counter")
    elif phase == "reuse":
        active(3).ready(3)
        denied(2)
        stage(4)
        active(3).ready(3)
        denied(4)
        write("tpm2_nvincrement", COUNTER)
        print("M613 restart selected generation 3, reused even index")
    elif phase == "verify":
        active(4).ready(4)
        denied(3)
        print("M613 restart selected generation 4, stale generation 3 denied")
    else:
        raise ValueError("phase")
