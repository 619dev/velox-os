"""Run only inside the ephemeral software TPM container."""
import hashlib
from pathlib import Path
import subprocess
import sys

from nv_guard import GuardedVault, INDEX, read_nv
from migrate import checksum
from selector import Selector, State

transport = "swtpm:path=/tmp/tpm"
name = sys.argv[1]
media = Path("/tmp/media")



def open_store():
    return GuardedVault(media, "/tmp/trust", lambda: read_nv(name, transport))


def publish():
    subprocess.run(["tpm2_nvwrite", "-T", transport, INDEX, "-C", "o", "-i", "-"],
                   input=hashlib.sha256(v.head.read_bytes()).digest(), check=True)


def reject(operation):
    try:
        operation()
    except ValueError as error:
        if str(error) == "uncommitted or stale head":
            return
        raise
    raise AssertionError("accepted stale head")


if sys.argv[2:] == ["reopen"]:
    open_store().ready(1)
    print("swtpm restart retained NV and verified recovered data in a new process")
    raise SystemExit

media.mkdir()
v = open_store()
v.provision()
publish()
v.base.write_bytes(bytes(65536))
v.live.write_bytes(b"x" * 65536)
root = media / "B.raw"
root.write_bytes(b"test root")
hashes = {"B": checksum(root)}
Selector(media, hashes).save(State("B"))
v.seal(1, hashes, None, {})
publish()
v.live.write_bytes(bytes(4096))
v.authorize(1)
reject(lambda: open_store().recover(1))
if v.live.stat().st_size != 4096:
    raise AssertionError("unexpected restore")
publish()
old = v.head.read_bytes()
open_store().recover(1)
reject(lambda: open_store().ready(1))
publish()
open_store().ready(1)
current = v.head.read_bytes()
for bad in (old, current + b" "):
    v.head.write_bytes(bad)
    reject(lambda: open_store().recover(1))
v.head.write_bytes(current)
open_store().ready(1)
print("swtpm NV verified restore and readback, denied two unpublished transitions, replay and changed head")
