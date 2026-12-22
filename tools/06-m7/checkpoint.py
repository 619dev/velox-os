
# Appended to the guest's M5 reader before the candidate is signed.
from hashlib import sha256 as marker_digest

pins = [arg.split("=", 1)[1] for arg in Path("/proc/cmdline").read_text().split()
        if arg.startswith("velox.checkpoint=")]
marker = root / "checkpoint.bin"
if pins:
    assert pins == [marker_digest(marker.read_bytes()).hexdigest()]
    print("M67 checkpoint verified")
else:
    assert not marker.exists()
    print("M67 pre-checkpoint")
