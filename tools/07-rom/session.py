# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the binaries and loader extracted from system.img inside the ARM64 builder."""
import os
import socket
import subprocess


def test():
    os.mkdir("/vx/run/velox")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.bind("/vx/run/notify")
        notify.settimeout(5)
        tools = "/usr/lib/velox/"
        with subprocess.Popen(["chroot", "/vx", tools + "velox-sessiond"],
                              env={"NOTIFY_SOCKET": "/run/notify", "PATH": "/usr/sbin:/usr/bin"}) as daemon:
            try:
                if not notify.recv(256).startswith(b"READY=1\n"):
                    raise ValueError("missing readiness signal")
                result = subprocess.check_output(["chroot", "/vx", tools + "veloxctl",
                                                  "status"], timeout=5)
                if result != b"OK state=locked generation=0 pid=0 retry=false\n":
                    raise ValueError("unexpected initial session")
                if notify.recv(256) != b"WATCHDOG=1":
                    raise ValueError("missing heartbeat")
                print("session readiness, locked state and watchdog verified")
            finally:
                daemon.kill()


if __name__ == "__main__":
    test()
