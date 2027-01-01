# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the SDK return command only on an ephemeral local TCP listener."""
import socket
import subprocess

from device import require
from fastboot_loopback import CLIENT, exact, frame, reply
from rehearse import record


def respond(peer, accepted):
    require(exact(peer, 4) == b"FB01", "unexpected handshake")
    peer.sendall(b"FB01")
    questions = {b"getvar:slot-count": b"2", b"getvar:current-slot": b"a",
                 b"getvar:slot-suffixes": b"_a,_b"}
    seen = []
    for _ in range(6):
        command = frame(peer, 64)
        if command == b"set_active:b":
            reply(peer, b"OKAY" if accepted else b"FAILsimulated rejection")
            require(not peer.recv(1), "unexpected follow-up")
            return seen
        require(command in questions, "unexpected SDK command " + repr(command))
        seen.append(command.decode("ascii"))
        reply(peer, b"OKAY"+questions[command])
    raise ValueError("missing return request")


def exercise(accepted):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(8)
        selector = "tcp:127.0.0.1:" + str(server.getsockname()[1])
        with subprocess.Popen([CLIENT, "-s", selector, "set_active", "b"],
                              env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(8)
                    questions = respond(peer, accepted)
                status = proc.wait(timeout=8)
                require(status == 0 if accepted else status > 0, "unexpected client status")
                return questions
            finally:
                if proc.poll() is None:
                    proc.kill()


def check():
    version = subprocess.check_output([CLIENT, "--version"], timeout=5, text=True).splitlines()[0]
    require(version == record("fastboot-loopback")["client"], "unexpected SDK")
    queries = exercise(True)
    require(exercise(False) == queries, "different queries")
    return dict(client=version, queries=queries, command="set_active:b",
                explicit_rejection_detected=True, automatic_readback=False)
