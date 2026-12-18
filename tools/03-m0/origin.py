"""One-off lab probe. No TCP listener, SDK or privileged actions."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time


def inspect(url):
    reader = os.fdopen(reply, "rb")
    seq = 0

    def call(method, session=None, **params):
        nonlocal seq
        seq += 1
        msg = dict(id=seq, method=method, params=params)
        if session:
            msg["sessionId"] = session
        os.write(request, json.dumps(msg).encode() + b"\0")
        while True:
            buf = bytearray()
            while (char := reader.read(1)) != b"\0":
                if not char or len(buf) > 1048576:
                    raise ValueError("invalid response")
                buf.extend(char)
            result = json.loads(buf)
            if result.get("id") == seq:
                return result["result"]

    for _ in range(200):
        pages = [
            t
            for t in call("Target.getTargets")["targetInfos"]
            if t["type"] == "page" and t["url"] == url
        ]
        if len(pages) == 1:
            break
        time.sleep(0.25)
    else:
        raise TimeoutError(url)
    session = call(
        "Target.attachToTarget", targetId=pages[0]["targetId"], flatten=True
    )["sessionId"]
    tree = call("Page.getFrameTree", session)["frameTree"]
    frame = tree["frame"]

    def allowed(candidate):
        return (
            candidate.get("id") == frame["id"]
            and "parentId" not in candidate
            and candidate.get("loaderId") == frame["loaderId"]
            and candidate.get("url") == url
            and candidate.get("securityOrigin") == "http://127.0.0.1:18700"
        )

    assert (
        frame["id"]
        and frame["loaderId"]
        and allowed(frame)
        and not tree.get("childFrames")
    )
    for change in [
        dict(parentId="other"),
        dict(loaderId="old"),
        dict(url=url + "x"),
        dict(id="child"),
        dict(securityOrigin="null"),
    ]:
        assert not allowed({**frame, **change})
    Path.home().joinpath("origin-ok").write_text(url)


# Chromium expects input on fd 3 and output on fd 4.
incoming, request = os.pipe()
reply, outgoing = os.pipe()
assert (incoming, request) == (3, 4)
proc = subprocess.Popen(
    [*sys.argv[1:], "--remote-debugging-pipe"],
    pass_fds=(incoming, request, outgoing),
    preexec_fn=lambda: os.dup2(outgoing, 4),
)
os.close(incoming)
os.close(outgoing)
inspect(sys.argv[-1].removeprefix("--app="))
sys.exit(proc.wait())
