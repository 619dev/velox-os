import json
import hashlib
import subprocess
import sys


def read(p):
    return subprocess.check_output(
        ["debugfs", "-R", "cat " + p, sys.argv[1]], stderr=subprocess.DEVNULL
    )


def sha(b):
    return hashlib.sha256(b).hexdigest()


def checked(p):
    h, b = read(p).split(b"\n", 1)
    assert sha(b).encode() == h
    return json.loads(b)


state = checked("/state")
a = state["apps"]["dev-org.example.notes"]
folder = "/g" + str(a["generation"]) + "/private/"
index = checked(folder + "index")["records"]
rows = index["catalog"]["value"]["rows"]
assert len(rows) == int(sys.argv[2])
assert read(folder + "grants") in (b"{}", b"[]")
attachments = []
for row in rows:
    note = index["n." + row["id"]]
    for item in note["attachments"]:
        digest = sha(read(folder + "blob-" + item["attachmentId"]))
        assert digest == item["sha256"]
        attachments.append(digest)
if len(rows) == 100:
    assert (
        a["hash"] == "1d45ecb89da36c0fa260827b0674c3388cb41b4d2086fe4769e6e2fad0f92a36"
    )
else:
    assert len(attachments) == len(rows)
print(
    "notes",
    len(rows),
    "grants empty",
    "index",
    sha(read(folder + "index")),
    "attachments",
    *attachments,
)
