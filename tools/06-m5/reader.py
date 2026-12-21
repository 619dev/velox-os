"""Guest-side read-only check of the migrated Notes records on slot B."""
import base64
import hashlib
import json
from pathlib import Path
import time

root = Path("/srv")
for _ in range(90):
    if (root / "notes-m4.json").exists():
        break
    time.sleep(.5)
doc = json.loads((root / "notes-m4.json").read_bytes())
assert doc["schema"] == 2 and len(doc["notes"]) == 10
assert [n["id"] for n in doc["notes"]] == [r["id"] for r in doc["catalog"]["value"]["rows"]]
for note in doc["notes"]:
    assert note["fields"]["body"] == "你好"
    photo, = note["media"]
    jpeg = base64.b64decode(doc["objects"][photo["sha256"]], validate=True)
    assert jpeg.startswith(b"\xff\xd8") and len(jpeg) == photo["size"]
    assert hashlib.sha256(jpeg).hexdigest() == photo["sha256"]
print("M65 B schema=2 notes=10 jpeg=10")
