import os
from pathlib import Path
assert ("PASS "+os.environ["CASE"]) in Path(os.environ["VELOX_PROOF"],"host.log").read_text()
