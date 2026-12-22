"""Emit a local source-kit receipt after verification, never a release signature."""
import hashlib
import json
from pathlib import Path
import re

from report import campaign, require


def revision_format(revision):
    require(re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", revision), "invalid source revision")
    return "sha256" if len(revision) == 64 else "sha1"


def receipt(directory):
    def sha(path):
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    revision = (directory / "REVISION").read_text().strip()
    object_format = revision_format(revision)
    source = directory / "velox"
    lab = source / "docs/06-m9"
    binary, name = (lab / "web-host.sha256").read_text().split()
    require(name == "web-host" and re.fullmatch("[0-9a-f]{64}", binary), "lab binary digest")
    return {
        "kind": "velox-0.6-m9-source-review",
        "revision": revision,
        "git_object_format": object_format,
        "release_approved": False,
        "signature": None,
        "archive_sha256": sha(directory / "source.tar.gz"),
        "evidence_sha256": sha(directory / "EVIDENCE.sha256"),
        "cargo_lock_sha256": sha(source / "Cargo.lock"),
        "tested_web_host_sha256": binary,
        "included_web_host": False,
        "fault_campaign": campaign(lab / "cycles.csv"),
        "hardware_validation": "pending",
        "target": "qemu-arm64",
    }


if __name__ == "__main__":
    print(json.dumps(receipt(Path.cwd().parent), indent=2))
