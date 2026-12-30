"""Offline consistency check for the three witnessed OnePlus 12 cold returns."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from cold_return import verify_receipt
from device import require
from rehearse import record


def fingerprint(receipt):
    raw = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def verify_series(receipts):
    """First receipt predates session IDs. Later runs link to their predecessor."""
    require(1 <= len(receipts) <= 3, "expected one to three visits")
    first = verify_receipt(receipts[0])
    require(first == record("h1-01"), "unexpected first visit")
    seen = set()
    for number, receipt in enumerate(receipts[1:], 2):
        visit = receipt.copy()
        link = visit.pop("session", None)
        require(isinstance(link, dict) and set(link) == {"number", "id", "previous_sha256"},
                "missing or malformed session")
        require(type(link["number"]) is int and link["number"] == number, "visit out of order")
        token = link["id"]
        require(isinstance(token, str) and re.fullmatch("[0-9a-f]{32}", token) and token not in seen,
                "invalid or repeated session")
        seen.add(token)
        require(link["previous_sha256"] == fingerprint(receipts[number-2]), "previous receipt changed")
        checked = verify_receipt(visit)
        require(checked["android_return"] == first["android_return"], "Android baseline changed")
    return len(receipts)


def link_visit(previous, visit, session_id):
    """Attach the host-generated ID issued before disconnect. Never reuse a visit."""
    require(1 <= len(previous) < 3 and "session" not in visit, "unexpected visit")
    linked = visit | {"session": dict(number=len(previous)+1, id=session_id,
                                      previous_sha256=fingerprint(previous[-1]))}
    verify_series([*previous, linked])
    return linked


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        count = verify_series([json.loads(path.read_text()) for path in args.receipts])
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        parser.error(str(exc))
    print(f"H1 witnessed cold returns: {count}/3")
