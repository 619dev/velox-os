"""Distinguish planned sensor watchdog deaths from any unexpected restart."""

import re
import sys
from pathlib import Path


def verify(s, duration):
    count = {70: 1, 7200: 20}[duration]
    assert f" PASS {duration} " in s and " FAIL" not in s
    assert "panicked at" not in s and "Traceback" not in s
    assert (
        s.count("Scheduled restart job")
        == s.count("velox-device@sensor.service: Scheduled restart job")
        == count
    )
    assert (
        s.count("Watchdog timeout")
        == s.count("velox-device@sensor.service: Watchdog timeout")
        == count
    )
    assert s.count("V42 event=starting service=battery") == 1
    epochs = re.findall(r"V42 event=ready service=sensor epoch=(\d+)", s)
    assert len(set(epochs)) == len(epochs) == count + 1
    assert re.findall(r"V42 event=stall service=sensor epoch=(\d+)", s) == epochs[:-1]
    recoveries = re.findall(r"V46 [\d.]+ watchdog (\d+) (\d+) ([\d.]+) ([\d.]+)", s)
    assert len(recoveries) == count
    for n, (idx, epoch, detect, ready) in enumerate(recoveries, 1):
        assert int(idx) == n and epoch == epochs[n]
        assert 0 < float(detect) <= 10 and float(detect) <= float(ready) <= 15
    print("PASS scheduled sensor watchdogs", count)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).read_text(errors="replace"), int(sys.argv[2]))
