"""Turn the three process runs per scene into the comparison table."""
from collections import defaultdict
from pathlib import Path
from statistics import median
import sys

groups = defaultdict(list)
for line in Path(sys.argv[1]).read_text().splitlines():
    if line.startswith("M0 scene="):
        values = dict(word.split("=") for word in line.split()[1:])
        sample = [int(values[key]) for key in ("first_us", "pss_kib", "p50_us", "p95_us", "max_us")]
        if min(sample) <= 0 or not sample[2] <= sample[3] <= sample[4]:
            raise ValueError(line)
        groups[values["scene"], values["ui"]].append(sample)

for scene in ("lock", "list", "editor"):
    for ui in ("tiny", "lazy", "egui"):
        samples = groups.pop((scene, ui))
        if len(samples) != 3:
            raise ValueError((scene, ui, len(samples)))
        *metrics, maxima = zip(*samples)
        print(scene, ui, *map(median, metrics), max(maxima))
if groups:
    raise ValueError(groups.keys())
