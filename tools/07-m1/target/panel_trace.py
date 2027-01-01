# SPDX-License-Identifier: AGPL-3.0-only
"""Classify a single console stream without returning its contents or build ID."""
from pathlib import Path
import subprocess
import tempfile

from device import require
from target.outcomes import PREFIX, STATUS, run_suffix

STAGE = "VELOX07 panel stage "
STEPS = ("platform", "worker", "dispatch")
EARLY = {v: k for k, v in STATUS.items() if k != "board"}
WORKER = {"reject panel request": "request", "reject stop pipe": "pipe"}
DISPLAY = {"reject panel "+name: name for name in
           ("selection", "modules", "project", "suppliers", "parameters", "card", "frame", "worker")}
DISPLAY.update({"reject panel worker": "panel-worker", "reject panel project": "panel-project",
                "stop volume down": "cancel", "reject Iris firmware": "firmware",
                "reject driver timeout": "timeout", "panel committed": "committed"})
GROUPS = (EARLY, WORKER, DISPLAY)


def classify(label):
    suffix = run_suffix(label)
    require(suffix, "missing build ID")
    rules = []
    for i, (stage, results) in enumerate(zip(STEPS, GROUPS)):
        rules.append(f'{i}:s:"{stage}") step={i+1}; result=partial-{stage} ;;')
        for text, code in results.items():
            rules.append(f'{i+1}:t:"{text}") step=done; result=terminal-{code} ;;')
    # Reject any competing, truncated or out-of-order receipt, even after a
    # recognized terminal result. Ignore unrelated kernel messages.
    return 'suffix="'+suffix+'"\n'+"""step=0
result=absent
while IFS= read -r line || [ -n "$line" ]; do
case "$line" in
    *"VELOX07 "*"VELOX07 "*) step=bad; result=ambiguous; break ;;
    *"VELOX07 panel stage "*"$suffix") kind=s; line=${line#*"VELOX07 panel stage "} ;;
    *"VELOX07 waffle pid1 "*"$suffix") kind=t; line=${line#*"VELOX07 waffle pid1 "} ;;
    *"VELOX07 panel stage"*|*"VELOX07 waffle pid1"*) step=bad; result=ambiguous; break ;;
    *) continue ;;
esac
case "$step:$kind:${line%"$suffix"}" in
    """+"\n".join(rules)+"""
    *) step=bad; result=ambiguous ;;
esac
done
echo "$result"
"""


def filter_console(text, label):
    return subprocess.check_output(["/bin/sh", "-c", classify(label)], input=text, text=True,
                                   timeout=10).strip()


def exercise(text, mode, label, expected):
    count = 1 if mode in ("storage", "wrong-slot") else 2 if mode == "override" else 3
    require(filter_console(text, label) == "terminal-"+GROUPS[count-1][expected],
            "wrong panel receipt")
    other = ("1" if label[0] == "0" else "0")+label[1:]
    require(filter_console(text, other) == "ambiguous", "foreign panel receipt accepted")
    if mode == "silent":
        from panel_console import CONSOLE, REGION, analyze, probe
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"mounts").write_text("pstore /sys/fs/pstore pstore rw 0 0\n")
            (base/"capacity").write_bytes((262144).to_bytes(4, "big"))
            (base/"console").write_text(text)
            script = (probe(label).replace("/proc/mounts", "./mounts")
                      .replace(REGION+"/console-size", "./capacity").replace(CONSOLE, "./console")
                      .replace("[ -x /sys/fs/pstore ]", "[ -x . ]"))
            output = subprocess.check_output(["/bin/sh", "-c", script], cwd=tmp, timeout=10, text=True)
            require(analyze(output)["checkpoint"] == "terminal-suppliers", "wrong silent receipt")
        for step in STEPS:
            index = text.index(STAGE+step+run_suffix(label)+"\n")
            require(filter_console(text[:text.index("\n", index)+1], label) == "partial-"+step,
                    "wrong last visible checkpoint")
