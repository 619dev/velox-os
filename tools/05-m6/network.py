"""Collect a complete link round only if two physical transport changes were seen."""

from control import sys, log, issue, device, pair, until, time

for i in range(int(sys.argv[2])):
    if i or len(sys.argv) < 4:
        issue("restart")
        issue("audio")
        issue("stop")
        pair("network")
        issue("link")
    epoch = log(device).split("PAIR ")[-1].split()[0]

    def changed():
        links = [
            row.split()[3]
            for row in log(device).splitlines()
            if row.startswith(f"LINK {epoch} ")
        ]
        return (
            len(links) >= 10
            and links[-1] == links[0]
            and any(v != links[0] for v in links)
        )

    until(changed, 52)
    time.sleep(2)
    issue("stop")
    print("Network complete", epoch, flush=True)
