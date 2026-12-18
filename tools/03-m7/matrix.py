"""M0 driver without the separate origin probe for all instance counts."""
import contextlib,io,runpy,statistics,sys
from pathlib import Path

verify=runpy.run_path("tools/03-m0/report.py")["trial"]
for count in (1,3,5):
    samples=[]
    for n in range(1,4):
        name=f"{sys.argv[1]}-{n}-{count}"
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            values=verify(name,"chromium",count,inspect_origin=False)
        print(buf.getvalue().splitlines()[0])
        samples.append(values[-1])
    print(count,"median last instance frame/edit seconds, total PSS and available MiB",
        *map(statistics.median,zip(*samples)))
