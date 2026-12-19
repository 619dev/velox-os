import time
import os
import runpy
from driver import case, command, log, wait, key


def step(k, token):
    p = len(log())
    key(k)
    wait(token, p)
    return p


def close():
    p = step("end", "T2 empty id=3")
    wait("W1 present home", p)


if case == "soak":
    wait("V46 ", 0, 100)
    if int(os.environ["SECONDS_RUN"]) >= 7200:
        import stress

        stress.mixed()
    while True:
        output = log()
        if "V46 " in output and (
            " PASS " + os.environ["SECONDS_RUN"] + " " in output
            or " FAIL" in output
            or "soak.service: Main process exited" in output
        ):
            break
        time.sleep(5)
else:
    runpy.run_module("entry")
command("system_powerdown")
