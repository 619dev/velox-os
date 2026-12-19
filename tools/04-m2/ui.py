from driver import launch, wait, click, capture, log, command, time
p=launch()
wait("V5 storage.get OK",p)
capture("before")
end=time.monotonic()+3000
while time.monotonic()<end:
    s=log()
    if 'QA FAIL' in s or 'm2.service: Failed' in s:
        command("system_powerdown")
        time.sleep(10)
        raise RuntimeError("guest test failed")
    if 'QA PASS' in s:
        break
    time.sleep(1)
else:
    raise TimeoutError()
p=click(590,"N6 input focused")
wait("utf16=2",p)
capture("after")
command("system_powerdown")
