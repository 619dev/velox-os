# Appended to the standard M5 QMP helpers by the M7 diagnostic launcher.
install(1)
start("React")
for op, _ in ops:
    p = click(266, "V5 " + op + " NOT_DECLARED")
    time.sleep(1)
    assert "V5 native prompt" not in log()[p:]
close()
upgrade(452)
start("React")
for op, result in ops[:3]:
    click(266, "V5 native prompt " + op)
    p = click(1032, "V5 decision OK")
    wait("N6 test Media React " + result, p)
    time.sleep(1)

begin = len(log())
for phase in ("live", "review", "share"):
    click(266, "V5 native prompt camera.capture")
    p = click(1032, "V5 decision OK")
    wait("M55 panel camera.live", p)
    time.sleep(1)
    if phase != "live":
        click(1032, "M55 panel camera.review")
        time.sleep(1)
    if phase == "share":
        break
    p = click(1272, "V5 decision CANCELLED")
    wait("N6 test Media React CANCELLED", p)
    time.sleep(1)
    print("M57 cancelled", phase)
segment = log()[begin:]
for token in ("V5 files.read OK", "V5 storage.commit OK", "N6 test Media React JPEG"):
    assert token not in segment, token
p = click(1032, "V5 decision OK")
wait("N6 test Media React JPEG", p)
for token in ("V5 files.read OK", "V5 storage.commit OK"):
    assert log()[p:].count(token) == 1, token
close()
print("M57 privacy PASS")
command("system_powerdown")
