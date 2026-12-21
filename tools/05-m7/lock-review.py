# Appended to the M5 driver and the common setup in privacy.py.
click(266, "V5 native prompt camera.capture")
p = click(1032, "V5 decision OK")
wait("M55 panel camera.live", p)
time.sleep(1)
click(1032, "M55 panel camera.review")
time.sleep(1)
q = step("f10", "M6 shield requested")
wait("M6 presented plane=locked", q)
time.sleep(2)
step("ret", "desktop page=Home")
q = step("f12", "M6 foreground slot=3")
wait("W1 present 3", q)
time.sleep(3)
close()
segment = log()[begin:]
for forbidden in ("V5 files.read OK", "V5 storage.commit OK", "N6 test Media React JPEG"):
    assert forbidden not in segment, forbidden
# Opening and shutter each complete one decision. Sharing would be a third.
before, review = segment.split("M55 panel camera.review", 1)
assert before.count("V5 decision OK") == 2
assert "V5 decision OK" not in review
assert "reason=clear" in review and "reason=closed" in review
print("M57 lock-review PASS")
command("system_powerdown")
