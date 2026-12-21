original_click = click
def click(y, token, *args, **kwargs):
    pos = len(log())
    try:
        return original_click(y, token, *args, **kwargs)
    except RuntimeError:
        if y != 380 or not token.startswith("V5 native prompt "):
            raise
        events = log()[pos:]
        if token.replace("native prompt ", "") + " DENIED" not in events or "V5 decision OK" in events or token in events:
            raise
        print("M57 denied activation, fresh touch",token)
        return original_click(y, token, *args, **kwargs)

wait("M57 overlap 30",0,3000)
start_time=time.monotonic()
rounds=0
recoveries=0
while time.monotonic()-start_time<7200 or rounds<100:
    assert "M57 FAIL" not in log()
    begin=len(log())
    try:
        suite("React",hold=True)
    except RuntimeError as exc:
        segment=log()[begin:]
        if str(exc)!="M55 panel camera.review" or "V5 decision DISCONNECTED" not in segment:
            raise
        assert "V5 files.read OK" not in segment and "V5 storage.commit OK" not in segment
        recoveries+=1
        print("M57 interrupted capture, no delivery",recoveries)
        close()
        start("React")
        continue
    p=click(136,"V5 cancelSession OK")
    wait("N6 test Media React Revoked",p)
    freeze()
    rounds+=1
    if rounds%5==0:
        close()
        p=step("f10","M6 shield requested")
        wait("M6 presented plane=locked",p)
        step("ret","desktop page=Home")
        start("React")
    print("M57 cycle",rounds,time.monotonic()-start_time)
close()
command("set_link",name="n",up=False)
wait("M57 done",0,180)
assert "M57 FAIL" not in log()
command("system_powerdown")
