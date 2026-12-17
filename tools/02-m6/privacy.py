"""Lock on an overlapping request, preview presentation, or warm restore."""
def verify_lock(stage, i, start):
    wait("M6 shield requested",start)
    wait("Shell frame Locked",start)
    wait("M6 presented plane=locked",start)
    # Deliver touch and a non-unlock key at the former app coordinates.
    tap(350,550)
    key("a")
    time.sleep(.38)
    section=log()[start:].split("M6 shield requested",1)[1]
    require("plane=app" not in section and "M6 preview" not in section and
            "M6 foreground" not in section and "TAP Counter" not in section and
            "MT Counter down" not in section and "Draft batch" not in section,section[-500:])
    capture(f"locked-{stage}-{i}",175,1250,"005bb8")
    start=step("ret","Shell frame Velox")
    wait("M6 presented plane=shell",start)
    time.sleep(.55)
    print("M6 privacy",stage,i+1)

for i in range(10):
    start=len(log())
    chord("f8","f7","f10")
    wait("replaced=true",start)
    verify_lock("switch",i,start)

for i in range(10):
    start=step("f8","M6 select slot=1")
    foreground(1,start)
    wait("M6 preview slot=1",start)
    start=step("f3","M6 cards")
    key("f10")
    verify_lock("preview",i,start)

for i in range(10):
    start=step("f7","M6 select slot=0")
    foreground(0,start)
    wait("shown=true",start)
    step("n","Draft batch active=true")
    start=step("f2","Draft revoked")
    wait("phase=Frozen",start,16)
    start=step("f7","phase=Thawing")
    key("f10")
    verify_lock("restore",i,start)

start=step("f3","M2 desktop page=Home overlay=2")
time.sleep(1)
require("Card {" not in log()[start:], "orphan cards")
snap("empty")
finish()
