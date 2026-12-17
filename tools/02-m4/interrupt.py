def composing():
    step("n", "Draft batch active=true")


for i in range(10):
    composing()
    step("tab", "field=1 shown=true composing=false")
    step("tab", "field=0 shown=true composing=false")
    composing()
    step("f4", "Draft revoked")
    step("f1", "field=0 shown=true composing=false")
    composing()
    step("f6", f"Draft frame turn={(i+1)%4} field=0 shown=true composing=false")
    print("PASS interrupt", i + 1)
for turn in (3,0):
    step("f6", f"Draft frame turn={turn} field=0 shown=true")
for i in range(10):
    composing()
    start = step("f11", "IME revoked")
    wait("IME trusted ready", start)
    wait("shown=true composing=false", start)
    print("PASS ime", i + 1)
runpy.run_path("/src/tools/02-m4/recover.py", init_globals=globals())
