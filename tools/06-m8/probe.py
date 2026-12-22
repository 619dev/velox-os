
# Read-only diagnostics in the disposable guest. Never export process environments.
print("M68 guest system socket", int(Path("/run/dbus/system_bus_socket").is_socket()), flush=True)
for _ in range(180):
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc / "comm").read_text().strip() != "chromium":
                continue
            status = (proc / "root/run/dbus/system_bus_socket").is_socket()
            session = any(x.startswith(b"DBUS_SESSION_BUS_ADDRESS=")
                          for x in (proc / "environ").read_bytes().split(b"\0"))
        except OSError:
            continue
        print("M68 chromium socket", int(status), "session address", int(session), flush=True)
        cpu = proc / "root/sys/devices/system/cpu"
        if cpu.is_dir():
            print("M610 cpu files", ",".join(sorted(p.name for p in cpu.iterdir())), flush=True)
        raise SystemExit
    time.sleep(.25)
print("M68 chromium visibility unknown", flush=True)
