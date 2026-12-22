"""Cold-start the entire guest in a new container after a forced VM exit."""
import os
from pathlib import Path
import signal
import sys

import exercise as m8
import migrate as m
from accept import boot, proof, slot_b, verify, volume
from handoff import preflight, with_dtb
from migration import fsck
from selector import State, Selector
from vault import Vault


def main(phase):
    assert Path.cwd() == Path("/work")
    assert os.path.ismount("/work") and os.path.ismount("/authority")
    store = Vault(".", "/authority/store")
    m8.vault = store
    if phase == "prepare":
        m8.setup()
        pid = os.fork()
        if not pid:
            m8.restart("synced")
            os._exit(1)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == -signal.SIGKILL
        assert store.read()["status"] == "restoring"
        print("M69 interrupted repair")
        return
    if phase == "recover":
        store.recover(2)
        record = store.ready(2)
        fsck(volume)
        m.verify(volume, True)
        assert record["slot"] == "B"
        print("M69 recovered in new container")
        return

    assert phase in ("cut", "restart")
    assert os.statvfs("/authority").f_flag & os.ST_RDONLY
    head, record = store.checked(2)
    assert head["status"] == "consumed"
    assert m.checksum(Path("state")) == record["state"]
    assert Selector(".", record["hashes"]).read() == State("B")
    if phase == "cut":
        store.ready(2)
    for name, digest in record["files"].items():
        assert m.checksum(Path(name)) == digest
    assert verify(slot_b) == record["hashes"]["B"]
    number, config = preflight(Path("gpt.raw"), "B", record["hashes"]["B"])
    assert number == 2
    pins = Path("boot.pins")
    pins.write_text("".join(f"{record['files'][k]}  {k}\n"
                            for k in ("Image", "initrd.img", "board.dtb")))
    config = with_dtb(config, Path("."), pins).rstrip()
    if os.getenv("ROOT_PIN") in ("06-m13", "06-m16"):
        config = config.replace("systemd.log_target=console", "systemd.log_target=kmsg")
    if os.getenv("M12") != "stock":
        config += " systemd.wants=m5.service"
    config += " velox.checkpoint=" + record["marker"]
    n = 1 if phase == "cut" else 2
    (proof / f"{n}.conf").write_text(config + "\n")
    print("M69 verified", phase, "read-only anchor, signed GPT B and DTB")
    if os.getenv("M12") == "stock":
        from accept import guest
        trace = guest(n, "gpt.raw", config.split("APPEND ")[1],
                      "deny-cut" if n == 1 else "deny", Path("/src/tools/06-m13/stock_ui.py" if os.getenv("ROOT_PIN") in ("06-m13", "06-m16") else "/src/tools/05-m7/legacy_ui.py"), "board.dtb")
        assert b"V4 open UNTRUSTED_SIGNER" in trace and b"EXT4-fs (vda2): mounted filesystem" in trace
        assert not any(x in trace for x in (b"V4 application frame", b"W2 handshake",
                                           b"V5 storage.get OK", b"V5 files.read OK"))
        assert (b"EXT4-fs (vdb): recovery complete" in trace) == (n == 2)
        assert store.read() == head
        if n == 2:
            fsck(volume)
            m.verify(volume, True)
            assert m.digest(m.raw(volume, "/checkpoint.bin")) == record["marker"]
            assert m.checksum(m.SOURCE) == m.checksum(m.BACKUP)
        print("M612", phase, "stock signer denied", "journal, data and fsck OK" if n == 2 else "forced stop")
        return
    boot(n, "B", "read-cut" if n == 1 else "restart", "gpt.raw",
         config.split("APPEND ")[1], "board.dtb", journal=n == 2)
    trace = (proof / str(n) / "serial.log").read_bytes()
    assert b"EXT4-fs (vda2): mounted filesystem" in trace
    assert b"M67 checkpoint verified" in trace
    assert store.read() == head
    if n == 1:
        print("M69 guest killed after JPEG read")
    else:
        assert m.digest(m.raw(volume, "/checkpoint.bin")) == record["marker"]
        assert m.checksum(m.SOURCE) == m.checksum(m.BACKUP)
        print("M69 cold boot journal replay, marker, Notes, JPEG and fsck OK")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main(sys.argv[1])
