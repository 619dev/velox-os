import unittest

from records20 import READ, RESULT, check_console, check_traffic, lab, proxy


def packet(direction, data):
    return f" SWTPM_IO_{direction}: length {len(data)}\n" + "".join(
        " " + data[i:i+16].hex(" ") + "\n" for i in range(0, len(data), 16))


PIN = b"x"*32
STATUS = packet("Read", proxy["gate"]["QUERY"]) + packet("Write", lab["packet"]("zero"))
REQUEST = packet("Read", bytes.fromhex("8002 00000023 0000014e 40000001 01500020 "
                                      "00000009 40000009 0000 00 0000 0020 0000"))
RESPONSE = packet("Write", bytes.fromhex("8002 00000035 00000000 00000022 0020") + PIN + bytes(5))
TRAFFIC = STATUS*2 + REQUEST + RESPONSE


class EvidenceTest(unittest.TestCase):
    def test_transactions(self):
        check_traffic(TRAFFIC, PIN)
        for bad in (TRAFFIC[:-8], TRAFFIC + REQUEST, TRAFFIC + REQUEST + RESPONSE,
                    TRAFFIC.replace("01 50", "01 51"),
                    TRAFFIC.replace("78 78", "79 78", 1),
                    TRAFFIC.replace("length 35", "length 99999"),
                    STATUS + REQUEST + RESPONSE, REQUEST + RESPONSE + STATUS*2):
            with self.assertRaises(ValueError):
                check_traffic(bad, PIN)

    def test_session_cleanup(self):
        flush = packet("Read", bytes.fromhex("8001 0000000e 00000165 02000000"))
        ok = packet("Write", bytes.fromhex("8001 0000000a 00000000"))
        save = packet("Read", bytes.fromhex("8001 0000000e 00000162 02000000"))
        missing = packet("Write", bytes.fromhex("8001 0000000a 00000910"))
        check_traffic(TRAFFIC + flush + ok + save + missing, PIN)
        for suffix in (save + missing, flush + missing, flush + ok + save + missing + flush + ok,
                       flush + ok + save.replace("02 00 00 00", "02 00 00 01") + missing,
                       flush.replace("01 65", "01 37") + ok):
            with self.assertRaises(ValueError):
                check_traffic(TRAFFIC + suffix, PIN)

    def test_console(self):
        start = ("Booting Linux on physical CPU\nvelox.tpm=required\n" + proxy["READY"] +
                 "\n" + lab["START"] + "\n" + TRAFFIC + READ + "\n" + RESULT)
        good = start + "match\n" + lab["DONE"] + "\n" + lab["RESET"]
        bad = start + "mismatch\nstatus=42/n/a\n" + lab["FAIL"]
        check_console(good, True, PIN)
        check_console(bad, False, PIN)
        for trace in ("tpm tpm0: Operation Timed out" + bad, "SWTPM_IO_Write: Error" + bad,
                      bad + lab["RESET"], bad.replace("42/", "1/"), bad.replace(READ, ""),
                      bad.replace("mismatch", "match"), bad + RESULT, good):
            with self.assertRaises(ValueError):
                check_console(trace, False, PIN)
