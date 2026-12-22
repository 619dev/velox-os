"""Final systemd reboot step. Only public TPM2_GetCapability is permitted."""
import os
import signal
import time

QUERY = bytes.fromhex("8001 00000016 0000017a 00000006 00000200 00000011")
PORT = "org.velox.tpm-status"


def decode(data):
    def number(offset):
        return int.from_bytes(data[offset:offset+4], "big")

    if (len(data) != 155 or data[:2] != b"\x80\x01" or number(2) != len(data)
            or number(6) or data[10] > 1 or number(11) != 6 or number(15) != 17):
        raise ValueError("invalid TPM response")
    values = {}
    for offset in range(19, len(data), 8):
        key = number(offset)
        if key != 0x200 + len(values):
            raise ValueError("unexpected TPM properties")
        values[key] = number(offset+4)
    count, limit, interval = (values[k] for k in (0x20e, 0x20f, 0x210))
    if not limit:
        raise ValueError("invalid threshold")
    return count, bool(values[0x200] & 512), limit, interval


def exact(fd, size):
    data = b""
    while len(data) < size:
        part = os.read(fd, size-len(data))
        if not part:
            raise EOFError("status port closed")
        data += part
    return data


def read(fd, serial):
    signal.alarm(15)
    try:
        if serial:
            nonce = os.urandom(16)
            if os.write(fd, nonce) != 16 or exact(fd, 16) != nonce:
                raise ValueError("stale response")
            return decode(exact(fd, 155))
        if os.write(fd, QUERY) != len(QUERY):
            raise OSError("short TPM request")
        return decode(os.read(fd, 4096))
    finally:
        signal.alarm(0)


def wait_zero(sample, now=time.monotonic, sleep=time.sleep):
    deadline = now() + 3600
    policy = last = None
    while True:
        count, locked, limit, interval = current = sample()
        if policy is not None and policy != (limit, interval):
            raise ValueError("policy changed")
        policy = limit, interval
        if current != last:
            print(f"M616 count={count} locked={int(locked)} limit={limit} interval={interval}", flush=True)
        if now() > deadline:
            raise TimeoutError("recovery deadline")
        if count == 0 and not locked:
            if last == current:
                return
        else:
            if not interval or now() >= deadline:
                raise TimeoutError("recovery unavailable")
            sleep(min(10, deadline-now()))
        last = current


def main():
    required = "velox.tpm=required" in open("/proc/cmdline").read().split()
    ports = "/sys/class/virtio-ports"
    names = [p for p in os.listdir(ports) if open(f"{ports}/{p}/name").read().strip() == PORT] if os.path.isdir(ports) else []
    chips = os.listdir("/sys/class/tpm") if os.path.isdir("/sys/class/tpm") else []
    if not names and not chips and not required:
        print("M616 no TPM configured", flush=True)
        return
    if len(names) + len(chips) != 1:
        raise ValueError("missing or ambiguous TPM")
    path = "/dev/" + names[0] if names else "/dev/tpmrm0"
    signal.alarm(15)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        wait_zero(lambda: read(fd, bool(names)))
    finally:
        os.close(fd)
    print("M616 zero confirmed", flush=True)


if __name__ == "__main__":
    main()
