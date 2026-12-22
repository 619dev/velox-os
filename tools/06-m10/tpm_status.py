"""Read public TPM state before any protected operation. Never change DA settings."""
from dataclasses import dataclass
import re
import subprocess


class Locked(PermissionError):
    pass


@dataclass(frozen=True)
class Status:
    count: int
    limit: int
    interval: int
    locked: bool


def parse(text):
    def field(name):
        values = re.findall(r"^[ \t]*" + name + r":[ \t]*(0x[0-9a-fA-F]+|[0-9]+)[ \t]*$", text, re.M)
        if len(values) != 1:
            raise ValueError("missing or ambiguous TPM property " + name)
        return int(values[0], 0)

    count = field("TPM2_PT_LOCKOUT_COUNTER")
    limit = field("TPM2_PT_MAX_AUTH_FAIL")
    interval = field("TPM2_PT_LOCKOUT_INTERVAL")
    flag = field("inLockout")
    if flag not in (0, 1) or not limit:
        raise ValueError("invalid TPM lockout state")
    return Status(count, limit, interval, bool(flag or count >= limit))


def status(transport):
    data = subprocess.run(["tpm2_getcap", "-T", transport, "properties-variable"],
                          stdout=subprocess.PIPE, check=True, timeout=10).stdout
    return parse(data.decode())


def ensure_available(transport):
    state = status(transport)
    if state.locked:
        raise Locked("TPM authorization locked. Keep power stable and recheck public state later.")
    return state
