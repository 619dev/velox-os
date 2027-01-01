# SPDX-License-Identifier: AGPL-3.0-only
"""Receive the diagnostic ACM receipt directly on macOS. No port enumeration by filename."""
from dataclasses import dataclass
import fcntl
import os
import re
import stat
import termios
import time
import tty

from acm.live import Stream, exchange, label, open_usb
from device import require
from usb_watch import at_port, interface, registry


@dataclass(frozen=True, repr=False)
class Callout:
    port: int
    instance: int
    service: int
    path: str


def candidate(node):
    return (node.get("idVendor"), node.get("idProduct")) == (0x1d6b, 0x0104)


def find(nodes, port, token):
    """Wait for both CDC interfaces and the serial service below this device."""
    device = at_port(nodes, port)
    require(type(port) is int and port > 0 and device is not None and device["IORegistryEntryID"] > 0
            and candidate(device) and interface(device) == "other",
            "unexpected USB device")
    tag = "VX" + label(token)[:16].decode("ascii")
    if not device.get("USB Serial Number"):
        return None
    require(device["USB Serial Number"] == tag, "different diagnostic run")
    children = "IORegistryEntryChildren"
    codes = []
    pending = []
    for child in device.get(children, []):
        if "bInterfaceClass" in child:
            code = tuple(child.get(key) for key in
                         ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"))
            require(code in ((2, 2, 1), (10, 0, 0)) and code not in codes, "unexpected CDC interface")
            codes.append(code)
            pending.append(child)
    if len(codes) != 2:
        return None
    services = []
    while pending:
        child = pending.pop()
        require("idVendor" not in child or "bInterfaceClass" in child, "nested USB device")
        if "IOCalloutDevice" in child:
            services.append(child)
        pending.extend(child.get(children, []))
    if not services:
        return None
    require(len(services) == 1, "ambiguous callout")
    service = services[0]
    path = service["IOCalloutDevice"]
    require(isinstance(path, str) and re.fullmatch(r"/dev/cu\.usbmodem[A-Za-z0-9_-]{1,64}", path)
            and service.get("IODialinDevice") == path.replace("/cu.", "/tty."), "unexpected serial pair")
    serial_id = service.get("IORegistryEntryID")
    require(type(serial_id) is int and serial_id > 0, "missing serial instance")
    return Callout(port, device["IORegistryEntryID"], serial_id, path)


class BoundStream(Stream):
    def __init__(self, fd, check):
        super().__init__(fd, fd)
        self.check = check

    def send(self, data, deadline):
        self.check()
        super().send(data, deadline)


def session(fd, token, deadline, check):
    require(os.isatty(fd) and not os.get_blocking(fd), "expected a nonblocking terminal")
    fcntl.ioctl(fd, termios.TIOCEXCL)
    # The device waits for OPEN before sending its first byte.
    tty.setraw(fd, termios.TCSAFLUSH)
    stream = BoundStream(fd, check)
    open_usb(stream, token, deadline)
    return exchange(stream, token, deadline, confirm_close=True)


def receive(target, token, scan=registry):
    label(token)
    deadline = time.monotonic() + 5
    require(find(scan(), target.port, token) == target, "serial service changed")
    original = os.lstat(target.path)
    require(stat.S_ISCHR(original.st_mode), "not a character device")
    fd = os.open(target.path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd)
        require(os.path.samestat(original, opened) and original.st_rdev == opened.st_rdev,
                "serial node changed during open")

        def check():
            require(find(scan(), target.port, token) == target, "USB instance changed")
            current = os.lstat(target.path)
            require(stat.S_ISCHR(opened.st_mode) and stat.S_ISCHR(current.st_mode)
                    and os.path.samestat(opened, current) and opened.st_rdev == current.st_rdev,
                    "serial node changed")

        return session(fd, token, deadline, check)
    finally:
        os.close(fd)
