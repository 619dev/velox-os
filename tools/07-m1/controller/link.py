"""Offline USB2 policy experiment. No I/O, driver callbacks or register operations."""
from dataclasses import dataclass, field
from enum import Enum, auto


class Isolation(Enum):
    IDLE = auto()
    DISCONNECT_GADGET = auto()
    DRAIN_CALLBACKS = auto()
    REQUEST_OPEN = auto()
    VERIFY_OPEN = auto()
    QUARANTINED = auto()


class Route(Enum):
    OPEN = auto()
    PENDING = auto()
    VERIFYING = auto()
    USB2 = auto()


@dataclass(frozen=True)
class CurrentLimit:
    """Synthetic input-path evidence. No hardware provider has been qualified."""
    source: str
    budget_ua: int
    requested_ua: int
    readback_ua: int

    def confirmed(self):
        values = (self.budget_ua, self.requested_ua, self.readback_ua)
        return (self.source == 'simulated-input-limiter' and
                all(type(v) is int and v > 0 for v in values) and
                self.requested_ua == self.readback_ua <= self.budget_ua)


@dataclass(frozen=True)
class SwitchSample:
    """An observation independent of the requested route or cached software state."""
    position: Route
    source: str
    fault_free: bool

    def verifies(self, expected):
        return (self.source == 'simulated-route-sensor' and self.position is expected and
                self.fault_free is True)


@dataclass
class Link:
    """Model the desired route, never infer actual switch position on failure."""
    limits: dict
    generation: int = 0
    route: Route = Route.OPEN
    isolation: Isolation = field(default=Isolation.IDLE, init=False)
    attached: bool = False
    armed: bool = False
    ready: set = field(default_factory=set)

    @classmethod
    def from_board(cls, board):
        expected = {
            'phy_msm_snps_eusb2/vdd-supply': 'pm_v8_l1',
            'phy_msm_snps_eusb2/vdda12-supply': 'pm_v8_l3',
            'repeater_qti_pmic_eusb2/vdd3-supply': 'pm_humu_l5',
            'repeater_qti_pmic_eusb2/vdd18-supply': 'pm_humu_l15',
            'wcd_usbss_i2c/vdd-usb-cp-supply': 'pm_humu_l15',
            'dwc3_msm/USB3_GDSC-supply': 'gcc_usb30_prim_gdsc',
        }
        if any(board['supplies'].get(k) != v for k, v in expected.items()):
            raise ValueError('unexpected USB2 supplies')
        rails = set(expected.values()) - {'gcc_usb30_prim_gdsc'}
        limits = {name: tuple(board['providers'][name]['range_uv']) for name in rails}
        for lo, hi in limits.values():
            if not 0 < lo <= hi:
                raise ValueError('invalid limits')
        return cls(limits)

    @property
    def data_enabled(self):
        return self.attached and self.isolation is Isolation.IDLE and self.route is Route.USB2

    def disconnect(self):
        if self.isolation is not Isolation.IDLE:
            return
        if self.attached:
            self.isolation = Isolation.DISCONNECT_GADGET
        self.generation += 1
        self.route = Route.OPEN
        self.ready.clear()
        self.attached = self.armed = False

    def finish_step(self, generation, step, result):
        """Model independent teardown replies. No vendor action or physical disconnect."""
        if type(generation) is not int or generation != self.generation:
            return
        if self.isolation in (Isolation.IDLE, Isolation.QUARANTINED):
            return
        if step is not self.isolation:
            self.isolation = Isolation.QUARANTINED
        elif step is Isolation.VERIFY_OPEN:
            if isinstance(result, SwitchSample) and result.verifies(Route.OPEN):
                self.isolation = Isolation.IDLE
                self.generation += 1
            else:
                self.isolation = Isolation.QUARANTINED
        elif result is not True:
            self.isolation = Isolation.QUARANTINED
        else:
            self.isolation = {
                Isolation.DISCONNECT_GADGET: Isolation.DRAIN_CALLBACKS,
                Isolation.DRAIN_CALLBACKS: Isolation.REQUEST_OPEN,
                Isolation.REQUEST_OPEN: Isolation.VERIFY_OPEN,
            }[step]

    def vbus(self, present):
        if self.isolation is not Isolation.IDLE:
            return self.generation
        # A fault requires a fresh low/high edge, even after the source recovers.
        if present is False:
            self.disconnect()
            self.armed = self.isolation is Isolation.IDLE
        elif present is True and self.armed:
            self.armed = False
            self.attached = True
        elif present is not True:
            self.disconnect()
        return self.generation

    def notify(self, generation, event, value):
        if type(generation) is not int or generation != self.generation or not self.attached:
            return
        if event == 'switch_ack':
            if self.route == Route.PENDING and value is True:
                self.route = Route.VERIFYING
            else:
                self.disconnect()
            return
        if event == 'readback':
            # Require a known open baseline and a distinct post-ack observation.
            expected = Route.OPEN if self.route == Route.OPEN else Route.USB2
            if (self.route == Route.PENDING or not isinstance(value, SwitchSample)
                    or not value.verifies(expected)):
                self.disconnect()
                return
            if self.route in (Route.VERIFYING, Route.USB2):
                self.route = Route.USB2
                return
            valid = True
        elif event == 'current_limit':
            valid = isinstance(value, CurrentLimit) and value.confirmed()
        elif event in self.limits:
            lo, hi = self.limits[event]
            valid = type(value) is int and lo <= value <= hi
        elif event == 'ucsi':
            valid = value == 'sink-peripheral'
        elif event in ('protection', 'domain'):
            valid = value is True
        else:
            valid = False
        if not valid:
            self.disconnect()
            return
        self.ready.add(event)
        required = set(self.limits) | {'ucsi', 'protection', 'domain', 'current_limit', 'readback'}
        if self.route == Route.OPEN and self.ready == required:
            self.route = Route.PENDING


class Query(Enum):
    USB = 0x32
    SOCCP = 0x301

    @classmethod
    def from_board(cls, board):
        flag = board['virtual_buck']['soccp_support']
        if type(flag) is not bool:
            raise ValueError('unknown SOCCP selector')
        return cls.SOCCP if flag else cls.USB


@dataclass(frozen=True)
class Reply:
    """Decoded synthetic response. No encoder, transport or hardware access."""
    opcode: int
    index: int
    value: int
    status: int = 0
    size: int = 24
    owner: int = 0x800a
    channel: str = 'PMIC_RTR_ADSP_APPS'  # Synthetic transport metadata.


@dataclass
class LimitReplay:
    """Replay observations only. A ticket is lab metadata absent from the wire model."""
    query: Query = Query.USB
    ticket: int = 0
    pending: bool = False
    quarantined: bool = False
    sample: int | None = None
    _expected: Query | None = field(default=None, init=False)

    def start(self, sent):
        if (self.pending or self.quarantined or sent is not True
                or not isinstance(self.query, Query)):
            self.invalidate()
            return None
        self.sample = None
        self._expected = self.query
        self.ticket += 1
        self.pending = True
        return self.ticket

    def invalidate(self):
        # A timeout or ambiguous reply needs a new isolated replay session.
        self.pending = False
        self._expected = None
        self.quarantined = True
        self.sample = None

    def observe(self, ticket, reply):
        if (not self.pending or type(ticket) is not int or ticket != self.ticket or
                self._expected is None or self.query is not self._expected or
                not isinstance(reply, Reply) or reply.channel != 'PMIC_RTR_ADSP_APPS' or
                any(type(x) is not int for x in (reply.size, reply.opcode, reply.index,
                                                 reply.status, reply.value, reply.owner)) or
                reply.owner != 0x800a or reply.opcode != self._expected.value or
                (reply.size, reply.index, reply.status) != (24, 5, 0) or
                not 0 <= reply.value <= 0xffffffff):
            self.invalidate()
            return
        self.sample = reply.value
        self.pending = False
