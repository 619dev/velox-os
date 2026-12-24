"""Host-only USB diagnostic service. The vendor boundary exposes no I/O methods."""
from dataclasses import dataclass, fields
from typing import Protocol

if __package__:
    from .link import Isolation, Link
else:
    from link import Isolation, Link


@dataclass(frozen=True)
class UsbEvidence:
    callbacks_drained: bool
    interrupt_clean: bool
    worker_owner_verified: bool
    late_events_excluded: bool
    irq_replay_excluded: bool
    reporting_work_drained: bool
    reporting_access_verified: bool
    independent_measurement: bool
    shunt_verified: bool
    protection_verified: bool
    routing_verified: bool
    storage_isolated: bool

    def drain_verified(self):
        return all(v is True for v in (self.callbacks_drained, self.interrupt_clean,
                                       self.worker_owner_verified, self.late_events_excluded,
                                       self.irq_replay_excluded, self.reporting_work_drained))

    def missing(self):
        return [f.name for f in fields(self) if getattr(self, f.name) is not True]


class DiagnosticHal(Protocol):
    def snapshot(self) -> UsbEvidence: ...


class UsbService:
    def __init__(self, link: Link, hal: DiagnosticHal):
        self.link = link
        self.hal = hal

    def finish_drain(self, generation, transport_ok):
        # The transport can report success even while a task or IRQ remains live.
        if (type(generation) is not int or generation != self.link.generation or
                self.link.isolation is not Isolation.DRAIN_CALLBACKS):
            return
        safe = transport_ok is True and self.hal.snapshot().drain_verified()
        self.link.finish_step(generation, Isolation.DRAIN_CALLBACKS, safe)

    def status(self):
        return dict(missing=self.hal.snapshot().missing(), isolation=self.link.isolation.name,
                    data_enabled=False, driver_load_permitted=False)
