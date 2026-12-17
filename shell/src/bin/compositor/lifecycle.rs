use super::*;
use velox_session::task;

#[derive(Default)]
pub(super) struct Lease {
    pub slot: u32,
    pub epoch: u64,
    seq: u64,
    pub front: bool,
    pub resume: bool,
}
impl Lease {
    pub fn attach(&mut self, slot: u32, pid: i32) -> bool {
        *self = Self::default();
        self.slot = slot;
        if !velox_session::managed() {
            return true;
        }
        let Some(epoch) = task(&format!("attach {slot} {pid}"))
            .ok()
            .and_then(|s| s.strip_prefix("OK ")?.parse().ok())
        else {
            return false;
        };
        self.epoch = epoch;
        true
    }
    fn event(&mut self, op: &str) -> bool {
        let Ok(reply) = task(&format!("{op} {} {} {}", self.slot, self.epoch, self.seq)) else {
            return false;
        };
        if !reply.starts_with("OK ") {
            return false;
        }
        self.seq += 1;
        true
    }
    pub fn frame(&mut self) -> bool {
        if !self.front {
            self.front = self.event("frame");
        }
        self.front
    }
}
impl State {
    // Called only after the seat and IME have relinquished focus.
    pub(super) fn sync_task(&mut self) {
        if self.lease.epoch == 0 || !self.nav.hidden || self.top.is_none() {
            return;
        }
        if self.lease.front {
            if !self.lease.event("hide") {
                return;
            }
            self.lease.front = false;
            self.window = None;
        }
        if !self.lease.resume {
            return;
        }
        let Ok(reply) = task(&format!("status {}", self.lease.slot)) else {
            return;
        };
        let parts: Vec<_> = reply.split_whitespace().collect();
        let ["OK", phase, epoch, seq, _, _, dark] = parts.as_slice() else {
            return;
        };
        if epoch.parse().ok() != Some(self.lease.epoch) {
            return;
        }
        let Ok(seq) = seq.parse() else { return };
        self.lease.seq = seq;
        match *phase {
            "Frozen" | "Back" => {
                self.lease.event("resume");
            }
            "Starting" => {
                self.nav.hidden = false;
                self.nav.overlay = None;
                self.lease.resume = false;
                self.layout.revision = self.layout.revision.wrapping_add(1).max(1);
                self.window = None;
                self.notify(true, if *dark == "1" { 31 } else { 30 }, 0);
                for c in self.channels.iter().filter(|c| c.is_alive()) {
                    if c.client().and_then(|peer| {
                        peer.get_data::<Peer>()
                            .map(|p| !p.application || p.slot == self.lease.slot)
                    }) == Some(true)
                    {
                        layout::publish(c, self.layout);
                    }
                }
                if let Some(top) = &self.top {
                    top.with_pending_state(|st| {
                        st.size = Some((self.layout.width, self.layout.height).into())
                    });
                    top.send_configure();
                }
                self.notify(false, 1, 0);
                self.dirty = true;
                self.barrier = true;
            }
            _ => {}
        }
    }
}
