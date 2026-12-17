use super::*;
use velox_session::task;

#[derive(Default)]
pub(super) struct Lease {
    epoch: u64,
    seq: u64,
    front: bool,
    pub resume: bool,
}
impl Lease {
    pub fn attach(&mut self, pid: i32) -> bool {
        *self = Self::default();
        if !velox_session::managed() {
            return true;
        }
        let Some(epoch) = task(&format!("attach 0 {pid}"))
            .ok()
            .and_then(|s| s.strip_prefix("OK ")?.parse().ok())
        else {
            return false;
        };
        self.epoch = epoch;
        true
    }
    fn event(&mut self, op: &str) -> bool {
        let Ok(reply) = task(&format!("{op} 0 {} {}", self.epoch, self.seq)) else {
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
        let Ok(reply) = task("status 0") else { return };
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
                    layout::publish(c, self.layout);
                }
                self.notify(false, 1, 0);
                self.dirty = true;
                self.barrier = true;
            }
            _ => {}
        }
    }
}
