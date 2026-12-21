//! Diagnostic process for the offline guest. The input stream is synthetic.
#![forbid(unsafe_code)]
#[allow(dead_code, unexpected_cfgs)]
#[path = "../../services/devices/src/hal.rs"]
mod hal;
use hal::{Battery, Charge, SECOND};
#[allow(dead_code)]
#[path = "../06-m0/src/power.rs"]
mod power;
use std::io::{self, BufRead, Write};
use std::time::Instant;

#[derive(Default)]
struct Policy {
    sample: Option<Battery>,
    unlocked: bool,
    sleeping: bool,
    lease: Option<std::fs::File>,
}

impl Policy {
    fn event(&mut self, event: &str, now: u64) -> &'static str {
        match event {
            "lock" => self.unlocked = false,
            "unlock" => self.unlocked = true,
            "sleep" => self.sleeping = true,
            "wake" => self.sleeping = false,
            "absent" | "restart" => {}
            "tick" => return self.status(now),
            _ if !self.unlocked || self.sleeping => return self.status(now),
            _ => {
                self.sample = match event {
                    "online" => Some(("50", "1", "Charging")),
                    "low" => Some(("49", "1", "Charging")),
                    "offline" => Some(("49", "0", "Discharging")),
                    "unknown" => Some(("Unknown", "1", "Charging")),
                    _ => None,
                }
                .map(|(p, a, s)| Battery::parse(Some(p), Some(a), Some(s), now).unwrap());
                return self.status(now);
            }
        }
        self.sample = None;
        self.status(now)
    }

    fn status(&mut self, now: u64) -> &'static str {
        use power::PowerDecision::*;
        let state = if self.sleeping {
            "Sleeping"
        } else if !self.unlocked {
            "Locked"
        } else if let Some(b) = &self.sample {
            match power::power_decision(b, now) {
                Ready => "Ready",
                LowCharge => "LowCharge",
                Unplugged => "Unplugged",
                Missing => "Unknown",
                Stale => "Stale",
                _ => "Invalid",
            }
        } else {
            "Absent"
        };
        // A harmless open descriptor stands in for a held resource.
        if state != "Ready" {
            self.lease = None;
        } else if self.lease.is_none() {
            self.lease = Some(std::fs::File::open("/dev/null").unwrap());
        }
        state
    }
}

fn main() {
    let start = Instant::now();
    let mut policy = Policy::default();
    let (tx, rx) = std::sync::mpsc::sync_channel(0);
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            if tx.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    loop {
        let event = if policy.lease.is_some() {
            let deadline = policy.sample.as_ref().unwrap().at + 30 * SECOND + 1;
            let remaining = deadline.saturating_sub(start.elapsed().as_nanos() as u64);
            match rx.recv_timeout(std::time::Duration::from_nanos(remaining)) {
                Ok(line) => line,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    policy.status(start.elapsed().as_nanos() as u64);
                    continue;
                }
                Err(_) => break,
            }
        } else if let Ok(line) = rx.recv() {
            line
        } else {
            break;
        };
        let now = start.elapsed().as_nanos() as u64;
        let state = policy.event(&event, now);
        let age = policy
            .sample
            .as_ref()
            .map_or(-1, |b| ((now - b.at) / (SECOND / 1000)) as i64);
        println!("{state} {age} {}", u8::from(policy.lease.is_some()));
        io::stdout().flush().unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expiry_and_lock() {
        let mut p = Policy::default();
        assert_eq!(p.event("online", 0), "Locked");
        assert_eq!(p.event("unlock", 0), "Absent");
        assert_eq!(p.event("online", 0), "Ready");
        assert_eq!(p.event("tick", 30 * SECOND), "Ready");
        assert_eq!(p.event("tick", 30 * SECOND + 1), "Stale");
        assert!(p.lease.is_none());
        for (start, end) in [("lock", "unlock"), ("sleep", "wake")] {
            p.event("online", 0);
            p.event(start, 0);
            p.event("online", 1);
            assert!(p.lease.is_none());
            assert_eq!(p.event(end, 2), "Absent");
        }
    }
}
