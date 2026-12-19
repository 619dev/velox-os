//! Backend-independent, single-writer HAL. All time values use monotonic nanoseconds.
use std::collections::{BTreeMap, VecDeque};
pub const SECOND: u64 = 1_000_000_000;
pub const RATES: [u32; 3] = [10, 25, 50];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Absent,
    Denied,
    Invalid,
    Stale,
    Unsupported,
    Limit,
    Offline,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Linux,
    #[cfg(any(test, feature = "diagnostic"))]
    Controlled,
    #[cfg(feature = "diagnostic")]
    Phone,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub source: Source,
    pub identity: String,
    pub rates: Vec<u32>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charge {
    Unknown,
    Charging,
    Discharging,
    Idle,
    Full,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Battery {
    pub percent: Option<u8>,
    pub powered: Option<bool>,
    pub charge: Charge,
    pub at: u64,
}
impl Battery {
    pub fn parse(
        cap: Option<&str>,
        online: Option<&str>,
        state: Option<&str>,
        at: u64,
    ) -> Result<Self> {
        let percent = match cap {
            None | Some("Unknown") => None,
            Some(s) => Some(
                s.parse::<u8>()
                    .ok()
                    .filter(|v| *v <= 100)
                    .ok_or(Error::Invalid)?,
            ),
        };
        let powered = match online {
            None => None,
            Some("0") => Some(false),
            Some("1") => Some(true),
            _ => return Err(Error::Invalid),
        };
        let charge = match state {
            None | Some("Unknown") => Charge::Unknown,
            Some("Charging") => Charge::Charging,
            Some("Discharging") => Charge::Discharging,
            Some("Not charging") => Charge::Idle,
            Some("Full") => Charge::Full,
            _ => return Err(Error::Invalid),
        };
        Ok(Self {
            percent,
            powered,
            charge,
            at,
        })
    }
    pub fn age(&self, now: u64) -> Result<(u64, bool)> {
        let elapsed = now.checked_sub(self.at).ok_or(Error::Invalid)?;
        Ok((elapsed, elapsed > 30 * SECOND))
    }
}
pub trait Backend {
    fn discover(&self) -> Result<Device>;
    fn battery(&self, at: u64) -> Result<Battery>;
    fn acceleration(&self) -> Result<[f64; 3]>;
}
#[derive(Debug, Clone, Copy)]
pub struct Frame {
    pub generation: u64,
    pub seq: u64,
    pub at: u64,
    pub xyz: [f64; 3],
    pub accuracy: Option<u8>,
}
struct Subscription {
    owner: String,
    app: u32,
    rate: u32,
    next: u64,
    queue: VecDeque<Frame>,
    lost: u64,
}
#[derive(Default)]
pub struct Hub {
    pub device: Option<Device>,
    pub generation: u64,
    seq: u64,
    last: Option<u64>,
    serial: u64,
    streams: BTreeMap<u64, Subscription>,
}
impl Hub {
    pub fn change(&mut self, next: Option<Device>) -> bool {
        if self.device == next {
            return false;
        }
        self.device = next;
        self.generation += 1;
        self.seq = 0;
        self.last = None;
        self.streams.clear();
        true
    }
    pub fn active(&self) -> bool {
        !self.streams.is_empty()
    }
    pub fn due(&self, now: u64) -> bool {
        self.streams.values().any(|v| now >= v.next)
    }
    pub fn subscribe(
        &mut self,
        owner: &str,
        app: u32,
        id: u64,
        rate: u32,
        now: u64,
    ) -> Result<u64> {
        let dev = self.device.as_ref().ok_or(Error::Absent)?;
        if !RATES.contains(&rate) || !dev.rates.contains(&rate) {
            return Err(Error::Unsupported);
        }
        if id != 0 {
            let s = self.streams.get_mut(&id).ok_or(Error::Stale)?;
            if s.owner != owner || s.app != app {
                return Err(Error::Denied);
            }
            s.rate = rate;
            s.next = now + SECOND / rate as u64;
            s.lost += s.queue.len() as u64;
            s.queue.clear();
            return Ok(id);
        }
        if self.streams.len() >= 16 || self.streams.values().filter(|s| s.app == app).count() >= 2 {
            return Err(Error::Limit);
        }
        self.serial += 1;
        self.streams.insert(
            self.serial,
            Subscription {
                owner: owner.to_owned(),
                app,
                rate,
                next: now + SECOND / rate as u64,
                queue: VecDeque::with_capacity(64),
                lost: 0,
            },
        );
        Ok(self.serial)
    }
    pub fn cancel(&mut self, owner: &str, id: u64) -> Result<()> {
        if self.streams.get(&id).is_some_and(|s| s.owner != owner) {
            return Err(Error::Denied);
        }
        self.streams.remove(&id);
        Ok(())
    }
    pub fn release(&mut self, owner: &str) {
        self.streams.retain(|_, s| s.owner != owner)
    }
    #[cfg(feature = "diagnostic")]
    pub fn forward(&mut self, seq: u64, at: u64, xyz: [f64; 3]) -> Result<()> {
        if seq <= self.seq {
            return Ok(());
        }
        self.seq = seq - 1;
        for s in self.streams.values_mut() {
            s.next = at;
        }
        self.publish(self.generation, at, xyz)
    }
    pub fn publish(&mut self, generation: u64, at: u64, xyz: [f64; 3]) -> Result<()> {
        if generation != self.generation {
            return Err(Error::Stale);
        }
        if self.device.is_none() {
            return Err(Error::Offline);
        }
        if self.last.is_some_and(|last| at <= last) || !xyz.iter().all(|v| v.is_finite()) {
            return Err(Error::Invalid);
        }
        self.last = Some(at);
        self.seq += 1;
        for s in self.streams.values_mut() {
            if at < s.next {
                continue;
            }
            let period = SECOND / s.rate as u64;
            s.next += ((at - s.next) / period + 1) * period;
            if s.queue.len() == 64 {
                s.queue.pop_front();
                s.lost += 1
            }
            s.queue.push_back(Frame {
                generation,
                seq: self.seq,
                at,
                xyz,
                accuracy: None,
            });
        }
        Ok(())
    }
    pub fn drain(&mut self, owner: &str, id: u64) -> Result<(u64, Vec<Frame>)> {
        let s = self.streams.get_mut(&id).ok_or(Error::Stale)?;
        if s.owner != owner {
            return Err(Error::Denied);
        }
        Ok((std::mem::take(&mut s.lost), s.queue.drain(..).collect()))
    }
}
#[cfg(any(test, feature = "diagnostic"))]
pub struct Controlled(pub bool);
#[cfg(any(test, feature = "diagnostic"))]
impl Backend for Controlled {
    fn discover(&self) -> Result<Device> {
        if !self.0 {
            return Err(Error::Absent);
        }
        Ok(Device {
            source: Source::Controlled,
            identity: "diagnostic".into(),
            rates: RATES.to_vec(),
        })
    }
    fn battery(&self, at: u64) -> Result<Battery> {
        self.discover()?;
        Battery::parse(Some("73"), Some("1"), Some("Not charging"), at)
    }
    fn acceleration(&self) -> Result<[f64; 3]> {
        self.discover()?;
        Ok([0., 0., 9.807])
    }
}
