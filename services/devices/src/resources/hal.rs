//! Resource HAL. One loop serializes lease changes and terminal replies.
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Audio,
    Network,
    Camera,
}

impl Kind {
    pub fn spec(self) -> (&'static str, &'static str, u32, u32, u32) {
        match self {
            Self::Audio => ("audio", "org.velox.Audio1", 60014, 1, 192000),
            Self::Network => ("network", "org.velox.Network1", 60015, 2, 1048576),
            Self::Camera => ("camera", "org.velox.Camera1", 60016, 3, 614400),
        }
    }
}

// version, service epoch, device generation, request, format, bytes, TTL in ms
pub type Request = (u32, u64, u64, u64, u32, u32, u32);
pub type Token = (u64, u64, u64);
pub type Outcome<T> = std::result::Result<T, &'static str>;

pub struct Lease {
    pub token: Token,
    pub size: u32,
    until: Instant,
}
pub struct Hub {
    pub kind: Kind,
    pub epoch: u64,
    pub generation: u64,
    pub online: bool,
    // One authenticated bus connection per delegated foreground session.
    owners: BTreeMap<String, (u64, Option<Lease>)>,
}
impl Hub {
    pub fn new(kind: Kind, epoch: u64) -> Self {
        Self {
            kind,
            epoch,
            generation: 1,
            online: false,
            owners: BTreeMap::new(),
        }
    }
    pub fn active(&self) -> u32 {
        self.owners.values().filter(|(_, l)| l.is_some()).count() as u32
    }
    pub fn tick(&mut self, online: bool, now: Instant) {
        if online != self.online {
            self.online = online;
            self.generation = self
                .generation
                .checked_add(1)
                .expect("generation exhausted");
            self.owners.clear();
        }
        for (_, l) in self.owners.values_mut() {
            if l.as_ref().is_some_and(|l| now >= l.until) {
                *l = None
            }
        }
    }
    pub fn gone(&mut self, owner: &str) {
        self.owners.remove(owner);
    }
    pub fn begin(&mut self, owner: &str, r: Request, now: Instant) -> Outcome<Token> {
        let (version, epoch, generation, id, format, size, ttl) = r;
        let (_, _, _, expected, max) = self.kind.spec();
        if version != 1 || format != expected {
            return Err("Unsupported");
        }
        if epoch != self.epoch || generation != self.generation {
            return Err("Stale");
        }
        if !self.online {
            return Err("Unavailable");
        }
        if id == 0
            || size == 0
            || ttl == 0
            || ttl > 10000
            || size > max
            || (self.kind == Kind::Audio && size % 4 != 0)
            || (self.kind == Kind::Camera && size != max)
        {
            return Err("Invalid");
        }
        if let Some((last, lease)) = self.owners.get(owner) {
            if id <= *last {
                return Err("Duplicate");
            }
            if lease.is_some() {
                return Err("Busy");
            }
        } else if self.owners.len() >= 8 {
            return Err("Limit");
        }
        if self.active() >= if self.kind == Kind::Network { 2 } else { 1 } {
            return Err("Busy");
        }
        let token = (epoch, generation, id);
        self.owners.insert(
            owner.into(),
            (
                id,
                Some(Lease {
                    token,
                    size,
                    until: now + Duration::from_millis(ttl.into()),
                }),
            ),
        );
        Ok(token)
    }
    pub fn take(&mut self, owner: &str, t: Token, now: Instant) -> Outcome<Lease> {
        let (_, slot) = self.owners.get_mut(owner).ok_or("Stale")?;
        if slot.as_ref().map(|l| l.token) != Some(t) {
            return Err("Stale");
        }
        let lease = slot.take().unwrap();
        if now >= lease.until {
            return Err("Expired");
        }
        Ok(lease)
    }
    pub fn valid(&self, l: &Lease, now: Instant) -> bool {
        self.online && l.token.1 == self.generation && l.token.0 == self.epoch && now < l.until
    }
}
