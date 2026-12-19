use crate::transport::Route;
pub use crate::types::MAX;
use crate::types::{Operation, Status, MAJOR, MINOR};
use std::collections::HashMap;
use std::time::{Duration, Instant};
pub const HEADER: usize = 32;
pub fn word(b: &[u8], n: usize) -> u32 {
    u32::from_le_bytes(b[n * 4..n * 4 + 4].try_into().unwrap())
}
pub fn put(b: &mut [u8], n: usize, x: u32) {
    b[n * 4..n * 4 + 4].copy_from_slice(&x.to_le_bytes())
}
pub fn packet(size: usize, op: u8, id: u32, channel: u32, app: u32, epoch: u32) -> Vec<u8> {
    let mut b = vec![0x5a; size];
    b[..4].copy_from_slice(&[MAJOR, MINOR, op, 0]);
    for (n, v) in [id, app, epoch, channel, 30000, 0, size as u32]
        .into_iter()
        .enumerate()
    {
        put(&mut b, n + 1, v)
    }
    b
}
pub fn decode(b: &[u8]) -> u8 {
    if b.len() > MAX {
        return Status::TooLarge as u8;
    }
    if b.len() < HEADER || word(b, 7) as usize != b.len() {
        return Status::Malformed as u8;
    }
    if b[0] != MAJOR || b[3] & 128 != 0 {
        return Status::Version as u8;
    }
    if b[2] > Operation::Revoke as u8 || word(b, 1) == 0 || word(b, 5) > 30000 {
        return Status::Invalid as u8;
    }
    if word(b, 5) == 0 {
        return Status::Timeout as u8;
    }
    0
}
#[derive(Default)]
pub struct Session {
    pub app: u32,
    pub channel: u32,
    pub last: u32,
    pub revoked: bool,
}
impl Session {
    pub fn check(&mut self, b: &[u8], epoch: u32) -> u8 {
        let e = decode(b);
        if e != 0 {
            return e;
        }
        if self.app != word(b, 2) || self.revoked {
            return Status::Denied as u8;
        }
        if word(b, 3) != epoch || word(b, 4) != self.channel {
            return Status::Stale as u8;
        }
        if word(b, 1) <= self.last {
            return Status::Duplicate as u8;
        }
        if (self.last == 0) != (b[2] == 0) {
            return Status::Handshake as u8;
        }
        self.last = word(b, 1);
        0
    }
}
type Pending = (Instant, Route, Vec<u8>);
pub struct State {
    pub epoch: u32,
    next: u32,
    pub sessions: HashMap<String, Session>,
    held: HashMap<(u32, u32), Pending>,
}
impl State {
    pub fn new(epoch: u32) -> Self {
        Self {
            epoch,
            next: 0,
            sessions: HashMap::new(),
            held: HashMap::new(),
        }
    }
    pub fn gone(&mut self, key: &str) {
        if let Some(s) = self.sessions.remove(key) {
            self.held.retain(|(c, _), _| *c != s.channel)
        }
    }
    pub fn expire(&mut self) -> Vec<(Route, Vec<u8>)> {
        let now = Instant::now();
        let ids: Vec<_> = self
            .held
            .iter()
            .filter(|(_, p)| p.0 <= now)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().map(|id| self.finish(id, 5)).collect()
    }
    fn finish(&mut self, k: (u32, u32), code: u8) -> (Route, Vec<u8>) {
        let (_, r, mut b) = self.held.remove(&k).unwrap();
        b[3] = code;
        (r, b)
    }
    pub fn handle(
        &mut self,
        key: &str,
        uid: u32,
        route: Route,
        mut b: Vec<u8>,
    ) -> Vec<(Route, Vec<u8>)> {
        let mut out = self.expire();
        let mut code = decode(&b);
        if code == 0 {
            if !self.sessions.contains_key(key) {
                if !(60001..=60002).contains(&uid) || self.sessions.len() >= 16 {
                    code = Status::Denied as u8
                } else {
                    self.sessions.insert(
                        key.into(),
                        Session {
                            app: uid - 60000,
                            ..Session::default()
                        },
                    );
                }
            }
            if code == 0 {
                let s = self.sessions.get_mut(key).unwrap();
                code = s.check(&b, self.epoch);
                if code == 0 {
                    let app = s.app;
                    let c = s.channel;
                    let k = (c, word(&b, 6));
                    match b[2] {
                        0 => {
                            self.next = self.next.checked_add(1).unwrap();
                            s.channel = self.next;
                            put(&mut b, 4, self.next);
                            b[1] = b[1].min(MINOR);
                        }
                        1 | 2 | 3 => {
                            let used = self.held.values().filter(|p| word(&p.2, 2) == app).count();
                            if used >= 32 {
                                code = Status::Busy as u8
                            } else if b[2] == 2 {
                                put(&mut b, 6, 73)
                            } else if b[2] == 3 {
                                self.held.insert(
                                    (c, word(&b, 1)),
                                    (
                                        Instant::now() + Duration::from_millis(word(&b, 5) as u64),
                                        route,
                                        b,
                                    ),
                                );
                                return out;
                            }
                        }
                        4 | 5 => {
                            if self.held.contains_key(&k) {
                                out.push(self.finish(k, if b[2] == 4 { 11 } else { 0 }))
                            } else {
                                code = Status::Gone as u8
                            }
                        }
                        6 => {
                            s.revoked = true;
                            self.held.retain(|(ch, _), _| *ch != c);
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
        b.truncate(MAX);
        if code != 0 {
            b.resize(HEADER, 0);
            put(&mut b, 7, HEADER as u32)
        }
        b[3] = code;
        out.push((route, b));
        out
    }
}
