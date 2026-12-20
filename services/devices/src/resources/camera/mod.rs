//! Only trusted shell connections may receive live pixels.
use super::{
    data,
    hal::{Outcome, Token},
    OwnedFd,
};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};
pub mod client;
mod jpeg;
mod linux;
const NODE: &str = "/dev/video0";
const LIGHT: &str = "/run/velox-camera/active";
struct Session {
    owner: String,
    t: Token,
    angle: u32,
    device: Option<linux::Device>,
    photo: Option<Vec<u8>>,
    until: Instant,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.device = None;
        let _ = fs::remove_file(LIGHT);
    }
}
struct Photo {
    owner: String,
    t: Token,
    until: Instant,
    bytes: Vec<u8>,
}
pub struct Camera {
    photos: Vec<Photo>,
    epoch: u64,
    gen: u64,
    node: Option<(u64, u64)>,
    id: u64,
    session: Option<Session>,
}
impl Camera {
    pub fn new(epoch: u64) -> Self {
        let _ = fs::remove_file(LIGHT);
        Self {
            photos: Vec::new(),
            epoch,
            gen: 1,
            node: None,
            id: 0,
            session: None,
        }
    }
    pub fn refresh(&mut self) {
        let seen = fs::metadata(NODE).ok().map(|m| (m.ino(), m.rdev()));
        if seen != self.node {
            self.photos.clear();
            self.node = seen;
            self.gen += 1;
            self.session = None;
        }
        self.photos.retain(|p| Instant::now() < p.until);
        if self
            .session
            .as_ref()
            .is_some_and(|s| Instant::now() >= s.until)
        {
            self.session = None
        }
    }
    pub fn gone(&mut self, n: &str) {
        self.photos.retain(|p| p.owner != n);
        if self.session.as_ref().is_some_and(|s| s.owner == n) {
            self.session = None
        }
    }
    pub fn info(&self) -> (u64, u64, bool, bool) {
        (
            self.epoch,
            self.gen,
            self.node.is_some(),
            self.session.is_some(),
        )
    }
    pub fn open(
        &mut self,
        name: &str,
        (e, g, angle, allow): (u64, u64, u32, bool),
    ) -> Outcome<(Token, String)> {
        if !allow || angle > 3 {
            return Err("Denied");
        }
        if self.node.is_none() || (e, g) != (self.epoch, self.gen) {
            return Err("Stale");
        }
        if self.session.is_some() {
            return Err("Busy");
        }
        self.id += 1;
        let t = (e, g, self.id);
        let mut s = Session {
            owner: name.into(),
            t,
            angle,
            device: None,
            photo: None,
            until: Instant::now() + Duration::from_secs(3),
        };
        fs::write(LIGHT, b"1").map_err(|_| "Privacy")?;
        let device = linux::Device::open().map_err(|err| {
            eprintln!("camera open {err}");
            "Unavailable"
        })?;
        let source = device.source.clone();
        s.device = Some(device);
        self.session = Some(s);
        Ok((t, source))
    }
    fn check(&mut self, name: &str, t: Token) -> Outcome<&mut Session> {
        self.session
            .as_mut()
            .filter(|s| s.owner == name && s.t == t)
            .ok_or("Stale")
    }
    pub fn close(&mut self, name: &str, t: Token) -> Outcome<()> {
        self.check(name, t)?;
        self.session = None;
        Ok(())
    }
    pub fn frame(&mut self, name: &str, t: Token, shot: bool) -> Outcome<(u32, OwnedFd)> {
        let s = self.check(name, t)?;
        let (seq, rgb) = match s.device.as_ref().ok_or("Stopped")?.frame(s.angle, !shot) {
            Ok(v) => v,
            Err("Pending") => return Err("Pending"),
            Err(e) => {
                self.session = None;
                return Err(e);
            }
        };
        s.until = Instant::now() + Duration::from_secs(3);
        let preview = if shot {
            s.device = None;
            let _ = fs::remove_file(LIGHT);
            let (w, h) = if s.angle % 2 == 0 {
                (640, 480)
            } else {
                (480, 640)
            };
            let jpg = jpeg::encode(&rgb, w, h)?;
            s.photo = Some(jpg);
            s.until = Instant::now() + Duration::from_secs(60);
            let mut small = Vec::with_capacity(320 * 240 * 3);
            for row in rgb.chunks_exact(w as usize * 3).step_by(2) {
                for px in row.chunks_exact(6) {
                    small.extend_from_slice(&px[..3])
                }
            }
            small
        } else {
            rgb
        };
        let fd = data::seal(&preview).map_err(|_| "Limit")?;
        self.refresh();
        self.check(name, t)?;
        Ok((seq, fd))
    }
    pub fn confirm(&mut self, name: &str, t: Token) -> Outcome<(Token, u32)> {
        if self.photos.len() >= 10 {
            return Err("Limit");
        }
        let bytes = self.check(name, t)?.photo.take().ok_or("Invalid")?;
        self.session = None;
        self.id += 1;
        let next = (self.epoch, self.gen, self.id);
        let size = bytes.len() as u32;
        self.photos.push(Photo {
            owner: name.into(),
            t: next,
            until: Instant::now() + Duration::from_secs(60),
            bytes,
        });
        Ok((next, size))
    }
    pub fn release(&mut self, name: &str, t: Token) -> Outcome<()> {
        let i = self
            .photos
            .iter()
            .position(|p| p.owner == name && p.t == t)
            .ok_or("Stale")?;
        self.photos.swap_remove(i);
        Ok(())
    }
    pub fn read(&mut self, name: &str, (t, off, len): (Token, u32, u32)) -> Outcome<OwnedFd> {
        if !(1..=1048576).contains(&len) {
            return Err("Denied");
        }
        let p = self
            .photos
            .iter()
            .find(|p| p.owner == name && p.t == t)
            .ok_or("Stale")?;
        let bytes = p
            .bytes
            .get(off as usize..off as usize + len as usize)
            .ok_or("Invalid")?;
        let fd = data::seal(bytes).map_err(|_| "Limit")?;
        self.refresh();
        if !self.photos.iter().any(|p| p.t == t) {
            return Err("Stale");
        }
        Ok(fd)
    }
}
