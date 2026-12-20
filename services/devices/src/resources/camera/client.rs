//! Native shell helper. The untrusted application never obtains this connection.
use super::super::{data, hal::Token, Connection, OwnedFd, Result, API, BUS, PATH};
use std::{
    io::{Read, Write},
    thread,
    time::{Duration, Instant},
};
const NAME: Option<&str> = Some("org.velox.Camera1");
pub struct View(pub Connection);
impl View {
    pub fn connect() -> Result<Self> {
        Ok(Self(
            zbus::blocking::connection::Builder::address(BUS)?.build()?,
        ))
    }
    pub fn discover(&self) -> Result<(u64, u64, bool, bool)> {
        Ok(self
            .0
            .call_method(NAME, PATH, Some(API), "Discover", &())?
            .body()
            .deserialize()?)
    }
    pub fn open(&self, angle: u32, allow: bool) -> Result<(Token, String)> {
        let (e, g, _, _) = self.discover()?;
        Ok(self
            .0
            .call_method(NAME, PATH, Some(API), "Open", &(e, g, angle, allow))?
            .body()
            .deserialize()?)
    }
    pub fn frame(&self, t: Token, shot: bool) -> Result<(u32, Vec<u8>)> {
        let start = Instant::now();
        loop {
            match self.0.call_method(
                NAME,
                PATH,
                Some(API),
                if shot { "Shutter" } else { "Preview" },
                &t,
            ) {
                Ok(reply) => {
                    let (seq, fd): (u32, OwnedFd) = reply.body().deserialize()?;
                    return Ok((seq, data::read(fd, 230400)?));
                }
                Err(zbus::Error::MethodError(_, Some(e), _))
                    if e == "Pending" && start.elapsed() < Duration::from_secs(2) =>
                {
                    thread::sleep(Duration::from_millis(8))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    pub fn end(&self, t: Token, op: &str) -> Result<()> {
        self.0.call_method(NAME, PATH, Some(API), op, &t)?;
        Ok(())
    }
    pub fn confirm(&self, t: Token) -> Result<(Token, u32)> {
        Ok(self
            .0
            .call_method(NAME, PATH, Some(API), "Confirm", &t)?
            .body()
            .deserialize()?)
    }
    pub fn read(&self, t: Token, off: u32, len: u32) -> Result<Vec<u8>> {
        let fd: OwnedFd = self
            .0
            .call_method(NAME, PATH, Some(API), "Photo", &(t, off, len))?
            .body()
            .deserialize()?;
        Ok(data::read(fd, len)?)
    }
    pub fn save(&self, t: Token, path: &std::path::Path) -> Result<()> {
        let (id, n) = self.confirm(t)?;
        if !(1..=4194304).contains(&n) {
            return Err("size".into());
        }
        let mut data = Vec::new();
        while data.len() < n as usize {
            let off = data.len() as u32;
            data.extend(self.read(id, off, (n - off).min(1048576))?)
        }
        self.end(id, "Release")?;
        let mut f = tempfile_write(path, &data)?;
        f.flush()?;
        Ok(())
    }
}
fn tempfile_write(path: &std::path::Path, data: &[u8]) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("new");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    std::fs::File::open(path.parent().unwrap())?.sync_all()?;
    Ok(f)
}
pub fn ui() -> Result<()> {
    let c = View::connect()?;
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut t = None;
    let mut cmd = [0u8; 1];
    while input.read_exact(&mut cmd).is_ok() {
        match cmd[0] {
            0..=3 => {
                if let Some(old) = t.take() {
                    c.end(old, "Retake")?
                }
                let (token, source) = c.open(cmd[0] as u32, true)?;
                t = Some(token);
                out.write_all(&[if source == "Vivid" { 1 } else { 2 }])?;
            }
            4 | 5 => {
                let (seq, pixels) = c.frame(t.ok_or("closed")?, cmd[0] == 5)?;
                out.write_all(&seq.to_le_bytes())?;
                out.write_all(&pixels)?;
            }
            6 => {
                c.save(
                    t.ok_or("closed")?,
                    std::path::Path::new("/var/lib/velox-camera/photo.jpg"),
                )?;
                out.write_all(&[1])?;
                out.flush()?;
                break;
            }
            _ => {
                if let Some(old) = t {
                    c.end(old, "Close")?
                }
                break;
            }
        }
        out.flush()?;
    }
    Ok(())
}
