//! A private, short-lived child per grant. Parent owns the signed package and session.
use super::{camera::client::View, data, hal::Token, OwnedFd, Result, API, PATH};
use std::io::{BufRead, Read, Write};
const AUDIO: Option<&str> = Some("org.velox.Audio1");
const NET: Option<&str> = Some("org.velox.Network1");
fn bytes(out: &mut impl Write, b: &[u8]) -> Result<()> {
    writeln!(out, "{}", b.len())?;
    out.write_all(b)?;
    Ok(())
}
pub fn run() -> Result<()> {
    let v = View::connect()?;
    let c = &v.0;
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    let mut token = None::<Token>;
    let mut response = None::<Vec<u8>>;
    let mut line = String::new();
    while input.read_line(&mut line)? > 0 {
        let args: Vec<_> = line.split_whitespace().collect();
        match args.as_slice() {
            ["audio", size] if token.is_none() => {
                let n = size.parse::<u32>()?;
                if !(46..=192044).contains(&n) {
                    return Err("size".into());
                }
                let mut b = vec![0; n as usize];
                input.read_exact(&mut b)?;
                let (e, g, _, _): (u64, u64, bool, u32) = c
                    .call_method(AUDIO, PATH, Some(API), "Describe", &())?
                    .body()
                    .deserialize()?;
                let t: Token = c
                    .call_method(AUDIO, PATH, Some(API), "Focus", &(e, g))?
                    .body()
                    .deserialize()?;
                c.call_method(
                    AUDIO,
                    PATH,
                    Some(API),
                    "Play",
                    &(t, n, 1u32, data::seal(&b)?),
                )?;
                token = Some(t);
                writeln!(out, "OK")?
            }
            [op @ ("Pause" | "Resume" | "Status" | "Stop")] => {
                let (n, _, vol, paused, running): (u64, u32, u32, bool, bool) = c
                    .call_method(AUDIO, PATH, Some(API), *op, &(token.ok_or("closed")?, 0u32))?
                    .body()
                    .deserialize()?;
                writeln!(out, "{n} {vol} {paused} {running}")?;
            }
            ["snapshot"] => {
                let (_, g, s, _): (u64, u64, String, u32) = c
                    .call_method(NET, PATH, Some(API), "Snapshot", &())?
                    .body()
                    .deserialize()?;
                writeln!(out, "{g} {s}")?
            }
            ["get", origin, path] if token.is_none() => {
                let (e, g, _, _): (u64, u64, String, u32) = c
                    .call_method(NET, PATH, Some(API), "Snapshot", &())?
                    .body()
                    .deserialize()?;
                token = Some(
                    c.call_method(NET, PATH, Some(API), "Get", &(e, g, *origin, *path, true))?
                        .body()
                        .deserialize()?,
                );
                writeln!(out, "OK")?
            }
            ["poll"] => {
                let t = token.ok_or("closed")?;
                if response.is_none() {
                    let state: String = c
                        .call_method(NET, PATH, Some(API), "Poll", &t)?
                        .body()
                        .deserialize()?;
                    if state == "Ready" {
                        let (status, n, fd): (u32, u32, OwnedFd) = c
                            .call_method(NET, PATH, Some(API), "Take", &t)?
                            .body()
                            .deserialize()?;
                        if status != 200 || n > 1048576 {
                            return Err("size".into());
                        }
                        response = Some(data::read(fd, n)?)
                    } else {
                        writeln!(out, "{state}")?
                    }
                }
                if let Some(b) = &response {
                    writeln!(out, "Ready {}", b.len())?
                }
            }
            ["read", off, len] => {
                let t = token.ok_or("closed")?;
                let (e, g, _, _): (u64, u64, String, u32) = c
                    .call_method(NET, PATH, Some(API), "Snapshot", &())?
                    .body()
                    .deserialize()?;
                if (e, g) != (t.0, t.1) {
                    return Err("stale".into());
                }
                let off = off.parse::<usize>()?;
                let len = len.parse::<usize>()?;
                let b = response.as_ref().ok_or("pending")?;
                bytes(
                    &mut out,
                    b.get(off..off.saturating_add(len).min(b.len()))
                        .ok_or("range")?,
                )?;
            }
            ["camera"] => {
                let (t, src) = v.open(0, true)?;
                token = Some(t);
                writeln!(out, "{src}")?
            }
            [cmd @ ("frame" | "shot")] => {
                let (_, b) = v.frame(token.ok_or("closed")?, *cmd == "shot")?;
                bytes(&mut out, &b)?;
            }
            ["retake"] => {
                v.end(token.ok_or("closed")?, "Retake")?;
                token = Some(v.open(0, true)?.0);
                writeln!(out, "OK")?
            }
            ["save"] => {
                let (id, n) = v.confirm(token.ok_or("closed")?)?;
                if n > 4194304 {
                    return Err("size".into());
                }
                writeln!(out, "{n}")?;
                let mut off = 0;
                while off < n {
                    let len = (n - off).min(1048576);
                    out.write_all(&v.read(id, off, len)?)?;
                    off += len
                }
                v.end(id, "Release")?;
            }
            _ => return Err("bad command".into()),
        }
        line.clear();
        out.flush()?;
    }
    Ok(())
}
