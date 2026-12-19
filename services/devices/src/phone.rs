//! Diagnostic-only Android Framework transport. No Binder or Android runtime in Debian.
use crate::hal::*;
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::fs::{chown, PermissionsExt},
    time::{Duration, Instant},
};

fn ms() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) },
        0
    );
    t.tv_sec as u64 * 1000 + t.tv_nsec as u64 / 1000000
}
fn parse<T: std::str::FromStr>(s: &str) -> Result<T> {
    s.parse().map_err(|_| Error::Invalid)
}
struct Sample {
    seq: u64,
    at: u64,
    xyz: [f64; 3],
    battery: Battery,
}
fn decode(line: &str) -> Result<Sample> {
    let v: Vec<_> = line.split_ascii_whitespace().collect();
    if v.len() != 8 {
        return Err(Error::Invalid);
    }
    let xyz = [parse::<f64>(v[2])?, parse(v[3])?, parse(v[4])?];
    if !xyz.iter().all(|x| x.abs() <= 200.) {
        return Err(Error::Invalid);
    }
    let status = match v[7] {
        "1" => "Unknown",
        "2" => "Charging",
        "3" => "Discharging",
        "4" => "Not charging",
        "5" => "Full",
        _ => return Err(Error::Invalid),
    };
    let battery = Battery::parse(Some(v[5]), Some(v[6]), Some(status), 0)?;
    if battery.percent.is_none() {
        return Err(Error::Invalid);
    }
    Ok(Sample {
        seq: parse(v[0])?,
        at: parse(v[1])?,
        xyz,
        battery,
    })
}
fn put(key: &str, uid: u32, data: String) -> std::io::Result<()> {
    let path = format!("/run/phone/{key}");
    let tmp = format!("{path}.new");
    fs::write(&tmp, data)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400))?;
    chown(&tmp, Some(uid), None)?;
    fs::rename(tmp, path)
}
fn close(epoch: u64, seq: u64) {
    for k in ["sensor", "battery"] {
        let _ = fs::remove_file(format!("/run/phone/{k}"));
    }
    println!("V45 closed {epoch} frames={seq}");
}

pub fn listen() -> crate::Result<()> {
    let keys = fs::read_to_string("/etc/velox-phone")?;
    let mut tokens: std::collections::HashSet<_> = keys.lines().filter(|k| k.len() == 64).collect();
    let port = loop {
        if let Ok(p) = fs::File::open("/dev/vport0p1") {
            break p;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    println!("V45 ingress ready");
    let mut input = BufReader::new(port);
    let (mut epoch, mut seq, mut at, mut last) = (0u64, 0u64, 0u64, 0u64);
    let mut active = false;
    let mut window = Instant::now();
    let mut count = 0;
    let mut ring = std::collections::VecDeque::new();
    loop {
        let mut line = String::new();
        let n = input.by_ref().take(193).read_line(&mut line)?;
        if active && (n == 0 || line.starts_with("PAIR ")) {
            // Never carry an authenticated stream across EOF or a new handshake.
            close(epoch, seq);
            active = false;
        }
        if n == 0 {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        if n > 192 || !line.ends_with('\n') {
            return Err("oversize".into());
        }
        if window.elapsed() >= Duration::from_secs(1) {
            count = 0;
            window = Instant::now()
        }
        count += 1;
        if count > 64 {
            return Err("rate".into());
        }
        let now = ms();
        if let Some(token) = line.trim_end().strip_prefix("PAIR ") {
            if !tokens.remove(token) {
                println!("V45 rejected");
                continue;
            }
            epoch += 1;
            active = true;
            seq = 0;
            at = 0;
            last = now;
            ring.clear();
            println!("V45 paired {epoch}");
            continue;
        }
        if !active {
            continue;
        }
        let frame = match decode(&line) {
            Ok(f) if f.seq > seq && f.at > at && now - last < 1400 => f,
            _ => {
                active = false;
                close(epoch, seq);
                continue;
            }
        };
        seq = frame.seq;
        at = frame.at;
        last = now;
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        put(
            "battery",
            60011,
            format!("{epoch} {now}\n{}", fields[5..].join(" ")),
        )?;
        if ring.len() == 16 {
            ring.pop_front();
        }
        ring.push_back(fields[..5].join(" "));
        put(
            "sensor",
            60012,
            format!("{epoch} {now}\n{}", ring.make_contiguous().join("\n")),
        )?;
    }
}
pub struct Phone(pub &'static str);
impl Phone {
    fn load(&self) -> Result<(String, String, u64)> {
        let buf =
            fs::read_to_string(format!("/run/phone/{}", self.0)).map_err(|_| Error::Absent)?;
        let (head, body) = buf.split_once('\n').ok_or(Error::Invalid)?;
        let (id, t) = head.split_once(' ').ok_or(Error::Invalid)?;
        let age = ms().saturating_sub(parse(t)?);
        if age >= 1400 {
            return Err(Error::Offline);
        }
        Ok((id.into(), body.into(), age))
    }
    pub fn pump(&self, hub: &mut Hub) -> Result<()> {
        let (id, rows, _) = self.load()?;
        if hub.device.as_ref().is_none_or(|d| d.identity != id) {
            return Err(Error::Stale);
        }
        for row in rows.lines() {
            let s = decode(&format!("{row} 0 0 1"))?;
            hub.forward(s.seq, s.at, s.xyz)?;
        }
        Ok(())
    }
}
impl Backend for Phone {
    fn discover(&self) -> Result<Device> {
        Ok(Device {
            source: Source::Phone,
            identity: self.load()?.0,
            rates: if self.0 == "sensor" { vec![25] } else { vec![] },
        })
    }
    fn battery(&self, now: u64) -> Result<Battery> {
        let (_, fields, age) = self.load()?;
        let mut b = decode(&format!("1 1 0 0 0 {fields}"))?.battery;
        b.at = now.saturating_sub(age * 1000000);
        Ok(b)
    }
    fn acceleration(&self) -> Result<[f64; 3]> {
        Err(Error::Unsupported)
    }
}
#[test]
fn bounds() {
    for v in [
        "1 1 NaN 0 0 80 1 2",
        "1 1 0 0 0 101 0 1",
        "0",
        "1 1 0 0 0 0 4 1",
    ] {
        assert!(decode(v).is_err())
    }
    assert!(decode("1 1 0 0 -9.81 80 1 2").is_ok())
}
