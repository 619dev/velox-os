//! Signed generation -> single-use native decision -> connection-scoped service token.
use super::*;
use std::{
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    process::{Child, Stdio},
};
const LOST: &str = "DISCONNECTED";
fn pairing(op: &str) -> Check<Option<u32>> {
    if !cfg!(feature = "phone-lab")
        || !matches!(op, "audio.play" | "network.observe" | "camera.capture")
    {
        return Ok(None);
    }
    match fs::read_to_string("/run/m6/mode") {
        Ok(body) => {
            let (active, epoch) = body.split_once(' ').ok_or(LOST)?;
            let epoch = epoch.parse::<u32>().map_err(|_| LOST)?;
            ensure(epoch > 0, LOST)?;
            Ok((active == op).then_some(epoch))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(LOST),
    }
}
struct Link {
    child: Option<Child>,
    epoch: Option<u32>,
    io: BufReader<UnixStream>,
}
impl Drop for Link {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
impl Link {
    fn new(op: &str, epoch: Option<u32>) -> Check<Self> {
        let camera = op == "camera.capture";
        #[cfg(feature = "phone-lab")]
        if let Some(id) = epoch {
            let mut a = UnixStream::connect("/run/m6/control").map_err(|_| LOST)?;
            a.set_read_timeout(Some(Duration::from_secs(3))).disk()?;
            a.set_write_timeout(Some(Duration::from_secs(1))).disk()?;
            writeln!(a, "{id}").map_err(|_| LOST)?;
            return Ok(Self {
                child: None,
                epoch,
                io: BufReader::new(a),
            });
        }
        let (a, b) = UnixStream::pair().disk()?;
        a.set_read_timeout(Some(Duration::from_secs(3))).disk()?;
        a.set_write_timeout(Some(Duration::from_secs(1))).disk()?;
        let input: std::os::fd::OwnedFd = b.try_clone().disk()?.into();
        let output: std::os::fd::OwnedFd = b.into();
        let uid = if camera { 61002 } else { 60001 };
        let child = Command::new("/usr/bin/velox-normal")
            .arg("delegate")
            .uid(uid)
            .gid(uid)
            .env_clear()
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .spawn()
            .map_err(|_| "UNAVAILABLE")?;
        Ok(Self {
            child: Some(child),
            epoch,
            io: BufReader::new(a),
        })
    }
    fn call(&mut self, cmd: &str, data: &[u8]) -> Check<String> {
        let sock = self.io.get_mut();
        writeln!(sock, "{cmd}").map_err(|_| LOST)?;
        sock.write_all(data).map_err(|_| LOST)?;
        let mut line = String::new();
        (&mut self.io)
            .take(256)
            .read_line(&mut line)
            .map_err(|_| LOST)?;
        ensure(line.ends_with('\n'), LOST)?;
        Ok(line.trim().into())
    }
    fn bytes(&mut self, cmd: &str, max: usize) -> Check<Vec<u8>> {
        let n = self.call(cmd, &[])?.parse().map_err(|_| LOST)?;
        ensure(n <= max, LIMIT)?;
        let mut b = vec![0; n];
        self.io.read_exact(&mut b).map_err(|_| LOST)?;
        Ok(b)
    }
}
struct Pending {
    epoch: Option<u32>,
    op: String,
    cmd: String,
    wav: Vec<u8>,
    name: String,
    link: Option<Link>,
    still: Option<Vec<u8>>,
    source: String,
}
pub(super) struct Grant {
    link: Link,
    op: String,
    start: Instant,
}
#[derive(Default)]
pub(super) struct Media {
    pub grants: BTreeMap<String, Grant>,
    ask: Option<Pending>,
}
impl Media {
    pub fn active(&self) -> bool {
        self.ask.is_some() || !self.grants.is_empty()
    }
    pub fn expire(&mut self) {
        self.grants.retain(|_, g| {
            g.start.elapsed() < Duration::from_secs(60)
                && match &mut g.link.child {
                    Some(child) => matches!(child.try_wait(), Ok(None)),
                    None => g.link.epoch.is_some() && pairing(&g.op) == Ok(g.link.epoch),
                }
        })
    }
    fn find(&mut self, h: &str, op: &str) -> Check<&mut Link> {
        let grant = self.grants.get_mut(h).ok_or(OLD)?;
        ensure(
            grant.op == op && grant.start.elapsed() < Duration::from_secs(60),
            OLD,
        )?;
        Ok(&mut grant.link)
    }
}
pub(super) fn dispatch(
    s: &mut Session,
    a: &App,
    msg: &Value,
    op: &str,
    p: &Value,
    pixels: &mut Vec<u8>,
) -> Option<Check<Value>> {
    if !(op.starts_with("audio.")
        || op.starts_with("network.")
        || op == "native.frame"
        || op == "camera.capture"
        || op == "decision" && s.media.ask.is_some())
    {
        return None;
    }
    let result = process(s, a, msg, op, p, pixels);
    if result.is_err() && matches!(op, "decision" | "native.frame") {
        s.media.ask = None;
        s.pending = None
    }
    Some(result)
}
fn process(
    s: &mut Session,
    a: &App,
    msg: &Value,
    op: &str,
    p: &Value,
    pixels: &mut Vec<u8>,
) -> Check<Value> {
    if op == "native.frame" {
        let ask = s.media.ask.as_mut().ok_or(OLD)?;
        *pixels = if let Some(still) = &ask.still {
            still.clone()
        } else {
            ask.link.as_mut().ok_or(OLD)?.bytes("frame", 230400)?
        };
        return Ok(Value::Null);
    }
    if op == "decision" {
        return decide(s, a, string(p, "choice")?);
    }
    let cap = match op {
        "audio.play" => "audio.playback",
        "network.observe" => "network.observe",
        "network.get" => "network.request",
        "camera.capture" => "camera.capture",
        _ => "",
    };
    if !cap.is_empty() {
        ensure(a.permissions.iter().any(|x| x == cap), "NOT_DECLARED")?;
        ensure(!s.media.grants.values().any(|g| g.op == op), BUSY)?;
        ensure(s.media.grants.len() < 4 && s.handles.len() < 10, BUSY)?;
        let mut ask = Pending {
            epoch: pairing(op)?,
            op: op.into(),
            cmd: String::new(),
            name: a.name.clone(),
            wav: vec![],
            link: None,
            still: None,
            source: String::new(),
        };
        let m = Manifest::parse(&fs::read(a.dir().join(MAN)).disk()?)?;
        let mut prompt = op.to_string();
        match op {
            "audio.play" => {
                let path = string(p, "resource")?;
                let r = m
                    .resources
                    .iter()
                    .find(|r| r.path == path && r.media_type == "audio/wav")
                    .ok_or("NOT_DECLARED")?;
                ask.wav = fs::read(a.dir().join(path)).disk()?;
                ensure(digest(&ask.wav) == r.sha256, OFF)?;
                ask.cmd = format!("audio {}", ask.wav.len())
            }
            "network.get" => {
                let origin = string(p, "origin")?;
                let path = string(p, "path")?;
                ensure(m.origins.iter().any(|v| v == origin), "NOT_DECLARED")?;
                ensure(
                    path.starts_with('/')
                        && path.len() <= 256
                        && path[1..]
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
                    ARG,
                )?;
                ask.cmd = format!("get {origin} {path}");
                prompt = format!("network.get {origin}");
            }
            "network.observe" => {
                ensure(*p == json!({}), ARG)?;
                ask.cmd = "snapshot".into()
            }
            _ => ensure(*p == json!({}), ARG)?,
        }
        s.request(op, true, true, msg["activation"] == true, true)?;
        s.media.ask = Some(ask);
        return Ok(json!({"app":a.name,"id":a.id,"prompt":prompt}));
    }
    let h = string(p, "handle")?;
    let kind = match op {
        "audio.pause" | "audio.resume" | "audio.status" | "audio.stop" => "audio.play",
        "network.snapshot" | "network.unwatch" => "network.observe",
        "network.poll" | "network.read" | "network.cancel" => "network.get",
        _ => return Err("UNSUPPORTED"),
    };
    let link = s.media.find(h, kind)?;
    match op {
        "audio.stop" | "network.unwatch" | "network.cancel" => {
            s.media.grants.remove(h);
            Ok(Value::Null)
        }
        "audio.pause" | "audio.resume" | "audio.status" => {
            let r = link.call(
                match op {
                    "audio.pause" => "Pause",
                    "audio.resume" => "Resume",
                    _ => "Status",
                },
                &[],
            )?;
            let parts: Vec<_> = r.split_whitespace().collect();
            ensure(parts.len() == 4, LOST)?;
            Ok(
                json!({"frames":parts[0].parse::<u64>().map_err(|_|LOST)?,"volume":parts[1].parse::<u32>().map_err(|_|LOST)?,"paused":parts[2]=="true","playing":parts[3]=="true"}),
            )
        }
        "network.snapshot" => {
            let r = link.call("snapshot", &[])?;
            let source = if link.child.is_none() {
                "Phone"
            } else {
                "Guest"
            };
            let (g, state) = r.split_once(' ').ok_or(LOST)?;
            Ok(json!({"source":source,"generation":g,"state":state,"metered":null}))
        }
        "network.poll" => {
            let state = link.call("poll", &[])?;
            if let Some(n) = state.strip_prefix("Ready ") {
                Ok(json!({"ready":true,"status":200,"size":n.parse::<u32>().map_err(|_|LOST)?}))
            } else if matches!(state.as_str(), "Pending" | "Headers") {
                Ok(json!({"ready":false}))
            } else {
                s.media.grants.remove(h);
                Err(if state == "Limit" {
                    "LIMIT_EXCEEDED"
                } else {
                    "UNAVAILABLE"
                })
            }
        }
        "network.read" => {
            let off = p["offset"].as_u64().ok_or(ARG)?;
            let len = p["length"].as_u64().ok_or(ARG)?;
            ensure(off <= 1048576 && (1..=12000).contains(&len), ARG)?;
            let b = link.bytes(&format!("read {off} {len}"), 12000)?;
            Ok(json!({"bytes":b}))
        }
        _ => Err(ARG),
    }
}
fn decide(s: &mut Session, a: &App, choice: &str) -> Check<Value> {
    let mut ask = s.media.ask.take().ok_or(OLD)?;
    let (op, start) = s.pending.take().ok_or(OLD)?;
    ensure(
        op == ask.op && start.elapsed() < Duration::from_secs(120),
        "TIMEOUT",
    )?;
    s.last = format!("{op} {choice}");
    if choice == "cancel" {
        return Err("CANCELLED");
    }
    ensure(pairing(&op)? == ask.epoch, LOST)?;
    let h = token()?;
    let reply = if op == "camera.capture" {
        let link = match ask.link.take() {
            None => {
                ensure(choice == "allow", "DENIED")?;
                let mut l = Link::new(&op, ask.epoch)?;
                ask.source = l.call("camera", &[])?;
                l
            }
            Some(mut l) if ask.still.is_none() => {
                ensure(choice == "allow", "CANCELLED")?;
                ask.still = Some(l.bytes("shot", 230400)?);
                l
            }
            Some(mut l) if choice == "deny" => {
                l.call("retake", &[])?;
                ask.still = None;
                l
            }
            Some(mut l) => {
                ensure(choice == "allow", ARG)?;
                let b = l.bytes("save", 4 * M)?;
                let n = b.len();
                #[cfg(feature = "phone-lab")]
                if l.child.is_none() {
                    eprintln!("M56 confirmed bytes={n} sha256={}", digest(&b));
                }
                s.handles.insert(h.clone(), (Instant::now(), b));
                audit(s, a, &op, &h)?;
                return Ok(
                    json!({"handle":h,"name":"Photo.jpg","mime":"image/jpeg","size":n,"expiresInMs":60000}),
                );
            }
        };
        let prompt = format!(
            "camera.{} {}",
            if ask.still.is_some() {
                "review"
            } else {
                "live"
            },
            ask.source
        );
        let response = json!({"app":ask.name,"prompt":prompt});
        ask.link = Some(link);
        s.media.ask = Some(ask);
        s.pending = Some((op, start));
        return Ok(response);
    } else {
        ensure(choice == "allow", "DENIED")?;
        let mut link = Link::new(&op, ask.epoch)?;
        link.call(&ask.cmd, &ask.wav)?;
        s.media.grants.insert(
            h.clone(),
            Grant {
                link,
                op: op.clone(),
                start: Instant::now(),
            },
        );
        json!({"handle":h,"expiresInMs":60000})
    };
    audit(s, a, &op, &h)?;
    Ok(reply)
}
#[cfg(not(feature = "replay-test"))]
fn audit(_: &mut Session, _: &App, _: &str, _: &str) -> Check<()> {
    Ok(())
}
#[cfg(feature = "replay-test")]
fn audit(s: &mut Session, a: &App, op: &str, h: &str) -> Check<()> {
    use std::sync::{LazyLock, Mutex};
    static IDS: LazyLock<Mutex<BTreeMap<(String, String), String>>> =
        LazyLock::new(Default::default);
    let mut map = IDS.lock().map_err(|_| OFF)?;
    map.insert((a.id.clone(), op.into()), h.into());
    for ((other, k), foreign) in map.iter() {
        if other != &a.id && k == op {
            for _ in 0..20 {
                if op == "camera.capture" {
                    ensure(s.bytes(foreign).is_err(), OFF)?
                } else {
                    ensure(s.media.find(foreign, op).is_err(), OFF)?
                }
            }
            eprintln!("M55 isolated {} {op} 20", a.id)
        }
    }
    Ok(())
}
