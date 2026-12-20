use super::{manager, register, shutdown, Result, STOP};
use std::{
    env, fs,
    sync::{atomic::Ordering, mpsc},
    time::{Duration, Instant},
};
use zbus::{
    blocking::{fdo::DBusProxy, Connection},
    message::Type,
    zvariant::OwnedFd,
    Message,
};
mod audio;
mod camera;
mod data;
pub(super) mod delegate;
mod hal;
mod net;
#[cfg(feature = "diagnostic")]
mod probe;
#[cfg(test)]
mod tests;
use hal::{Hub, Kind, Token};
const BUS: &str = "unix:path=/run/velox-resbus/control";
const API: &str = "org.velox.Resource1";
const PATH: &str = "/org/velox/Resource1";

trait Backend {
    fn present(&self) -> bool;
    fn output(&self, _size: u32) -> hal::Outcome<Vec<u8>> {
        Err("Unavailable")
    }
    fn play(&self, _bytes: &[u8]) -> hal::Outcome<u32> {
        Err("Unavailable")
    }
}
struct Absent;
impl Backend for Absent {
    fn present(&self) -> bool {
        false
    }
}

#[cfg(feature = "diagnostic")]
struct Controlled(Kind);
#[cfg(feature = "diagnostic")]
impl Backend for Controlled {
    fn present(&self) -> bool {
        !std::path::Path::new(&format!("/run/absent-{}", self.0.spec().0)).exists()
    }
    fn output(&self, size: u32) -> hal::Outcome<Vec<u8>> {
        match self.0 {
            Kind::Audio => Err("Unsupported"),
            Kind::Network => Ok(b"Velox05!"
                .iter()
                .copied()
                .cycle()
                .take(size as usize)
                .collect()),
            Kind::Camera => Ok((0..size)
                .map(|i| {
                    if i % 2 == 1 {
                        128
                    } else {
                        16 + ((i / 160) % 8) as u8 * 28
                    }
                })
                .collect()),
        }
    }
    fn play(&self, bytes: &[u8]) -> hal::Outcome<u32> {
        Ok(bytes.iter().map(|&b| u32::from(b)).sum())
    }
}
struct LinuxAudio;
impl Backend for LinuxAudio {
    fn present(&self) -> bool {
        audio::present()
    }
}
struct Service {
    camera: Option<camera::Camera>,
    network: Option<net::Net>,
    player: audio::Player,
    hub: Hub,
    backend: Box<dyn Backend>,
    conn: Connection,
}
impl Service {
    fn refresh(&mut self) {
        if let Some(cam) = &mut self.camera {
            cam.refresh()
        }
        if let Some(n) = &mut self.network {
            n.refresh()
        }
        let online = self.backend.present();
        if !online {
            self.player.clear()
        }
        self.hub.tick(online, Instant::now())
    }
    fn dispatch(&mut self, m: Message) -> Result<()> {
        let h = m.header();
        let Some(sender) = h.sender() else {
            return Ok(());
        };
        let owner = sender.as_str();
        if h.message_type() == Type::Signal
            && owner == "org.freedesktop.DBus"
            && h.interface()
                .is_some_and(|x| x.as_str() == "org.freedesktop.DBus")
            && h.member().is_some_and(|x| x.as_str() == "NameOwnerChanged")
        {
            let (name, _, next): (String, String, String) = m.body().deserialize()?;
            if next.is_empty() {
                self.player.gone(&name);
                if let Some(cam) = &mut self.camera {
                    cam.gone(&name)
                }
                if let Some(n) = &mut self.network {
                    n.gone(&name)
                }
                self.hub.gone(&name)
            }
            return Ok(());
        }
        if h.message_type() != Type::MethodCall {
            return Ok(());
        }
        self.refresh();
        let deny = |s: &str| {
            let _ = self.conn.reply_error(&h, "org.velox.ResourceError", &s);
        };
        if !h.path().is_some_and(|x| x.as_str() == PATH)
            || !h.interface().is_some_and(|x| x.as_str() == API)
            || !matches!(
                DBusProxy::new(&self.conn)?.get_connection_unix_user(sender.clone().into()),
                Ok(uid) if uid==if self.camera.is_some(){61002}else{60001}
            )
        {
            deny("Denied");
            return Ok(());
        }
        let method = h.member().map(|x| x.as_str()).unwrap_or("");
        let body = m.body();
        macro_rules! parse {
            ($t:ty) => {
                match body.deserialize::<$t>() {
                    Ok(v) => v,
                    Err(_) => {
                        deny("Invalid");
                        return Ok(());
                    }
                }
            };
        }
        macro_rules! checked {
            ($v:expr) => {
                match $v {
                    Ok(v) => v,
                    Err(e) => {
                        deny(e);
                        return Ok(());
                    }
                }
            };
        }
        if let Some(cam) = &mut self.camera {
            macro_rules! reply {
                ($v:expr) => {{
                    let v = $v;
                    if self.conn.reply(&h, &v).is_err() {
                        cam.gone(owner)
                    }
                }};
            }
            match method {
                "Discover" => reply!(cam.info()),
                "Open" => reply!(checked!(cam.open(owner, parse!((u64, u64, u32, bool))))),
                "Preview" | "Shutter" => reply!(checked!(cam.frame(
                    owner,
                    parse!(Token),
                    method == "Shutter"
                ))),
                "Confirm" => reply!(checked!(cam.confirm(owner, parse!(Token)))),
                "Release" => {
                    checked!(cam.release(owner, parse!(Token)));
                    reply!(true);
                }
                "Photo" => reply!(checked!(cam.read(owner, parse!((Token, u32, u32))))),
                "Close" | "Lock" | "Preempt" | "Retake" => {
                    checked!(cam.close(owner, parse!(Token)));
                    reply!(true);
                }
                _ => deny("Unsupported"),
            }
            return Ok(());
        }
        let now = Instant::now();
        if let Some(n) = &mut self.network {
            match method {
                "Snapshot" => {
                    let _ = self.conn.reply(&h, &n.info());
                }
                "Get" => {
                    let t = checked!(n.start(owner, parse!((u64, u64, String, String, bool))));
                    if self.conn.reply(&h, &t).is_err() {
                        let _ = n.cancel(owner, t);
                    }
                }
                "Poll" => {
                    let s = checked!(n.status(owner, parse!(Token)));
                    let _ = self.conn.reply(&h, &s);
                }
                "Take" => {
                    let reply = checked!(n.read(owner, parse!(Token)));
                    let _ = self.conn.reply(&h, &reply);
                }
                "Cancel" | "Revoke" | "Background" => {
                    checked!(n.cancel(owner, parse!(Token)));
                    let _ = self.conn.reply(&h, &true);
                }
                _ => deny("Unsupported"),
            }
            return Ok(());
        }
        let native = self.hub.kind == Kind::Audio && !cfg!(feature = "diagnostic");
        match method {
            "Focus" if native => {
                let (e, g) = parse!((u64, u64));
                if !self.hub.online || (e, g) != (self.hub.epoch, self.hub.generation) {
                    deny("Unavailable");
                    return Ok(());
                }
                let t = checked!(self.player.focus(owner, e, g));
                if self.conn.reply(&h, &t).is_err() {
                    self.player.clear()
                }
            }
            "Play" if native => {
                let (t, size, n, fd) = parse!((Token, u32, u32, OwnedFd));
                checked!(self.player.check(owner, t));
                checked!(self.player.play(fd, size, n));
                let _ = self.conn.reply(&h, &true);
            }
            "Pause" | "Resume" | "Stop" | "Revoke" | "Volume" | "Status" if native => {
                let (t, v) = parse!((Token, u32));
                checked!(self.player.check(owner, t));
                if method != "Status" {
                    checked!(self.player.control(method, v));
                }
                let _ = self.conn.reply(&h, &self.player.status());
            }
            "Begin" | "Write" if native => deny("Unsupported"),
            "Describe" => {
                let _ = self.conn.reply(
                    &h,
                    &(
                        self.hub.epoch,
                        self.hub.generation,
                        self.hub.online,
                        if native {
                            u32::from(self.player.running())
                        } else {
                            self.hub.active()
                        },
                    ),
                );
            }
            "Begin" => {
                let token = checked!(self.hub.begin(owner, parse!(hal::Request), now));
                if self.conn.reply(&h, &token).is_err() {
                    self.hub.gone(owner)
                }
            }
            "Cancel" => {
                checked!(self.hub.take(owner, parse!(Token), now));
                let _ = self.conn.reply(&h, &true);
            }
            "Write" if self.hub.kind == Kind::Audio => {
                let (t, fd) = parse!((Token, OwnedFd));
                let l = checked!(self.hub.take(owner, t, now));
                let bytes = checked!(data::read(fd, l.size));
                if !self.backend.present() || !self.hub.valid(&l, Instant::now()) {
                    deny("Expired");
                    return Ok(());
                }
                let sum = checked!(self.backend.play(&bytes));
                let _ = self.conn.reply(&h, &sum);
            }
            "Read" if self.hub.kind != Kind::Audio => {
                let l = checked!(self.hub.take(owner, parse!(Token), now));
                let bytes = checked!(self.backend.output(l.size));
                if bytes.len() != l.size as usize {
                    deny("Invalid");
                    return Ok(());
                }
                let fd = checked!(data::seal(&bytes).map_err(|_| "Limit"));
                if !self.backend.present() || !self.hub.valid(&l, Instant::now()) {
                    deny("Expired");
                    return Ok(());
                }
                let _ = self.conn.reply(&h, &fd);
            }
            _ => deny("Unsupported"),
        }
        Ok(())
    }
}
pub fn run(args: &[String]) -> Result<()> {
    let kind = [Kind::Audio, Kind::Network, Kind::Camera]
        .into_iter()
        .find(|k| Some(k.spec().0) == args.first().map(String::as_str))
        .ok_or("unknown resource")?;
    if kind == Kind::Camera && args.get(1).map(String::as_str) == Some("view") {
        return camera::client::ui();
    }
    if kind == Kind::Network && args.len() == 4 && args[1] == "fetch" {
        if fs::metadata("/proc/self")?.uid() != kind.spec().2 {
            return Err("wrong worker user".into());
        }
        net::worker(args)
    }
    #[cfg(feature = "diagnostic")]
    if args.len() > 1 {
        return probe::run(kind, args);
    }
    let (key, name, uid, _, _) = kind.spec();
    if fs::metadata("/proc/self")?.uid() != uid {
        return Err("wrong service user".into());
    }
    use std::os::unix::fs::MetadataExt;
    shutdown::install()?;
    let id = env::var("INVOCATION_ID")?;
    let epoch = u64::from_str_radix(&id[..16], 16)?;
    let (conn, rx) = register(BUS, name)?;
    let mut svc = Service {
        camera: (kind == Kind::Camera && !cfg!(feature = "diagnostic"))
            .then(|| camera::Camera::new(epoch)),
        network: (kind == Kind::Network && !cfg!(feature = "diagnostic"))
            .then(|| net::Net::new(epoch)),
        player: audio::Player::default(),
        hub: Hub::new(kind, epoch),
        backend: if kind == Kind::Audio {
            Box::new(LinuxAudio)
        } else {
            Box::new(Absent)
        },
        conn,
    };
    #[cfg(feature = "diagnostic")]
    {
        svc.backend = Box::new(Controlled(kind));
    }
    svc.refresh();
    fs::write(format!("/run/velox-{key}/marker"), epoch.to_string())?;
    manager(&format!(
        "READY=1\nSTATUS={key} available={}",
        svc.hub.online
    ))?;
    let mut beat = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        svc.refresh();
        svc.player.pump();
        match rx.recv_timeout(Duration::from_millis(if svc.player.running() {
            10
        } else {
            100
        })) {
            Ok(m) => svc.dispatch(m?)?,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(_) => return Err("bus disconnected".into()),
        }
        if beat.elapsed() >= Duration::from_millis(700) {
            manager("WATCHDOG=1")?;
            beat = Instant::now();
        }
    }
    manager("STOPPING=1")?;
    svc.conn.release_name(name)?;
    Ok(())
}
