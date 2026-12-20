//! Service control plane. Only the diagnostic build contains the test source.
use std::{
    env, fs, io,
    os::linux::net::SocketAddrExt,
    os::unix::net::{SocketAddr, UnixDatagram},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use zbus::{
    blocking::{connection::Builder, fdo::DBusProxy, Connection, MessageIterator},
    message::Type,
    MatchRule, Message,
};

#[path = "../../../tools/04-m1/src/types.rs"]
pub mod types;
#[path = "../../../tools/04-m1/src/wire.rs"]
mod wire;
// Only synchronous v1 calls are exposed, so there is no delayed response route.
mod transport {
    pub type Route = ();
}
mod hal;
mod linux;
#[cfg(feature = "diagnostic")]
mod phone;
#[cfg(feature = "diagnostic")]
mod probe;
mod proxy;
mod resources;
mod runtime;
mod shutdown;
#[cfg(feature = "diagnostic")]
mod soak;
#[cfg(feature = "diagnostic")]
use std::path::Path;
const ADDRESS: &str = "unix:path=/run/velox-bus/control";
const PATH: &str = "/org/velox/Device1";
const API: &str = "org.velox.Device1";
static STOP: AtomicBool = AtomicBool::new(false);
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Copy, Clone)]
struct Device {
    key: &'static str,
    name: &'static str,
    uid: u32,
    #[cfg(feature = "diagnostic")]
    peer: &'static str,
}
const BAT: Device = Device {
    key: "battery",
    name: "org.velox.Battery1",
    uid: 60011,
    #[cfg(feature = "diagnostic")]
    peer: "sensor",
};
const ACC: Device = Device {
    key: "sensor",
    name: "org.velox.Sensor1",
    uid: 60012,
    #[cfg(feature = "diagnostic")]
    peer: "battery",
};
fn device(key: &str) -> Result<Device> {
    [BAT, ACC]
        .into_iter()
        .find(|d| d.key == key)
        .ok_or_else(|| "unknown service".into())
}
fn connect() -> zbus::Result<Connection> {
    Builder::address(ADDRESS)?.max_queued(64).build()
}
fn manager(data: &str) -> io::Result<()> {
    let dst = env::var("NOTIFY_SOCKET").map_err(|_| io::Error::other("notify socket missing"))?;
    let s = UnixDatagram::unbound()?;
    if let Some(abstract_name) = dst.strip_prefix('@') {
        s.send_to_addr(
            data.as_bytes(),
            &SocketAddr::from_abstract_name(abstract_name.as_bytes())?,
        )?;
    } else {
        s.send_to(data.as_bytes(), dst)?;
    }
    Ok(())
}
fn epoch() -> Result<u32> {
    let id = env::var("INVOCATION_ID")?;
    Ok(u32::from_str_radix(id.get(..8).ok_or("missing epoch")?, 16)?.max(1))
}
struct Service {
    d: Device,
    state: wire::State,
    rt: runtime::Runtime,
    conn: Connection,
}
impl Service {
    fn dispatch(&mut self, m: Message) -> Result<()> {
        let h = m.header();
        let Some(sender) = h.sender() else {
            return Ok(());
        };
        if h.message_type() == Type::Signal
            && sender.as_str() == "org.freedesktop.DBus"
            && h.member().is_some_and(|v| v.as_str() == "NameOwnerChanged")
        {
            let (name, _, next): (String, String, String) = m.body().deserialize()?;
            if next.is_empty() && self.state.sessions.contains_key(&name) {
                self.rt.hub.release(&name);
                self.state.gone(&name);
                println!(
                    "V42 event=release service={} leases={}",
                    self.d.key,
                    self.state.sessions.len()
                );
            }
            return Ok(());
        }
        if h.message_type() != Type::MethodCall {
            return Ok(());
        }
        let deny = |why: &'static str| {
            let _ = self.conn.reply_error(&h, why, &"rejected");
        };
        if h.path().map(|x| x.as_str()) != Some(PATH)
            || h.interface().map(|x| x.as_str()) != Some(API)
        {
            deny("org.velox.Invalid");
            return Ok(());
        }
        let Ok(uid) = DBusProxy::new(&self.conn)?.get_connection_unix_user(sender.clone().into())
        else {
            return Ok(());
        };
        #[cfg(feature = "diagnostic")]
        let lab = (60021..=60029).contains(&uid) && Path::new("/etc/velox-soak").exists();
        #[cfg(not(feature = "diagnostic"))]
        let lab = false;
        if !lab && ![60001, 60002].contains(&uid) {
            deny("org.velox.Denied");
            return Ok(());
        }
        self.rt.refresh();
        match h.member().map(|x| x.as_str()) {
            Some("Describe") => {
                let _ = self.conn.reply(
                    &h,
                    &(
                        self.state.epoch,
                        self.rt.hub.device.is_some(),
                        self.state.sessions.len() as u32,
                    ),
                );
            }
            Some("Invoke") => {
                let body = m.body();
                let Ok(raw) = body.deserialize::<&[u8]>() else {
                    deny("org.velox.Invalid");
                    return Ok(());
                };
                if wire::decode(raw) == 0 && !matches!(raw[2], 0 | 2 | 6) {
                    deny("org.velox.Invalid");
                    return Ok(());
                }
                // Diagnostic accounts use the same per-UID v1 session and HAL quotas.
                #[cfg(feature = "diagnostic")]
                if lab
                    && raw.len() == 32
                    && wire::decode(raw) == 0
                    && raw[2] == 0
                    && wire::word(raw, 2) == uid - 60000
                    && self.state.sessions.len() < 16
                {
                    self.state
                        .sessions
                        .entry(sender.to_string())
                        .or_insert_with(|| wire::Session {
                            app: uid - 60000,
                            ..Default::default()
                        });
                }
                let mut out = self.state.handle(
                    sender.as_str(),
                    uid,
                    (),
                    raw[..raw.len().min(types::MAX + 1)].to_vec(),
                );
                let (_, r) = out.pop().ok_or("missing terminal")?;
                let mut r = r;
                if r[3] == 0 && r[2] == 6 {
                    self.rt.hub.release(sender.as_str());
                }
                if r[3] == 0 && r[2] == 2 {
                    if self.d.key == "sensor" {
                        let Ok(v) = self.rt.acceleration() else {
                            deny("org.velox.Unavailable");
                            return Ok(());
                        };
                        r.resize(44, 0);
                        wire::put(&mut r, 7, 44);
                        wire::put(&mut r, 6, 3);
                        for (i, x) in v.into_iter().enumerate() {
                            wire::put(&mut r, 8 + i, (x * 1000.).round() as i32 as u32)
                        }
                    } else {
                        let Ok(Some(v)) = self.rt.battery().map(|b| b.percent) else {
                            deny("org.velox.Unavailable");
                            return Ok(());
                        };
                        wire::put(&mut r, 6, v.into());
                    }
                }
                let _ = self.conn.reply(&h, &r);
            }
            Some(op @ ("Capabilities" | "Battery" | "Subscribe" | "Drain" | "Cancel")) => {
                let Ok((b, id, rate)) = m.body().deserialize::<(Vec<u8>, u64, u32)>() else {
                    deny("org.velox.Invalid");
                    return Ok(());
                };
                let owner = sender.as_str();
                if b.len() != 32 || b[2] != 2 {
                    deny("org.velox.Invalid");
                    return Ok(());
                }
                if b[0] != types::MAJOR {
                    deny("org.velox.Unsupported");
                    return Ok(());
                }
                if !self
                    .state
                    .sessions
                    .get_mut(owner)
                    .is_some_and(|s| s.check(&b, self.state.epoch) == 0)
                {
                    deny("org.velox.Denied");
                    return Ok(());
                }
                let rt = &mut self.rt;
                let err = |e: hal::Error| {
                    use hal::Error::*;
                    deny(match e {
                        Absent => "org.velox.Absent",
                        Denied => "org.velox.Denied",
                        Invalid => "org.velox.Invalid",
                        Stale => "org.velox.Stale",
                        Unsupported => "org.velox.Unsupported",
                        Limit => "org.velox.Limit",
                        Offline => "org.velox.Offline",
                    })
                };
                let sensor = self.d.key == "sensor";
                match op {
                    "Capabilities" => {
                        let dev = rt.hub.device.as_ref();
                        let source = dev.map(|d| format!("{:?}", d.source)).unwrap_or_default();
                        let rates = dev.map(|d| d.rates.clone()).unwrap_or_default();
                        let status = rt.error.map(|e| format!("{e:?}")).unwrap_or("Ready".into());
                        let _ = self.conn.reply(
                            &h,
                            &(1u32, self.d.key, source, status, rt.hub.generation, rates),
                        );
                    }
                    "Battery" if !sensor => match rt.battery() {
                        Ok(v) => {
                            let (age, expired) = v.age(rt.now()).expect("monotonic");
                            let _ = self.conn.reply(
                                &h,
                                &(
                                    rt.hub.generation,
                                    v.percent.map(i32::from).unwrap_or(-1),
                                    v.powered.map(i32::from).unwrap_or(-1),
                                    format!("{:?}", v.charge),
                                    v.at,
                                    age,
                                    expired,
                                ),
                            );
                        }
                        Err(e) => err(e),
                    },
                    "Subscribe" if sensor => {
                        let now = rt.now();
                        match rt.error.map_or_else(
                            || rt.hub.subscribe(owner, uid - 60000, id, rate, now),
                            Err,
                        ) {
                            Ok(token) => {
                                let _ = self.conn.reply(&h, &(token, rate, rt.hub.generation));
                            }
                            Err(e) => err(e),
                        }
                    }
                    "Cancel" if sensor => match rt.hub.cancel(owner, id) {
                        Ok(()) => {
                            let _ = self.conn.reply(&h, &true);
                        }
                        Err(e) => err(e),
                    },
                    "Drain" if sensor => match rt.hub.drain(owner, id) {
                        Ok((lost, frames)) => {
                            let data = frames
                                .into_iter()
                                .map(|f| {
                                    (
                                        f.generation,
                                        f.seq,
                                        f.at,
                                        f.xyz[0],
                                        f.xyz[1],
                                        f.xyz[2],
                                        f.accuracy.map(i32::from).unwrap_or(-1),
                                    )
                                })
                                .collect::<Vec<_>>();
                            let _ = self.conn.reply(&h, &(lost, data));
                        }
                        Err(e) => err(e),
                    },
                    _ => err(hal::Error::Unsupported),
                }
            }
            #[cfg(feature = "diagnostic")]
            Some("Audit") => {
                let other = format!("/run/velox-{}/marker", self.d.peer);
                let denied =
                    matches!(fs::read(other),Err(e) if e.kind()==io::ErrorKind::PermissionDenied);
                let hidden = matches!(fs::File::open("/dev/vda"),Err(e) if matches!(e.kind(),io::ErrorKind::PermissionDenied|io::ErrorKind::NotFound));
                let _ = self.conn.reply(&h, &(denied, hidden));
            }
            _ => deny("org.velox.Invalid"),
        }
        Ok(())
    }
}
fn register(
    address: &str,
    name: &str,
) -> Result<(Connection, mpsc::Receiver<zbus::Result<Message>>)> {
    let started = Instant::now();
    let conn = loop {
        match Builder::address(address)?.max_queued(64).build() {
            Ok(c) => break c,
            Err(_)
                if started.elapsed() < Duration::from_secs(9) && !STOP.load(Ordering::Relaxed) =>
            {
                thread::sleep(Duration::from_millis(150))
            }
            Err(e) => return Err(e.into()),
        }
    };
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")?
        .interface("org.freedesktop.DBus")?
        .member("NameOwnerChanged")?
        .build();
    DBusProxy::new(&conn)?.add_match_rule(rule)?;
    let it = MessageIterator::from(&conn);
    conn.request_name(name)?;
    let (tx, rx) = mpsc::sync_channel(32);
    thread::spawn(move || {
        for m in it {
            if tx.send(m).is_err() {
                break;
            }
        }
    });
    Ok((conn, rx))
}
fn serve(d: Device) -> Result<()> {
    shutdown::install()?;
    let epoch = epoch()?;
    if wire::decode(&wire::packet(32, 0, 1, 0, 1, epoch)) != 0 {
        return Err("v1 self-check failed".into());
    }
    let id = fs::read_to_string("/proc/self/status")?;
    let uid = id
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .ok_or("no uid")?
        .split_whitespace()
        .nth(1)
        .ok_or("no uid")?
        .parse::<u32>()?;
    if uid != d.uid {
        return Err("wrong uid".into());
    }
    let path = format!("/run/velox-{}/marker", d.key);
    fs::write(&path, epoch.to_string())?;
    if fs::read_to_string(&path)? != epoch.to_string() {
        return Err("self check failed".into());
    }
    println!(
        "V42 event=starting service={} epoch={} uid={}",
        d.key, epoch, uid
    );
    let (conn, rx) = register(ADDRESS, d.name)?;
    let mut svc = Service {
        d,
        state: wire::State::new(epoch),
        rt: runtime::Runtime::new(d),
        conn,
    };
    let phase = if svc.rt.hub.device.is_some() {
        "ready"
    } else {
        "degraded"
    };
    manager(&format!("READY=1\nSTATUS={phase} epoch={epoch}"))?;
    println!("V42 event={phase} service={} epoch={epoch}", d.key);
    let mut beat = Instant::now();
    while !STOP.load(Ordering::Relaxed) {
        #[cfg(feature = "diagnostic")]
        if Path::new(&format!("/run/stall-{}", d.key)).exists() {
            println!("V42 event=stall service={} epoch={epoch}", d.key);
            loop {
                thread::park()
            }
        }
        svc.rt.tick();
        match rx.recv_timeout(Duration::from_millis(if svc.rt.hub.active() {
            3
        } else {
            150
        })) {
            Ok(m) => svc.dispatch(m?)?,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(_) => return Err("bus lost".into()),
        }
        if beat.elapsed() >= Duration::from_millis(700) {
            manager("WATCHDOG=1")?;
            beat = Instant::now();
        }
    }
    manager("STOPPING=1\nSTATUS=draining")?;
    println!(
        "V42 event=draining service={} leases={}",
        d.key,
        svc.state.sessions.len()
    );
    svc.state.sessions.clear();
    svc.conn.release_name(d.name)?;
    println!("V42 event=stopped service={}", d.key);
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args().collect();
    #[cfg(feature = "diagnostic")]
    if args.get(1).map(String::as_str) == Some("soak") {
        return soak::run();
    }
    #[cfg(feature = "diagnostic")]
    if args.get(1).map(String::as_str) == Some("phone") {
        return phone::listen();
    }
    if args.get(1).map(String::as_str) == Some("proxy") {
        return proxy::run();
    }
    if args.get(1).map(String::as_str) == Some("delegate") {
        return resources::delegate::run();
    }
    if args.get(1).map(String::as_str) == Some("resource") {
        return resources::run(&args[2..]);
    }
    let d = device(args.get(1).ok_or("missing device")?)?;
    #[cfg(feature = "diagnostic")]
    if args.len() > 2 {
        return probe::run(d, &args[2..]);
    }
    serve(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{packet, State};

    #[test]
    fn distinct_owners_and_closed_catalog() {
        assert_ne!(BAT.uid, ACC.uid);
        assert_ne!(BAT.name, ACC.name);
        assert!(device("../battery").is_err());
        assert_eq!(device("battery").unwrap().uid, 60011);
        assert_eq!(device("sensor").unwrap().uid, 60012);
    }

    #[test]
    fn channel_death_rejects_old_calls() {
        let mut state = State::new(9);
        let hello = state.handle(":1.42", 60001, (), packet(32, 0, 1, 0, 1, 9));
        let channel = wire::word(&hello[0].1, 4);
        state.gone(":1.42");
        assert!(state.sessions.is_empty());
        let stale = state.handle(":1.43", 60001, (), packet(32, 2, 2, channel, 1, 9));
        assert_eq!(stale[0].1[3], types::Status::Stale as u8);
    }

    #[test]
    fn denied_requests_never_open_channels() {
        let mut state = State::new(9);
        for uid in [0, 60003, 60011, 60012] {
            let denied = state.handle(":1.42", uid, (), packet(32, 0, 1, 0, 1, 9));
            assert_eq!(denied[0].1[3], types::Status::Denied as u8);
        }
        assert!(state.sessions.is_empty());
    }

    #[test]
    fn bounded_session_table_reuses_capacity() {
        let mut state = State::new(9);
        for n in 0..17 {
            let answer = state.handle(&format!(":1.{n}"), 60001, (), packet(32, 0, 1, 0, 1, 9));
            assert_eq!(answer[0].1[3], if n < 16 { 0 } else { 6 });
        }
        state.gone(":1.1");
        let answer = state.handle(":1.17", 60001, (), packet(32, 0, 1, 0, 1, 9));
        assert_eq!(answer[0].1[3], 0);
    }

    #[cfg(not(feature = "diagnostic"))]
    #[test]
    fn normal_build_does_not_inject_samples() {
        for d in [BAT, ACC] {
            if let Some(device) = runtime::Runtime::new(d).hub.device {
                assert_eq!(device.source, hal::Source::Linux)
            }
        }
    }
}
