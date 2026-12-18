#![forbid(unsafe_code)]
use Phase::*;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    os::{
        fd::OwnedFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixDatagram, UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Child, Command},
    thread::sleep,
    time::{Duration, Instant},
};
use velox_session::{TASK_SOCKET, line, multi};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    Front,
    Back,
    Freezing,
    Frozen,
    Thawing,
    Reclaimed,
}
fn transition(p: Phase, event: &str) -> Option<Phase> {
    Some(match (p, event) {
        (Starting, "frame") => Front,
        (Front, "hide") => Back,
        (Back, "timer") => Freezing,
        (Freezing, "stopped") => Frozen,
        (Frozen, "resume") => Thawing,
        (Thawing, "running") | (Back, "resume") => Starting,
        (Frozen, "pressure") => Reclaimed,
        _ => return None,
    })
}
fn path(id: u32) -> String {
    if id == 0 {
        "/var/lib/velox-draft".into()
    } else {
        format!("/var/lib/velox-test{id}")
    }
}
fn service() -> io::Result<PathBuf> {
    let root = fs::read_to_string("/proc/self/cgroup")?;
    let dir = root
        .trim()
        .strip_prefix("0::/")
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(PathBuf::from("/sys/fs/cgroup").join(dir.strip_suffix("/monitor").unwrap_or(dir)))
}
fn group(id: u32) -> io::Result<PathBuf> {
    Ok(service()?.join(format!("app{id}")))
}
// A stream may split even a single 8-byte write, including at a newline
// inside the binary tick written through the child stdout line buffer.
#[derive(Default)]
struct Heartbeat {
    bytes: [u8; 8],
    used: usize,
}
impl Heartbeat {
    fn read(&mut self, r: &mut impl Read) -> io::Result<Option<u64>> {
        match r.read(&mut self.bytes[self.used..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => self.used += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
        if self.used < 8 {
            return Ok(None);
        }
        self.used = 0;
        Ok(Some(u64::from_le_bytes(self.bytes)))
    }
}
struct Task {
    id: u32,
    epoch: u64,
    seq: u64,
    phase: Phase,
    since: Instant,
    last: Instant,
    child: Option<Child>,
    cg: PathBuf,
    channel: UnixStream,
    heartbeat: Instant,
    progress: Instant,
    sent: Instant,
    beats: u64,
    tick: u64,
    waiting: bool,
    disconnected: Option<Instant>,
    reply: Heartbeat,
    cache: Vec<u8>,
    dark: bool,
    failed: bool,
    closed: bool,
}
fn flag(cg: &std::path::Path, name: &str) -> io::Result<bool> {
    Ok(fs::read_to_string(cg.join("cgroup.events"))?
        .lines()
        .any(|s| s == format!("{name} 1")))
}
impl Task {
    fn spawn(id: u32, epoch: u64, dark: bool) -> io::Result<Self> {
        let cg = group(id)?;
        fs::create_dir_all(&cg)?;
        if flag(&cg, "populated")? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::write(cg.join("cgroup.freeze"), "0")?;
        if id == 3 && velox_session::web() {
            if cg.join("memory.max").exists() {
                fs::write(cg.join("memory.max"), "805306368")?;
            }
            if cg.join("pids.max").exists() {
                fs::write(cg.join("pids.max"), "256")?;
            }
        }
        let uid = 61005 + id;
        let (mut channel, end) = UnixStream::pair()?;
        channel.set_nonblocking(true)?;
        let mut cmd = Command::new(if id == 3 && velox_session::web() {
            "/usr/lib/velox/web-host"
        } else if id == 0 || multi() && id <= 2 {
            "/usr/lib/velox/counter"
        } else {
            "/usr/lib/velox/taskd"
        });
        cmd.env_clear()
            .env("VELOX_SLOT", id.to_string())
            .uid(uid)
            .gid(uid)
            .stdin(OwnedFd::from(end.try_clone()?))
            .stdout(OwnedFd::from(end));
        let mut child = cmd.spawn()?;
        let pid = child.id();
        // Both entry points wait on this private pipe before opening resources.
        if let Err(e) = fs::write(cg.join("cgroup.procs"), pid.to_string())
            .and_then(|_| writeln!(channel, "{}", if dark { "dark" } else { "light" }))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        eprintln!("T2 launch id={id} epoch={epoch} uid={uid} pid={pid}");
        let now = Instant::now();
        Ok(Self {
            id,
            epoch,
            seq: 0,
            phase: Starting,
            since: now,
            last: now,
            child: Some(child),
            cg,
            channel,
            heartbeat: now,
            progress: now,
            sent: now,
            beats: 0,
            tick: 0,
            waiting: false,
            disconnected: None,
            reply: Heartbeat::default(),
            cache: vec![],
            closed: false,
            failed: false,
            dark,
        })
    }
    fn pid(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }
    fn change(&mut self, event: &str) -> io::Result<()> {
        let next = transition(self.phase, event).ok_or(io::ErrorKind::InvalidInput)?;
        if next == Freezing || next == Thawing {
            fs::write(
                self.cg.join("cgroup.freeze"),
                if next == Freezing { "1" } else { "0" },
            )?;
        }
        self.seq += 1;
        self.phase = next;
        #[cfg(feature = "touch-test")]
        if self.id == 0
            && matches!(next, Back | Thawing)
            && fs::remove_file(format!("/run/velox-tasks/fail-{next:?}")).is_ok()
        {
            eprintln!("T2 fault={next:?}");
            return self.retire("injection");
        }
        self.since = Instant::now();
        if next == Front {
            self.last = self.since;
        }
        if next == Starting {
            self.progress = self.since;
            self.heartbeat = self.since;
            self.tick = 0;
            self.sent = self.since;
        }
        eprintln!(
            "T2 id={} epoch={} seq={} phase={next:?} beats={}",
            self.id, self.epoch, self.seq, self.beats
        );
        Ok(())
    }
    fn retire(&mut self, why: &str) -> io::Result<()> {
        if self.child.is_some() {
            fs::write(self.cg.join("cgroup.kill"), "1")?;
            let start = Instant::now();
            while flag(&self.cg, "populated")? {
                if start.elapsed() > Duration::from_secs(2) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                sleep(Duration::from_millis(5))
            }
            self.child.take().unwrap().wait()?;
            let _ = self.channel.shutdown(std::net::Shutdown::Both);
            self.cache = vec![];
            self.closed = why == "closed";
            self.failed = !matches!(why, "pressure" | "closed" | "close" | "clear");
            self.phase = Reclaimed;
            self.seq += 1;
            eprintln!("T2 empty id={} epoch={} reason={why}", self.id, self.epoch);
        }
        Ok(())
    }
    fn channel_error(&mut self, error: io::Error) -> io::Result<()> {
        use io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
        if !matches!(error.kind(), UnexpectedEof | BrokenPipe | ConnectionReset) {
            return self.retire("protocol");
        }
        // Socket teardown can precede waitpid readiness. Never block the other
        // slots or infer a successful exit from EOF alone.
        self.disconnected = Some(Instant::now());
        Ok(())
    }
    fn poll(&mut self) -> io::Result<()> {
        let Some(child) = self.child.as_mut() else {
            return Ok(());
        };
        if let Some(status) = child.try_wait()? {
            return self.retire(if status.success() { "closed" } else { "exit" });
        }
        if let Some(since) = self.disconnected {
            if since.elapsed() >= Duration::from_millis(500) {
                return self.retire("protocol");
            }
            return Ok(());
        }
        let age = self.since.elapsed();
        match self.phase {
            Freezing | Thawing => {
                if age >= Duration::from_secs(2) {
                    return self.retire("transition-timeout");
                }
                let freeze = self.phase == Freezing;
                if flag(&self.cg, "frozen")? == freeze {
                    self.change(if freeze { "stopped" } else { "running" })?;
                    if self.id == 3 && velox_session::web() {
                        let tasks = fs::read_to_string(self.cg.join("cgroup.procs"))?;
                        eprintln!(
                            "W1 group frozen={freeze} members={} beats={}",
                            tasks.lines().count(),
                            self.beats
                        );
                    }
                }
                return Ok(());
            }
            Frozen => {
                if !flag(&self.cg, "frozen")? {
                    return self.retire("unexpected-thaw");
                }
                return Ok(());
            }
            // Never freeze a Web host midway through renderer teardown. Wait for
            // fresh page progress after the grace period or let its watchdog fire.
            Back if age >= Duration::from_secs(5)
                && (self.id != 3
                    || !velox_session::web()
                    || self.progress >= self.since + Duration::from_secs(5)) =>
            {
                return self.change("timer");
            }
            Starting if age >= Duration::from_secs(if self.id == 3 { 60 } else { 10 }) => {
                return self.retire("frame-timeout");
            }
            _ => {}
        }
        if !self.waiting && self.sent.elapsed() >= Duration::from_millis(250) {
            if let Err(error) = self.channel.write_all(b"ping\n") {
                return self.channel_error(error);
            }
            self.sent = Instant::now();
            self.waiting = true;
        }
        if self.waiting {
            match self.reply.read(&mut self.channel) {
                Ok(Some(tick)) => {
                    if tick != self.tick {
                        self.progress = Instant::now();
                        self.tick = tick;
                    }
                    self.heartbeat = Instant::now();
                    self.beats += 1;
                    self.waiting = false;
                    if self.progress.elapsed()
                        >= Duration::from_secs(if self.id == 3 { 15 } else { 4 })
                    {
                        return self.retire("ui-timeout");
                    }
                }
                Ok(None) => {}
                Err(error) => return self.channel_error(error),
            }
        }
        if self.heartbeat.elapsed() >= Duration::from_secs(8) {
            return self.retire("heartbeat-timeout");
        }
        Ok(())
    }
}
#[derive(Default)]
struct Registry {
    web_starts: velox_session::Budget,
    tasks: BTreeMap<u32, Task>,
    epoch: u64,
    low: bool,
    trim: u64,
}
impl Registry {
    fn pressure(&mut self) -> io::Result<String> {
        self.trim += 1;
        let mut bytes = 0;
        for t in self.tasks.values_mut() {
            bytes += t.cache.len();
            t.cache = vec![];
        }
        let victim = self
            .tasks
            .values_mut()
            .filter(|t| t.phase == Frozen || self.low && t.phase == Back)
            .min_by_key(|t| (t.phase != Frozen, t.last));
        let mut id = String::from("none");
        if let Some(t) = victim {
            id = t.id.to_string();
            t.retire("pressure")?;
        }
        eprintln!("T2 trim={bytes} victim={id}");
        Ok(format!("OK {bytes} {id}"))
    }
    fn handle(&mut self, uid: u32, msg: &str) -> io::Result<String> {
        let args: Vec<_> = msg.split_ascii_whitespace().collect();
        let ["T2", op, rest @ ..] = args.as_slice() else {
            return Ok("ERR FORMAT".into());
        };
        let root = uid == 0;
        let display = uid == 61004 && multi();
        if *op == "list" && multi() && (uid == 61002 || display || root) {
            let mut tasks: Vec<_> = self
                .tasks
                .values()
                .filter(|t| t.id <= 2 || t.id == 3 && velox_session::web())
                .collect();
            tasks.sort_by_key(|t| std::cmp::Reverse(t.last));
            let mut reply = format!("OK {}", self.trim);
            for t in tasks {
                let phase = if t.failed {
                    "Failed".to_owned()
                } else {
                    format!("{:?}", t.phase)
                };
                reply.push_str(&format!(" {}:{}:{}:{}", t.id, t.epoch, t.seq, phase));
            }
            return Ok(reply);
        }
        if !(root
            || display && matches!(*op, "launch" | "close")
            || uid == 61001 && matches!(*op, "launch" | "pid" | "clear")
            || uid == 61004 && matches!(*op, "status" | "attach" | "frame" | "hide" | "resume"))
        {
            return Ok("ERR UID".into());
        }
        if *op == "revoke-web" && root {
            if let Some(t) = self.tasks.get_mut(&3) {
                t.retire("close")?;
                fs::remove_dir(&t.cg)?;
                self.tasks.remove(&3);
            }
            return Ok("OK".into());
        }
        if *op == "clear" {
            for t in self.tasks.values_mut() {
                t.retire("clear")?;
                fs::remove_dir(&t.cg)?;
            }
            self.tasks.clear();
            return Ok("OK".into());
        }
        if *op == "pressure" {
            return self.pressure();
        }
        let Some(id) = rest
            .first()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&id| {
                id == 0
                    || display && (id <= 2 || id == 3 && velox_session::web())
                    || root && cfg!(feature = "touch-test") && id <= 5
            })
        else {
            return Ok("ERR TASK".into());
        };
        let entry = self.tasks.get_mut(&id);
        if *op == "pid" {
            return Ok(format!("OK counter={}", entry.map_or(0, |t| t.pid())));
        }
        if *op == "launch" {
            if id == 3
                && std::path::Path::new("/etc/velox-vapp").exists()
                && !std::path::Path::new("/run/vapp/active").is_file()
            {
                return Ok("ERR TASK".into());
            }
            let dark = rest.get(1) == Some(&"dark");
            if let Some(t) = entry.filter(|t| t.phase != Reclaimed) {
                t.dark = dark;
                return Ok("ERR BUSY".into());
            }
            if self.low {
                return Ok("ERR PRESSURE".into());
            }
            if id == 3 && velox_session::web() && !self.web_starts.allow(Instant::now()) {
                return Ok("ERR RATE_LIMIT".into());
            }
            self.epoch += 1;
            self.tasks.insert(id, Task::spawn(id, self.epoch, dark)?);
            return Ok("OK STARTED".into());
        }
        let Some(t) = entry else {
            return Ok(if *op == "close" { "OK" } else { "ERR TASK" }.into());
        };
        if *op == "attach"
            && t.phase == Starting
            && rest.get(1) == Some(&t.pid().to_string().as_str())
        {
            return Ok(format!("OK {}", t.epoch));
        }
        if *op == "status" {
            return Ok(format!(
                "OK {:?} {} {} {} {} {}",
                t.phase,
                t.epoch,
                t.seq,
                t.pid(),
                t.beats,
                u8::from(t.dark)
            ));
        }
        if rest.get(1).and_then(|v| v.parse().ok()) != Some(t.epoch)
            || rest.get(2).and_then(|v| v.parse().ok()) != Some(t.seq)
        {
            return Ok("ERR STALE".into());
        }
        match *op {
            "close" => {
                t.retire("close")?;
                fs::remove_dir(&t.cg)?;
                self.tasks.remove(&id);
                return Ok("OK".into());
            }
            "frame" | "hide" | "resume" => {
                if transition(t.phase, op).is_none() {
                    return Ok("ERR STATE".into());
                }
                if *op == "frame"
                    && (id == 0 || multi() && (id <= 2 || id == 3 && velox_session::web()))
                    && root
                {
                    return Ok("ERR UID".into());
                }
                t.change(op)?;
                if *op == "hide" {
                    t.cache = fs::read(t.cg.join("cpu.stat")).unwrap_or_default();
                }
            }
            _ => return Ok("ERR STATE".into()),
        }
        Ok(format!("OK {} {}", t.seq, u8::from(t.dark)))
    }
}
fn fixture(id: u32) -> io::Result<()> {
    use std::io::BufRead;
    let mut input = io::stdin().lock().lines();
    input.next().unwrap()?;
    assert!(UnixStream::connect(TASK_SOCKET).is_err());
    assert!(UnixStream::connect(velox_session::CONTROL).is_err());
    assert!(fs::read_dir(path(0)).is_err());
    assert!(fs::read_dir("/dev/input").is_err());
    assert!(fs::read_dir("/dev/dri").is_err());
    fs::write(format!("{}/private", path(id)), b"ok")?;
    let mut worker = Command::new("/usr/bin/sleep")
        .arg("900")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    for (i, s) in input.enumerate() {
        if s? != "ping" {
            break;
        }
        io::stdout().write_all(&(i as u64 + 1).to_le_bytes())?;
        io::stdout().flush()?;
    }
    worker.kill()?;
    worker.wait()?;
    Ok(())
}
fn main() -> io::Result<()> {
    if let Ok(id) = std::env::var("VELOX_SLOT") {
        return fixture(id.parse().unwrap());
    }
    for id in 0..=5 {
        std::os::unix::fs::chown(path(id), Some(61005 + id), Some(61005 + id))?;
        fs::set_permissions(path(id), fs::Permissions::from_mode(0o700))?;
    }
    let root = service()?;
    fs::create_dir_all(root.join("monitor"))?;
    fs::write(root.join("monitor/cgroup.procs"), "0")?;
    fs::write(root.join("cgroup.subtree_control"), "+memory")?;
    let listener = UnixListener::bind(TASK_SOCKET)?;
    fs::set_permissions(TASK_SOCKET, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    // A read-only identity endpoint. No application-supplied IDs or payloads.
    let broker = if velox_session::web() {
        let path = "/run/velox-tasks/web";
        let _ = fs::remove_file(path);
        let socket = UnixListener::bind(path)?;
        std::os::unix::fs::chown(path, Some(61008), None)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions("/run/velox-tasks", fs::Permissions::from_mode(0o751))?;
        socket.set_nonblocking(true)?;
        Some(socket)
    } else {
        None
    };
    let notify = UnixDatagram::unbound()?;
    notify.connect(std::env::var_os("NOTIFY_SOCKET").unwrap())?;
    notify.send(b"READY=1")?;
    let mut registry = Registry::default();
    let mut clock = Instant::now();

    loop {
        for t in registry.tasks.values_mut() {
            if let Err(e) = t.poll() {
                eprintln!("T2 poll error={e}");
                t.retire("channel")?;
            }
        }
        registry
            .tasks
            .retain(|_, t| !t.closed || fs::remove_dir(&t.cg).is_err());
        if clock.elapsed() >= Duration::from_secs(1) {
            notify.send(b"WATCHDOG=1")?;
            clock = Instant::now();
            let info = fs::read_to_string("/proc/meminfo")?;
            let available = info
                .lines()
                .find(|s| s.starts_with("MemAvailable:"))
                .and_then(|s| s.split_whitespace().nth(1)?.parse::<usize>().ok())
                .ok_or(io::ErrorKind::InvalidData)?;
            if available < 1280 * 1024 {
                registry.low = true;
            }
            if registry.low && available >= 1536 * 1024 {
                registry.low = false;
                eprintln!("T2 recovered_kib={available}");
            }
            if registry.low {
                eprintln!("T2 low_kib={available}");
                registry.pressure()?;
            }
        }
        if let Some((mut peer, _)) = broker.as_ref().and_then(|b| b.accept().ok()) {
            if let (Ok(cred), Some(t)) = (
                rustix::net::sockopt::socket_peercred(&peer),
                registry.tasks.get(&3),
            ) {
                if cred.uid.as_raw() == 61008
                    && cred.pid.as_raw_pid() as u32 == t.pid()
                    && t.pid() != 0
                    && !t.failed
                    && !t.closed
                    && t.phase != Reclaimed
                {
                    let _ = writeln!(peer, "{} {:?}", t.epoch, t.phase);
                }
            }
        }
        match listener.accept() {
            Ok((mut s, _)) => {
                let uid = rustix::net::sockopt::socket_peercred(&s)?.uid.as_raw();
                s.set_read_timeout(Some(Duration::from_millis(150)))?;
                if let Ok(msg) = line(&mut s) {
                    let result = registry.handle(uid, &msg).unwrap_or_else(|e| {
                        eprintln!("T2 request error={e}");
                        "ERR IO".into()
                    });
                    let _ = writeln!(s, "{result}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => sleep(Duration::from_millis(15)),
            Err(e) => return Err(e),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragmented_tick() {
        let mut h = Heartbeat::default();
        let n = 0x1213140a10111213u64;
        for i in 1..8 {
            let b = n.to_le_bytes();
            assert_eq!(h.read(&mut &b[..i]).unwrap(), None);
            assert_eq!(h.read(&mut &b[i..]).unwrap(), Some(n));
        }
        assert!(h.read(&mut &[][..]).is_err());
    }
    #[test]
    fn matrix() {
        let events = [
            "frame", "hide", "timer", "stopped", "resume", "running", "pressure", "invalid",
        ];
        for (phase, allowed) in [
            (Starting, &[0][..]),
            (Front, &[1]),
            (Back, &[2, 4]),
            (Freezing, &[3]),
            (Frozen, &[4, 6]),
            (Thawing, &[5]),
            (Reclaimed, &[]),
        ] {
            for (i, e) in events.iter().enumerate() {
                assert_eq!(transition(phase, e).is_some(), allowed.contains(&i));
            }
        }
    }
    #[test]
    fn roles() {
        let mut r = Registry::default();
        for uid in 61005..61011 {
            assert_eq!(r.handle(uid, "T2 clear").unwrap(), "ERR UID")
        }
        assert_eq!(r.handle(61004, "T2 launch 0").unwrap(), "ERR UID");
        assert_eq!(r.handle(61001, "T2 frame 0").unwrap(), "ERR UID");
    }
}
