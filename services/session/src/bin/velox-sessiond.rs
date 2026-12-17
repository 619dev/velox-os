#![forbid(unsafe_code)]
use std::io::{self, Write};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::time::{Duration, Instant};
use velox_session::{Budget, CONTROL, Command, WAIT, line, parse};

struct Worker {
    channel: UnixStream,
    pid: u32,
}

impl Worker {
    fn connect(path: &str) -> io::Result<Self> {
        let channel = UnixStream::connect(path)?;
        channel.set_read_timeout(Some(WAIT))?;
        channel.set_write_timeout(Some(WAIT))?;
        let mut worker = Self { channel, pid: 0 };
        worker.pid = worker.ping()?;
        Ok(worker)
    }

    // The PID is diagnostic only. It is never used to authorize or signal a process.
    fn ping(&mut self) -> io::Result<u32> {
        self.channel.write_all(b"ping\n")?;
        line(&mut self.channel)?
            .strip_prefix("pong ")
            .and_then(|value| value.parse().ok())
            .filter(|pid| *pid > 1)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

#[derive(Default)]
struct Session {
    display_watch: Option<UnixStream>,
    unlocked: bool,
    generation: u64,
    worker: Option<Worker>,
    counter: Option<Worker>,
    retry_at: Option<Instant>,
    budget: Budget,
}

fn managed_pid() -> u32 {
    if !velox_session::managed() {
        return 0;
    }
    velox_session::task("pid 0")
        .ok()
        .and_then(|v| v.strip_prefix("OK counter=")?.parse().ok())
        .unwrap_or(0)
}
impl Session {
    fn stop(&mut self) {
        if velox_session::managed() && velox_session::task("clear").as_deref().ok() != Some("OK") {
            panic!("task cleanup failed")
        }
        self.counter = None;
        self.retry_at = None;
        if let Some(worker) = self.worker.take() {
            eprintln!("event=probe_stop pid={}", worker.pid);
        }
    }

    fn start(&mut self) -> &'static str {
        if !self.unlocked {
            return "ERR LOCKED";
        }
        if managed_pid() != 0
            || self.counter.is_some()
            || self.worker.is_some()
            || self.retry_at.is_some()
        {
            return "ERR BUSY";
        }
        if !self.budget.allow(Instant::now()) {
            eprintln!("event=probe_limited window_s=60");
            return "ERR RATE_LIMIT";
        }
        match Worker::connect("/run/velox-probe.sock") {
            Ok(worker) => {
                eprintln!("event=probe_ready pid={}", worker.pid);
                self.worker = Some(worker);
                "OK STARTED"
            }
            Err(err) => {
                eprintln!("event=probe_unavailable reason={:?}", err.kind());
                self.retry_at = Some(Instant::now() + Duration::from_secs(1));
                "ERR UNAVAILABLE"
            }
        }
    }

    fn launch_counter(&mut self, dark: bool) -> &'static str {
        if !self.unlocked {
            return "ERR LOCKED";
        }
        // A close and a new click may arrive within one supervision tick.
        self.check_counter();
        if self.counter.is_some() || self.worker.is_some() || self.retry_at.is_some() {
            return "ERR BUSY";
        }
        if velox_session::managed() {
            let busy = managed_pid() != 0;
            if !busy && !self.budget.allow(Instant::now()) {
                return "ERR RATE_LIMIT";
            }
            return match velox_session::task(if dark {
                "launch 0 dark"
            } else {
                "launch 0 light"
            })
            .as_deref()
            {
                Ok("OK STARTED") => "OK STARTED",
                Ok("ERR BUSY") => "ERR BUSY",
                _ => "ERR UNAVAILABLE",
            };
        }
        if !self.budget.allow(Instant::now()) {
            return "ERR RATE_LIMIT";
        }
        match Worker::connect("/run/velox-counter.sock") {
            Ok(mut worker) => {
                if writeln!(worker.channel, "{}", if dark { "dark" } else { "light" }).is_err() {
                    return "ERR UNAVAILABLE";
                }
                self.counter = Some(worker);
                "OK STARTED"
            }
            Err(_) => "ERR UNAVAILABLE",
        }
    }

    fn check_counter(&mut self) {
        if let Some(app) = &mut self.counter {
            if app.ping().ok() != Some(app.pid) {
                eprintln!("event=counter_exit pid={}", app.pid);
                self.counter = None;
            }
        }
    }
    fn supervise(&mut self) {
        self.check_counter();
        if self.retry_at.is_some_and(|at| Instant::now() >= at) {
            self.retry_at = None;
            self.start();
        } else if let Some(worker) = self.worker.as_mut() {
            if worker.ping().ok() != Some(worker.pid) {
                eprintln!("event=probe_lost pid={}", worker.pid);
                self.worker = None;
                self.retry_at = Some(Instant::now() + Duration::from_secs(1));
            }
        }
    }

    fn handle(&mut self, cmd: Option<Command>) -> String {
        match cmd {
            Some(Command::Status) => {
                let state = if self.unlocked { "ready" } else { "locked" };
                let pid = self
                    .counter
                    .as_ref()
                    .or(self.worker.as_ref())
                    .map_or_else(managed_pid, |w| w.pid);
                return format!(
                    "OK state={state} generation={} pid={pid} retry={}",
                    self.generation,
                    self.retry_at.is_some()
                );
            }
            Some(Command::Unlock) if !self.unlocked => {
                self.unlocked = true;
                self.generation += 1;
                eprintln!("event=unlocked generation={}", self.generation);
                "OK READY"
            }
            Some(Command::Unlock) => "OK READY",
            Some(Command::Lock) => {
                self.stop();
                self.unlocked = false;
                eprintln!("event=locked generation={}", self.generation);
                "OK LOCKED"
            }
            Some(Command::Counter(dark)) => self.launch_counter(dark),
            Some(Command::Foreground) => {
                return format!(
                    "OK counter={}",
                    self.counter
                        .as_ref()
                        .map_or_else(managed_pid, |app| app.pid)
                );
            }
            Some(Command::Start) => self.start(),
            Some(Command::Stop) => {
                self.stop();
                "OK STOPPED"
            }
            None => {
                eprintln!("event=invalid_request");
                "ERR INVALID"
            }
        }
        .into()
    }
}

fn serve(session: &mut Session, mut stream: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let request = line(&mut stream)?;
    // EOF revokes the compositor's entire focus generation, even across a fast restart.
    if request == "V1 watch-display" {
        session.handle(Some(Command::Lock));
        writeln!(stream, "OK WATCHING")?;
        session.display_watch = Some(stream);
        return Ok(());
    }
    writeln!(stream, "{}", session.handle(parse(&request)))
}

fn main() -> io::Result<()> {
    // Only the service owns this systemd-managed directory. Remove a stale socket
    // left by an unclean exit before accepting the next generation of clients.
    if std::fs::symlink_metadata(CONTROL).is_ok() {
        std::fs::remove_file(CONTROL)?;
    }
    let listener = UnixListener::bind(CONTROL)?;
    listener.set_nonblocking(true)?;
    let mut session = Session::default();
    let notify = std::env::var_os("NOTIFY_SOCKET").ok_or(io::ErrorKind::NotFound)?;
    let supervisor = UnixDatagram::unbound()?;
    supervisor.connect(notify)?;
    supervisor.send(b"READY=1\nSTATUS=Session control available")?;
    eprintln!("event=session_ready protocol=1 state=locked");
    let mut tick = Instant::now();
    loop {
        if Instant::now() >= tick {
            session.supervise();
            supervisor.send(b"WATCHDOG=1")?;
            tick = Instant::now() + Duration::from_millis(500);
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(err) = serve(&mut session, stream) {
                    eprintln!("event=control_error reason={:?}", err.kind());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_and_cancel_restart() {
        let mut session = Session::default();
        assert_eq!(session.start(), "ERR LOCKED");
        assert_eq!(session.launch_counter(false), "ERR LOCKED");
        for _ in 0..2 {
            assert_eq!(session.handle(Some(Command::Unlock)), "OK READY");
        }
        assert_eq!(session.generation, 1);
        session.retry_at = Some(Instant::now());
        session.handle(Some(Command::Lock));
        session.supervise();
        assert!(session.retry_at.is_none());
        assert_eq!(session.start(), "ERR LOCKED");
        assert_eq!(session.launch_counter(false), "ERR LOCKED");
    }

    #[test]
    fn closing_counter_does_not_schedule_a_restart() {
        let (channel, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let mut session = Session {
            counter: Some(Worker { channel, pid: 42 }),
            unlocked: true,
            ..Default::default()
        };
        session.supervise();
        assert!(session.counter.is_none());
        assert!(session.retry_at.is_none());
        assert_eq!(session.handle(Some(Command::Foreground)), "OK counter=0");
    }

    #[test]
    fn detects_channel_loss() {
        let (channel, peer) = UnixStream::pair().unwrap();
        drop(peer);
        let mut session = Session {
            worker: Some(Worker { channel, pid: 42 }),
            unlocked: true,
            ..Session::default()
        };
        session.supervise();
        assert!(session.retry_at.is_some());
        assert!(session.worker.is_none());
    }
}
