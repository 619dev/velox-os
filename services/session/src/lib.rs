#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub const CONTROL: &str = "/run/velox/control";
pub const WAIT: Duration = Duration::from_secs(3);

/// A control connection carries exactly one short, newline-terminated request.
pub fn call(request: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(CONTROL)?;
    stream.set_read_timeout(Some(WAIT * 2))?;
    stream.set_write_timeout(Some(WAIT))?;
    writeln!(stream, "V1 {request}")?;
    line(&mut stream)
}

pub fn line(input: &mut impl Read) -> io::Result<String> {
    let mut data = Vec::new();
    let deadline = Instant::now() + WAIT;
    loop {
        let mut byte = [0];
        input.read_exact(&mut byte)?;
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match byte[0] {
            b'\n' => return String::from_utf8(data).map_err(io::Error::other),
            c @ b' '..=b'~' if data.len() < 128 => data.push(c),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Status,
    Unlock,
    Lock,
    Start,
    Counter(bool),
    Foreground,
    Stop,
}

pub fn parse(s: &str) -> Option<Command> {
    match s {
        "V1 status" => Some(Command::Status),
        "V1 unlock" => Some(Command::Unlock),
        "V1 lock" => Some(Command::Lock),
        "V1 start counter" => Some(Command::Counter(false)),
        "V1 start counter dark" => Some(Command::Counter(true)),
        "V1 foreground" => Some(Command::Foreground),
        "V1 start probe" => Some(Command::Start),
        "V1 stop" => Some(Command::Stop),
        _ => None,
    }
}

#[derive(Default)]
pub struct Budget(VecDeque<Instant>);

impl Budget {
    pub fn allow(&mut self, now: Instant) -> bool {
        self.0
            .retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        if self.0.len() >= 3 {
            return false;
        }
        self.0.push_back(now);
        true
    }
}

pub const TASK_SOCKET: &str = "/run/velox-tasks/control";
pub fn multi() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::path::Path::new("/etc/velox-multi").exists())
}
pub fn managed() -> bool {
    std::path::Path::new("/etc/systemd/system/velox-tasks.service").exists()
}
pub fn task(request: &str) -> io::Result<String> {
    let mut s = UnixStream::connect(TASK_SOCKET)?;
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    writeln!(s, "T2 {request}")?;
    line(&mut s)
}

/// Only images carrying the verified fixture expose a Web task.
pub fn web() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::path::Path::new("/etc/velox-web").exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioned_allowlist() {
        assert_eq!(parse("V1 start probe"), Some(Command::Start));
        for bad in [
            "start probe",
            "V2 unlock",
            "V1 start /bin/sh",
            "V1 unlock uid=0",
        ] {
            assert_eq!(parse(bad), None);
        }
    }

    #[test]
    fn bounded_frames() {
        assert_eq!(line(&mut &b"V1 lock\n"[..]).unwrap(), "V1 lock");
        for bad in [&b"incomplete"[..], &[b'a'; 129], b"V1\0lock\n"] {
            assert!(line(&mut &bad[..]).is_err());
        }
    }

    #[test]
    fn rolling_start_limit() {
        let now = Instant::now();
        let mut budget = Budget::default();
        for t in [0, 5, 10] {
            assert!(budget.allow(now + Duration::from_secs(t)));
        }
        assert!(!budget.allow(now + Duration::from_secs(59)));
        assert!(budget.allow(now + Duration::from_secs(60)));
        assert!(!budget.allow(now + Duration::from_secs(61)));
    }
}
