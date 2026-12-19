use super::*;
use std::{
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    process::{Child, Stdio},
};
pub(super) struct Device {
    child: Child,
    io: BufReader<UnixStream>,
    grant: String,
    stream: Option<String>,
    source: Value,
    last: Instant,
}
impl Drop for Device {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Device {
    pub(super) fn open() -> Check<Self> {
        let (local, peer) = UnixStream::pair().disk()?;
        local
            .set_read_timeout(Some(Duration::from_secs(2)))
            .disk()?;
        local
            .set_write_timeout(Some(Duration::from_secs(1)))
            .disk()?;
        let fd: std::os::fd::OwnedFd = peer.try_clone().disk()?.into();
        let out: std::os::fd::OwnedFd = peer.into();
        let child = Command::new("/usr/bin/velox-devices")
            .arg("proxy")
            .uid(60001)
            .gid(60001)
            .env_clear()
            .stdin(Stdio::from(fd))
            .stdout(Stdio::from(out))
            .spawn()
            .map_err(|_| "UNSUPPORTED")?;
        let mut x = Self {
            child,
            io: BufReader::new(local),
            grant: String::new(),
            stream: None,
            source: Value::Null,
            last: Instant::now(),
        };
        x.source = x.read()?;
        ensure(
            x.source["sensor"].is_string() && x.source["battery"].is_string(),
            "UNSUPPORTED",
        )?;
        Ok(x)
    }
    fn read(&mut self) -> Check<Value> {
        let mut buf = String::new();
        (&mut self.io)
            .take(32768)
            .read_line(&mut buf)
            .map_err(|_| "TIMEOUT")?;
        match buf.trim() {
            "" => Err("DISCONNECTED"),
            "UNAVAILABLE" => Err("UNAVAILABLE"),
            "UNSUPPORTED" => Err("UNSUPPORTED"),
            _ => serde_json::from_str(&buf).map_err(|_| "DISCONNECTED"),
        }
    }
    fn call(&mut self, cmd: &str) -> Check<Value> {
        writeln!(self.io.get_mut(), "{cmd}").map_err(|_| "DISCONNECTED")?;
        self.last = Instant::now();
        self.read()
    }
    pub(super) fn allow(&mut self) -> Check<Value> {
        self.grant = token()?;
        self.last = Instant::now();
        Ok(json!({"handle":self.grant,"source":self.source}))
    }
    pub(super) fn valid(&self) -> Option<&String> {
        (!self.grant.is_empty()).then_some(&self.grant)
    }
    pub(super) fn expired(&mut self) -> bool {
        self.last.elapsed() > Duration::from_secs(120) || !matches!(self.child.try_wait(), Ok(None))
    }
    pub(super) fn invoke(&mut self, op: &str, p: &Value) -> Check<Value> {
        ensure(
            self.valid().is_some() && string(p, "handle")? == self.grant,
            OLD,
        )?;
        match op {
            "battery.snapshot" => self.call("battery"),
            "sensors.subscribe" => {
                let hz = p["hz"].as_u64().ok_or(ARG)?;
                ensure(matches!(hz, 10 | 25 | 50), ARG)?;
                let id = token()?;
                let mut r = self.call(&hz.to_string())?;
                r["stream"] = json!(id);
                self.stream = Some(id);
                Ok(r)
            }
            "sensors.drain" | "sensors.cancel" => {
                let id = string(p, "stream")?;
                if op == "sensors.cancel" && self.stream.is_none() {
                    return Ok(Value::Null);
                }
                ensure(self.stream.as_deref() == Some(id), OLD)?;
                if op == "sensors.drain" {
                    self.call("drain")
                } else {
                    self.stream = None;
                    self.call("cancel")
                }
            }
            _ => Err("UNSUPPORTED"),
        }
    }
}
