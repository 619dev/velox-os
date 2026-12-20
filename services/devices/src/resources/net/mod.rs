//! Guest IPv4 HAL. One request consumes one proxy approval.
use super::{
    data,
    hal::{Outcome, Token},
    OwnedFd,
};
use std::{
    fs::{self, File},
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::FileExt,
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
mod transport;
struct Policy {
    origin: String,
    host: String,
    path: String,
    ip: Ipv4Addr,
    resolver: Ipv4Addr,
    port: u16,
    dns_port: u16,
    ca: &'static str,
}
#[cfg(not(feature = "network-lab"))]
fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(a, 0 | 10 | 127 | 224..=255)
        && !matches!(
            (a, b),
            (100, 64..=127) | (169, 254) | (172, 16..=31) | (192, 0 | 168) | (198, 18 | 19)
        )
        && !matches!((a, b, c), (192, 88, 99) | (198, 51, 100) | (203, 0, 113))
}
fn policy(origin: &str, path: &str) -> Option<Policy> {
    #[cfg(feature = "network-lab")]
    {
        if origin != "https://velox.test:8443"
            || !matches!(
                path,
                "/ok" | "/dns" | "/cert" | "/redirect" | "/limit" | "/slow" | "/timeout"
            )
        {
            return None;
        }
        let ip = Ipv4Addr::new(10, 0, 2, 100);
        Some(Policy {
            origin: origin.into(),
            host: "velox.test".into(),
            path: path.into(),
            ip,
            resolver: ip,
            port: if path == "/cert" { 8444 } else { 8443 },
            dns_port: if path == "/dns" { 8054 } else { 8053 },
            ca: "/etc/velox-lab.pem",
        })
    }
    #[cfg(not(feature = "network-lab"))]
    {
        // Root provisioned allowlist, one canonical origin, resource, public A pin and DNS endpoint.
        let config = fs::read_to_string("/etc/velox-network.policy").ok()?;
        let fields: Vec<_> = config.split_whitespace().collect();
        let [host, resource, addr, dns] = fields.as_slice() else {
            return None;
        };
        if origin != format!("https://{host}")
            || path != *resource
            || !path.starts_with('/')
            || path.len() > 256
            || !path[1..]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            || host.len() > 253
            || !host.contains('.')
            || host.parse::<Ipv4Addr>().is_ok()
            || host.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
        {
            return None;
        }
        let ip = addr.parse().ok()?;
        let resolver = dns.parse().ok()?;
        if !public(ip) || !public(resolver) {
            return None;
        }
        Some(Policy {
            origin: origin.into(),
            host: host.to_string(),
            path: path.into(),
            ip,
            resolver,
            port: 443,
            dns_port: 53,
            ca: "/etc/ssl/certs/ca-certificates.crt",
        })
    }
}
pub fn worker(args: &[String]) -> ! {
    let r = policy(&args[2], &args[3])
        .ok_or(5u8)
        .and_then(transport::fetch);
    std::process::exit(r.err().unwrap_or(0).into())
}
fn route_socket() -> Option<File> {
    // SAFETY: initialized sockaddr_nl, no privileged groups, unique fd ownership.
    unsafe {
        let raw = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if raw < 0 {
            return None;
        }
        let fd = File::from_raw_fd(raw);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        addr.nl_groups = 1 | 16 | 64;
        if libc::bind(
            raw,
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&addr) as _,
        ) != 0
        {
            return None;
        }
        Some(fd)
    }
}
fn snapshot() -> Option<&'static str> {
    let dev = fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|s| s != "lo");
    let Some(dev) = dev else {
        return Some("Absent");
    };
    if fs::read_to_string(format!("/sys/class/net/{dev}/operstate"))
        .ok()?
        .trim()
        != "up"
    {
        return Some("Down");
    }
    let mut head = std::ptr::null_mut();
    let mut address = false;
    // SAFETY: walk the kernel snapshot only while the getifaddrs allocation is live.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut it = head;
        while !it.is_null() {
            let a = &*it;
            if !a.ifa_addr.is_null()
                && (*a.ifa_addr).sa_family as i32 == libc::AF_INET
                && std::ffi::CStr::from_ptr(a.ifa_name).to_bytes() == dev.as_bytes()
            {
                address = true
            }
            it = a.ifa_next;
        }
        libc::freeifaddrs(head);
    }
    if !address {
        return Some("Configuring");
    }
    let routes = fs::read_to_string("/proc/net/route").ok()?;
    if routes.lines().any(|line| {
        let mut f = line.split_whitespace();
        f.next() == Some(&dev) && f.next() == Some("00000000") && f.nth(5) == Some("00000000")
    }) {
        Some("Unverified")
    } else {
        Some("Local")
    }
}
struct Job {
    owner: String,
    t: Token,
    child: Child,
    file: File,
    start: Instant,
}
impl Drop for Job {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub struct Net {
    fd: Option<File>,
    state: &'static str,
    epoch: u64,
    gen: u64,
    next: u64,
    jobs: Vec<Job>,
    result: Option<&'static str>,
}
impl Net {
    pub fn new(epoch: u64) -> Self {
        let mut n = Self {
            fd: route_socket(),
            state: "Unknown",
            epoch,
            gen: 1,
            next: 0,
            jobs: Vec::new(),
            result: None,
        };
        n.refresh();
        n
    }
    pub fn refresh(&mut self) {
        let Some(fd) = &self.fd else { return };
        let mut buf = [0u8; 8192];
        let mut change = self.gen == 1;
        for _ in 0..64 {
            // SAFETY: nonblocking receive into a valid byte buffer. Any notification invalidates the snapshot.
            let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
                    change = true
                }
                break;
            }
            change = true;
        }
        if change {
            self.gen += 1;
            self.jobs.clear();
            self.result = None;
            self.state = snapshot().unwrap_or("Unknown");
        }
        self.jobs
            .retain(|j| j.start.elapsed() < Duration::from_secs(10));
    }
    pub fn info(&self) -> (u64, u64, &'static str, u32) {
        (
            self.epoch,
            self.gen,
            self.result.unwrap_or(self.state),
            self.jobs.len() as u32,
        )
    }
    pub fn gone(&mut self, name: &str) {
        self.jobs.retain(|j| j.owner != name)
    }
    pub fn start(
        &mut self,
        name: &str,
        (e, g, origin, path, foreground): (u64, u64, String, String, bool),
    ) -> Outcome<Token> {
        if !foreground || policy(&origin, &path).is_none() {
            return Err("Denied");
        }
        if (e, g) != (self.epoch, self.gen) || self.state != "Unverified" {
            return Err("Unavailable");
        }
        if self.jobs.len() >= 2 {
            return Err("Busy");
        }
        self.next += 1;
        let t = (e, g, self.next);
        // SAFETY: NUL terminated name, owned anonymous output never inherited except as stdout.
        let fd = unsafe { libc::memfd_create(c"response".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            return Err("Limit");
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let child = Command::new("/proc/self/exe")
            .args(["resource", "network", "fetch", &origin, &path])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(file.try_clone().map_err(|_| "Limit")?)
            .spawn()
            .map_err(|_| "Limit")?;
        self.jobs.push(Job {
            owner: name.into(),
            t,
            child,
            file,
            start: Instant::now(),
        });
        eprintln!("M53 proxy start {}", t.2);
        Ok(t)
    }
    fn index(&self, name: &str, t: Token) -> Outcome<usize> {
        self.jobs
            .iter()
            .position(|j| j.owner == name && j.t == t)
            .ok_or("Stale")
    }
    pub fn cancel(&mut self, name: &str, t: Token) -> Outcome<()> {
        let i = self.index(name, t)?;
        self.jobs.swap_remove(i);
        Ok(())
    }
    pub fn status(&mut self, name: &str, t: Token) -> Outcome<&'static str> {
        let i = self.index(name, t)?;
        let j = &mut self.jobs[i];
        match j.child.try_wait().map_err(|_| "Failed")? {
            None => Ok(if j.file.metadata().map_err(|_| "Failed")?.len() > 0 {
                "Headers"
            } else {
                "Pending"
            }),
            Some(s) if s.success() => Ok("Ready"),
            Some(s) => {
                self.jobs.swap_remove(i);
                self.result = Some("Restricted");
                Ok(match s.code() {
                    Some(1) => "DNS",
                    Some(2) => "TLS",
                    Some(4) => "Limit",
                    _ => "HTTP",
                })
            }
        }
    }
    pub fn read(&mut self, name: &str, t: Token) -> Outcome<(u32, u32, OwnedFd)> {
        if self.status(name, t)? != "Ready" {
            return Err("Pending");
        }
        let j = self.jobs.swap_remove(self.index(name, t)?);
        let size = j.file.metadata().map_err(|_| "Failed")?.len();
        if !(2..=1048577).contains(&size) {
            return Err("Invalid");
        }
        let mut b = vec![0; size as usize - 1];
        j.file.read_exact_at(&mut b, 1).map_err(|_| "Failed")?;
        let fd = data::seal(&b).map_err(|_| "Limit")?;
        self.refresh();
        if self.gen != t.1 || j.start.elapsed() >= Duration::from_secs(10) {
            return Err("Stale");
        }
        self.result = Some("Verified");
        eprintln!("M53 proxy deliver {}", t.2);
        Ok((200, b.len() as u32, fd))
    }
}

#[cfg(all(test, not(feature = "network-lab")))]
#[test]
fn reject_nonpublic_targets() {
    for s in [
        "127.0.0.1",
        "0.0.0.0",
        "10.0.2.100",
        "100.64.4.1",
        "169.254.1.1",
        "172.17.1.1",
        "192.168.1.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        assert!(!public(s.parse().unwrap()));
    }
    assert!(public("1.1.1.1".parse().unwrap()));
}
