//! One process per GET. No resolver search list, HTTP proxy, redirects or cookies.
use super::Policy;
use std::{
    ffi::{c_void, CString},
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    os::fd::AsRawFd,
    time::Duration,
};
type Ptr = *mut c_void;
#[link(name = "libssl.so.3", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn TLS_client_method() -> Ptr;
    fn SSL_CTX_new(m: Ptr) -> Ptr;
    fn SSL_CTX_free(ctx: Ptr);
    fn SSL_CTX_load_verify_locations(ctx: Ptr, file: *const libc::c_char, dir: Ptr) -> i32;
    fn SSL_CTX_set_verify(ctx: Ptr, mode: i32, cb: Ptr);
    fn SSL_new(ctx: Ptr) -> Ptr;
    fn SSL_free(ssl: Ptr);
    fn SSL_set_fd(ssl: Ptr, fd: i32) -> i32;
    fn SSL_ctrl(ssl: Ptr, cmd: i32, arg: libc::c_long, p: Ptr) -> libc::c_long;
    fn SSL_set1_host(ssl: Ptr, host: *const libc::c_char) -> i32;
    fn SSL_connect(ssl: Ptr) -> i32;
    fn SSL_write(ssl: Ptr, b: *const u8, n: i32) -> i32;
    fn SSL_read(ssl: Ptr, b: *mut u8, n: i32) -> i32;
}
struct Tls(Ptr, Ptr);
impl Drop for Tls {
    fn drop(&mut self) {
        // SAFETY: both pointers are exclusively owned, OpenSSL accepts null cleanup.
        unsafe {
            SSL_free(self.1);
            SSL_CTX_free(self.0)
        }
    }
}
fn connect(ip: Ipv4Addr, port: u16) -> Option<TcpStream> {
    let limit = Duration::from_secs(4);
    let s = TcpStream::connect_timeout(&(ip, port).into(), limit).ok()?;
    s.set_read_timeout(Some(limit)).ok()?;
    s.set_write_timeout(Some(limit)).ok()?;
    Some(s)
}
fn dns(p: &Policy) -> Option<()> {
    let mut s = connect(p.resolver, p.dns_port)?;
    let mut id = [0; 2];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut id)
        .ok()?;
    let mut q = id.to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for part in p.host.split('.') {
        q.push(part.len() as u8);
        q.extend(part.as_bytes())
    }
    q.extend([0, 0, 1, 0, 1]);
    s.write_all(&(q.len() as u16).to_be_bytes()).ok()?;
    s.write_all(&q).ok()?;
    let mut n = [0; 2];
    s.read_exact(&mut n).ok()?;
    // Only one compressed IN A answer. Reject aliases, multiple targets and trailing data.
    if u16::from_be_bytes(n) as usize != q.len() + 16 {
        return None;
    }
    let mut a = vec![0; q.len() + 16];
    s.read_exact(&mut a).ok()?;
    let r = &a[q.len()..];
    (a[..2] == id
        && a[2] & 0xfa == 0x80
        && a[3] & 0x4f == 0
        && a[4..12] == [0, 1, 0, 1, 0, 0, 0, 0]
        && a[12..q.len()] == q[12..]
        && r[..6] == [192, 12, 0, 1, 0, 1]
        && r[10..12] == [0, 4]
        && r[12..] == p.ip.octets())
    .then_some(())
}
fn tls(p: &Policy, s: &TcpStream) -> Option<Tls> {
    let name = CString::new(p.host.as_str()).ok()?;
    let ca = CString::new(p.ca).ok()?;
    let null = std::ptr::null_mut();
    // SAFETY: live context, socket and NUL-terminated names for this handshake.
    unsafe {
        let mut t = Tls(SSL_CTX_new(TLS_client_method()), null);
        if t.0.is_null() || SSL_CTX_load_verify_locations(t.0, ca.as_ptr(), null) != 1 {
            return None;
        }
        SSL_CTX_set_verify(t.0, 1, null);
        t.1 = SSL_new(t.0);
        if t.1.is_null()
            || SSL_set_fd(t.1, s.as_raw_fd()) != 1
            || SSL_ctrl(t.1, 55, 0, name.as_ptr().cast_mut().cast()) != 1
            || SSL_set1_host(t.1, name.as_ptr()) != 1
            || SSL_connect(t.1) != 1
        {
            return None;
        }
        Some(t)
    }
}
fn response(t: &Tls, p: &Policy) -> Result<Vec<u8>, u8> {
    let get = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        p.path,
        &p.origin[8..]
    );
    // SAFETY: the TLS handle and bounded buffers remain live throughout each call.
    if unsafe { SSL_write(t.1, get.as_ptr(), get.len() as i32) } != get.len() as i32 {
        return Err(3);
    }
    let mut buf = Vec::new();
    let mut chunk = [0; 8192];
    let mut start = 0;
    let mut len = 0;
    loop {
        let n = unsafe { SSL_read(t.1, chunk.as_mut_ptr(), chunk.len() as i32) };
        if n <= 0 {
            return Err(3);
        }
        buf.extend(&chunk[..n as usize]);
        if start == 0 {
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                if buf.len() > 8192 {
                    return Err(4);
                }
                continue;
            };
            if end > 8192 {
                return Err(4);
            }
            let mut lines = std::str::from_utf8(&buf[..end])
                .map_err(|_| 3u8)?
                .split("\r\n");
            if lines.next() != Some("HTTP/1.1 200 OK") {
                return Err(3);
            }
            let mut ct = false;
            let mut cl = false;
            for line in lines {
                let (k, v) = line.split_once(':').ok_or(3u8)?;
                match k.to_ascii_lowercase().as_str() {
                    "content-type" if !ct && v.trim() == "application/octet-stream" => ct = true,
                    "content-length" if !cl => {
                        len = v.trim().parse::<usize>().map_err(|_| 3u8)?;
                        cl = true
                    }
                    "date" | "connection" | "server" => (),
                    _ => return Err(3),
                }
            }
            if !ct || !cl || len == 0 {
                return Err(3);
            }
            if len > 1048576 {
                return Err(4);
            }
            start = end + 4;
            // Notify the parent only after receiving an accepted response header.
            std::io::stdout().write_all(&[1]).map_err(|_| 3u8)?;
            std::io::stdout().flush().map_err(|_| 3u8)?;
        }
        if buf.len() > start + len {
            return Err(3);
        }
        if buf.len() == start + len {
            return Ok(buf.split_off(start));
        }
    }
}
pub fn fetch(p: Policy) -> Result<(), u8> {
    dns(&p).ok_or(1u8)?;
    let s = connect(p.ip, p.port).ok_or(2u8)?;
    let t = tls(&p, &s).ok_or(2u8)?;
    let b = response(&t, &p)?;
    std::io::stdout().write_all(&b).map_err(|_| 3u8)
}
