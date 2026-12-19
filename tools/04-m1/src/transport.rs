use crate::wire::{State, MAX};
use std::{
    collections::HashMap,
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::net::{UnixListener, UnixStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use zbus::{
    blocking::{connection::Builder, fdo::DBusProxy, Connection, MessageIterator},
    message::Type,
    MatchRule, Message,
};
// Encode D-Bus ay as a single byte span, avoiding a per-element Serde loop.
struct Bytes<'a>(&'a [u8]);
impl zbus::zvariant::Type for Bytes<'_> {
    const SIGNATURE: &'static zbus::zvariant::Signature =
        <Vec<u8> as zbus::zvariant::Type>::SIGNATURE;
}
impl serde::Serialize for Bytes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}
const BUS: &str = "org.velox.M1";
const PATH: &str = "/org/velox/M1";
const SOCK: &str = "/tmp/m1.sock";
fn dial() -> Connection {
    let c = Builder::address("unix:path=/tmp/m1.bus")
        .unwrap()
        .max_queued(96)
        .build()
        .unwrap();
    let rule = MatchRule::builder()
        .msg_type(Type::Signal)
        .sender("org.freedesktop.DBus")
        .unwrap()
        .interface("org.freedesktop.DBus")
        .unwrap()
        .member("NameOwnerChanged")
        .unwrap()
        .build();
    DBusProxy::new(&c).unwrap().add_match_rule(rule).unwrap();
    c
}
fn uid(s: &UnixStream) -> u32 {
    let mut v = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut n = std::mem::size_of_val(&v) as libc::socklen_t;
    // Linux SO_PEERCRED writes at most n bytes into a live, aligned ucred.
    assert_eq!(
        unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut v as *mut libc::ucred).cast(),
                &mut n,
            )
        },
        0
    );
    assert_eq!(n as usize, std::mem::size_of_val(&v));
    v.uid
}
fn send(mut s: &UnixStream, b: &[u8]) -> std::io::Result<()> {
    s.write_all(&(b.len() as u32).to_le_bytes())?;
    s.write_all(b)
}
fn recv(mut s: &UnixStream) -> Option<Vec<u8>> {
    let mut n = [0; 4];
    s.read_exact(&mut n).ok()?;
    let n = u32::from_le_bytes(n) as usize;
    if n > MAX + 1 {
        return None;
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b).ok()?;
    Some(b)
}
fn loss(m: &Message) -> Option<String> {
    let h = m.header();
    if h.sender()?.as_str() != "org.freedesktop.DBus" || h.member()?.as_str() != "NameOwnerChanged"
    {
        return None;
    }
    let (name, _, new): (String, String, String) = m.body().deserialize().ok()?;
    new.is_empty().then_some(name)
}
pub enum Route {
    Unix(Arc<Mutex<UnixStream>>),
    Bus(Connection, Message),
}
fn reply(out: Vec<(Route, Vec<u8>)>) {
    for (r, b) in out {
        match r {
            Route::Unix(s) => {
                let g = s.lock().unwrap();
                if send(&g, &b).is_err() {
                    let _ = g.shutdown(std::net::Shutdown::Both);
                }
            }
            Route::Bus(c, m) => {
                let _ = c.reply(&m.header(), &Bytes(&b));
            }
        }
    }
}
pub fn serve(bus: bool, epoch: u32) {
    let state = Arc::new(Mutex::new(State::new(epoch)));
    let timer = state.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(10));
        let out = timer.lock().unwrap().expire();
        reply(out)
    });
    if bus {
        let c = dial();
        let it = MessageIterator::from(&c);
        let proxy = DBusProxy::new(&c).unwrap();
        c.request_name(BUS).unwrap();
        let mut users = HashMap::new();
        println!("READY");
        for m in it {
            let m = m.unwrap();
            let h = m.header();
            if let Some(name) = loss(&m) {
                users.remove(&name);
                state.lock().unwrap().gone(&name);
                continue;
            }
            if h.message_type() != Type::MethodCall
                || h.path().map(|x| x.as_str()) != Some(PATH)
                || h.interface().map(|x| x.as_str()) != Some(BUS)
                || h.member().map(|x| x.as_str()) != Some("Invoke")
            {
                continue;
            }
            let Some(sender) = h.sender() else { continue };
            let key = sender.to_string();
            if !users.contains_key(&key) {
                let Ok(user) = proxy.get_connection_unix_user(sender.clone().into()) else {
                    continue;
                };
                users.insert(key.clone(), user);
            }
            let body = m.body();
            let Ok(bytes) = body.deserialize::<&[u8]>() else {
                continue;
            };
            let b = bytes[..bytes.len().min(MAX + 1)].to_vec();
            let out = state
                .lock()
                .unwrap()
                .handle(&key, users[&key], Route::Bus(c.clone(), m), b);
            reply(out)
        }
    } else {
        let _ = std::fs::remove_file(SOCK);
        let listener = UnixListener::bind(SOCK).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(SOCK, std::fs::Permissions::from_mode(0o666)).unwrap();
        println!("READY");
        let clients = Arc::new(());
        for (n, s) in listener.incoming().enumerate() {
            let s = s.unwrap();
            let user = uid(&s);
            if !(60001..=60002).contains(&user) || Arc::strong_count(&clients) > 16 {
                continue;
            }
            s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(45))).unwrap();
            let token = clients.clone();
            let state = state.clone();
            thread::spawn(move || {
                let _token = token;
                let key = n.to_string();
                let w = Arc::new(Mutex::new(s.try_clone().unwrap()));
                while let Some(b) = recv(&s) {
                    let out = state
                        .lock()
                        .unwrap()
                        .handle(&key, user, Route::Unix(w.clone()), b);
                    reply(out)
                }
                state.lock().unwrap().gone(&key);
            });
        }
    }
}
pub enum Link {
    Unix(UnixStream),
    Bus(Connection, String),
}
pub enum Reader {
    Unix(UnixStream),
    Bus(MessageIterator, String),
}
impl Link {
    pub fn open(bus: bool) -> (Self, Reader) {
        if !bus {
            let s = UnixStream::connect(SOCK).unwrap();
            assert_eq!(uid(&s), 60003);
            return (Self::Unix(s.try_clone().unwrap()), Reader::Unix(s));
        }
        let c = dial();
        let proxy = DBusProxy::new(&c).unwrap();
        let owner = proxy.get_name_owner(BUS.try_into().unwrap()).unwrap();
        assert_eq!(
            proxy
                .get_connection_unix_user(owner.as_ref().clone().into())
                .unwrap(),
            60003
        );
        let it = MessageIterator::from(&c);
        (
            Self::Bus(c, owner.to_string()),
            Reader::Bus(it, owner.to_string()),
        )
    }
    pub fn send(&self, b: &[u8]) {
        match self {
            Self::Unix(s) => send(s, b).unwrap(),
            Self::Bus(c, name) => c
                .send(
                    &Message::method_call(PATH, "Invoke")
                        .unwrap()
                        .destination(name.as_str())
                        .unwrap()
                        .interface(BUS)
                        .unwrap()
                        .build(&Bytes(b))
                        .unwrap(),
                )
                .unwrap(),
        }
    }
}
impl Reader {
    pub fn read(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Unix(s) => recv(s),
            Self::Bus(it, name) => loop {
                let m = it.next()?.ok()?;
                if loss(&m).as_ref() == Some(name) {
                    return None;
                }
                let h = m.header();
                if h.message_type() == Type::MethodReturn
                    && h.sender().map(|s| s.as_str()) == Some(name.as_str())
                {
                    return Some(m.body().deserialize::<&[u8]>().ok()?.to_vec());
                }
            },
        }
    }
}
