mod bench;
mod transport;
pub mod types;
mod wire;
use bench::Client;
use std::{
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};
use wire::*;
fn security(bus: bool) {
    let mut a = Client::open(bus, 1);
    let b = Client::open(bus, 1);
    for size in [65537, 64] {
        let p = a.next(size, 1);
        let r = a.call(&p, if size > MAX { 1 } else { 0 });
        if size <= MAX {
            assert_eq!(p, r)
        }
    }
    let p = a.next(32, 2);
    assert_eq!(word(&a.call(&p, 0), 6), 73);
    let old = b.channel;
    drop(b);
    let mut b = Client::open(bus, 1);
    for _ in 0..100 {
        let mut p = b.next(64, 1);
        put(&mut p, 4, old);
        b.call(&p, 7);
    }
    let mut ids = vec![];
    for _ in 0..32 {
        let p = a.next(64, 3);
        a.link.send(&p);
        ids.push(a.id)
    }
    let p = a.next(64, 1);
    a.call(&p, 10);
    let p = b.next(64, 2);
    b.call(&p, 10);
    for id in ids {
        let mut p = a.next(32, 4);
        put(&mut p, 6, id);
        a.link.send(&p);
        let canceled = a.rx.read().unwrap();
        assert_eq!((word(&canceled, 1), canceled[3]), (id, 11));
        let ack = a.rx.read().unwrap();
        assert_eq!((word(&ack, 1), ack[3]), (a.id, 0));
        let mut p = a.next(32, 5);
        put(&mut p, 6, id);
        a.call(&p, 12);
    }
    let mut p = a.next(64, 3);
    put(&mut p, 5, 20);
    a.call(&p, 5);
    let mut p = a.next(32, 5);
    put(&mut p, 6, a.id - 1);
    a.call(&p, 12);
    let p = a.next(64, 1);
    a.call(&p, 0);
    a.call(&p, 8);
    let p = a.next(32, 6);
    a.call(&p, 0);
    let p = a.next(64, 1);
    a.call(&p, 6);
    println!("SEC size=65537+64 stale=100 quota=32+1 secondary=limited cancel=32 late=33 timeout=1 duplicate=1 revoked=1");
}
fn child(mode: &str, job: &str, uid: u32) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args([mode, job]).uid(uid).gid(uid);
    c
}
fn ready(mut cmd: Command) -> Child {
    let mut c = cmd.stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "READY");
    c
}
fn launch(mode: &str, epoch: &str) -> Child {
    let mut cmd = child(mode, "serve", 60003);
    cmd.arg(epoch);
    ready(cmd)
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let mode = &args[1];
    let bus = mode == "bus";
    match args[2].as_str() {
        "serve" => transport::serve(bus, args[3].parse().unwrap()),
        "security" => security(bus),
        "spoof" => {
            let (link, mut rx) = transport::Link::open(bus);
            for id in 1..=100 {
                link.send(&packet(64, 0, id, 0, 1, 1));
                assert_eq!(rx.read().unwrap()[3], 6)
            }
            println!("SEC spoof=100 denied=100");
        }
        "die" => {
            let mut a = Client::open(bus, 1);
            let p = a.next(64, 3);
            a.link.send(&p);
            let p = a.next(64, 1);
            a.call(&p, 0);
            println!("READY");
            assert!(a.rx.read().is_none());
        }
        "replay" => {
            let mut a = Client::open(bus, 2);
            for _ in 0..100 {
                let mut p = a.next(64, 1);
                put(&mut p, 3, 1);
                a.call(&p, 7);
            }
            let p = a.next(64, 1);
            a.call(&p, 0);
            println!("SEC restart=100 denied=100 fresh=ok");
        }
        "bench" => bench::run(
            mode,
            &mut args[3..].iter().map(|x| x.parse().unwrap()).collect(),
        ),
        "run" => {
            println!("BEGIN {mode}");
            let mut daemon = if bus {
                let mut cmd = Command::new("dbus-daemon");
                cmd.args(["--nofork", "--config-file=/bus.conf", "--print-address=1"]);
                let mut d = cmd.stdout(Stdio::piped()).spawn().unwrap();
                let mut line = String::new();
                BufReader::new(d.stdout.take().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                assert!(line.starts_with("unix:"));
                Some(d)
            } else {
                None
            };
            let mut server = launch(mode, "1");
            for (job, uid) in [("spoof", 60002), ("security", 60001)] {
                assert!(child(mode, job, uid).status().unwrap().success());
            }
            let mut observer = ready(child(mode, "die", 60001));
            server.kill().unwrap();
            server.wait().unwrap();
            assert!(observer.wait().unwrap().success());
            println!("SEC death=detected");
            thread::sleep(Duration::from_millis(100));
            let mut server = launch(mode, "2");
            assert!(child(mode, "replay", 60001).status().unwrap().success());
            let mut bench = child(mode, "bench", 60001);
            bench.arg(server.id().to_string());
            if let Some(d) = &daemon {
                bench.arg(d.id().to_string());
            }
            assert!(bench.status().unwrap().success());
            server.kill().unwrap();
            server.wait().unwrap();
            if let Some(d) = &mut daemon {
                d.kill().unwrap();
                d.wait().unwrap();
            }
            println!("PASS {mode}");
        }
        _ => panic!(),
    }
}

#[cfg(test)]
mod vectors;
