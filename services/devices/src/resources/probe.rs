//! Diagnostic client. It drops privilege before opening the bus.
use super::*;
use std::{os::unix::process::CommandExt, thread};
use zbus::blocking::connection::Builder;
mod capture;
mod network;
mod playback;
type Info = (u64, u64, bool, u32);
pub fn run(kind: Kind, args: &[String]) -> Result<()> {
    let action = &args[1];
    let uid = if action.starts_with("cam-") && action != "cam-deny" {
        61002
    } else if action == "deny" || action == "net-deny" {
        60002
    } else {
        60001
    };
    if env::var_os("RESOURCE_CLIENT").is_none() {
        return Err(std::process::Command::new(env::current_exe()?)
            .arg("resource")
            .args(args)
            .env("RESOURCE_CLIENT", "1")
            .uid(uid)
            .gid(uid)
            .exec()
            .into());
    }
    if action.starts_with("cam-") {
        return capture::run(args);
    }
    let (_, name, _, format, max) = kind.spec();
    let connect = || Builder::address(BUS)?.build();
    if action.starts_with("net-") {
        return network::run(&connect()?, args);
    }
    let describe = |c: &Connection| -> Result<Info> {
        Ok(c.call_method(Some(name), PATH, Some(API), "Describe", &())?
            .body()
            .deserialize()?)
    };
    if action == "deny" || action == "net-deny" {
        let c = connect()?;
        assert!(describe(&c).is_err());
        return Ok(());
    }
    let start = Instant::now();
    let (c, info) = loop {
        if let Ok(c) = connect() {
            if let Ok(info) = describe(&c) {
                if (action == "absent") == !info.2 && (action != "empty" || info.3 == 0) {
                    break (c, info);
                }
            }
        }
        if start.elapsed() > Duration::from_secs(15) {
            return Err("timeout".into());
        }
        thread::sleep(Duration::from_millis(150))
    };
    let (epoch, generation, online, _) = info;
    if kind == Kind::Audio && action.starts_with("pcm") {
        return playback::run(&c, info, args);
    }
    let begin = |id: u64| -> Result<Token> {
        Ok(c.call_method(
            Some(name),
            PATH,
            Some(API),
            "Begin",
            &(1u32, epoch, generation, id, format, max, 10000u32),
        )?
        .body()
        .deserialize()?)
    };
    let cancel = |client: &Connection, t: Token| {
        client.call_method(Some(name), PATH, Some(API), "Cancel", &t)
    };
    if !online {
        assert!(begin(1).is_err());
        return Ok(());
    }
    if args.len() == 4 {
        let old = (args[2].parse()?, args[3].parse()?, 1);
        assert_ne!(old, (epoch, generation, 1));
        assert!(cancel(&c, old).is_err());
    }
    let t = begin(1)?;
    if action == "hold" {
        println!("{epoch} {generation}");
        loop {
            thread::sleep(Duration::from_secs(1))
        }
    }
    if action == "audit" {
        let other = connect()?;
        assert!(cancel(&other, t).is_err());
        assert!(begin(1).is_err());
        assert!(begin(2).is_err());
    }
    if kind == Kind::Audio {
        let b = vec![7u8; max as usize];
        let sum: u32 = c
            .call_method(Some(name), PATH, Some(API), "Write", &(t, data::seal(&b)?))?
            .body()
            .deserialize()?;
        assert_eq!(sum, max * 7)
    } else {
        let fd: OwnedFd = c
            .call_method(Some(name), PATH, Some(API), "Read", &t)?
            .body()
            .deserialize()?;
        let b = data::read(fd, max)?;
        assert_eq!(b, Controlled(kind).output(max)?)
    }
    assert!(cancel(&c, t).is_err());
    cancel(&c, begin(2)?)?;
    assert_eq!(describe(&c)?.3, 0);
    println!("{epoch} {generation}");
    Ok(())
}
