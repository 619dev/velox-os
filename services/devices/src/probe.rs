//! Guest-only client, excluded from the normal service.
use super::*;
use std::os::unix::process::CommandExt;
pub fn run(d: Device, args: &[String]) -> Result<()> {
    let action = args[0].as_str();
    let app = if action.starts_with("consumer") { 2 } else { 1 };
    if env::var_os("M2_CLIENT").is_none() {
        let uid = 60000 + app;
        return Err(std::process::Command::new(env::current_exe()?)
            .arg(d.key)
            .args(args)
            .env("M2_CLIENT", "yes")
            .uid(uid)
            .gid(uid)
            .exec()
            .into());
    }
    let start = Instant::now();
    let (c, name) = loop {
        if let Ok(c) = connect() {
            if let Ok(name) = DBusProxy::new(&c)?.get_name_owner(d.name.try_into()?) {
                break (c, name);
            }
        }
        if start.elapsed() > Duration::from_secs(12) {
            return Err("discovery timeout".into());
        }
        thread::sleep(Duration::from_millis(100))
    };
    if DBusProxy::new(&c)?.get_connection_unix_user(name.as_ref().clone().into())? != d.uid {
        return Err("wrong owner".into());
    }
    let call = |op: &str| c.call_method(Some(name.as_str()), PATH, Some(API), op, &());
    let (epoch, ready) = loop {
        let (epoch, ready, count): (u32, bool, u32) = call("Describe")?.body().deserialize()?;
        if count == 0 {
            break (epoch, ready);
        }
        if start.elapsed() > Duration::from_secs(12) {
            return Err("lease leak".into());
        }
        thread::sleep(Duration::from_millis(50));
    };
    if action == "audit" {
        let p: (bool, bool) = call("Audit")?.body().deserialize()?;
        assert_eq!(p, (true, true));
    }
    let invoke = |b: Vec<u8>| c.call_method(Some(name.as_str()), PATH, Some(API), "Invoke", &b);
    let reply = |b: Vec<u8>| -> Result<Vec<u8>> { Ok(invoke(b)?.body().deserialize()?) };
    if args.len() == 3 {
        let old = wire::packet(32, 2, 3, args[2].parse()?, app, args[1].parse()?);
        assert_eq!(reply(old)?[3], types::Status::Stale as u8);
    }
    assert_eq!(
        reply(wire::packet(32, 0, 1, 0, 3 - app, epoch))?[3],
        types::Status::Denied as u8
    );
    let r = reply(wire::packet(32, 0, 1, 0, app, epoch))?;
    assert_eq!(r[3], 0);
    let ch = wire::word(&r, 4);
    assert_ne!(ch, 0);
    let b = wire::packet(32, 2, 2, ch, app, epoch);
    if action == "missing" {
        assert!(!ready);
        assert!(
            matches!(invoke(b),Err(zbus::Error::MethodError(e,_,_)) if e.as_str()=="org.velox.Unavailable")
        );
    } else {
        assert!(ready);
        let r = reply(b)?;
        assert_eq!(r[3], 0);
        if d.key == "battery" {
            assert_eq!(wire::word(&r, 6), 73)
        } else {
            assert_eq!(
                [wire::word(&r, 8), wire::word(&r, 9), wire::word(&r, 10)],
                [0, 0, 9807]
            )
        }
    }
    let (_, _, count): (u32, bool, u32) = call("Describe")?.body().deserialize()?;
    assert_eq!(count, 1);
    println!("{epoch} {ch}");
    if action == "consumer" || action == "pin" {
        loop {
            thread::park()
        }
    }
    c.close()?;
    Ok(())
}
