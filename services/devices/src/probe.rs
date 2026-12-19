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
    let expected = if action == "linux" {
        args[1].parse::<u32>()?
    } else {
        73
    };
    if action == "missing" || action == "absent" {
        assert!(!ready);
        assert!(
            matches!(invoke(b),Err(zbus::Error::MethodError(e,_,_)) if e.as_str()=="org.velox.Unavailable")
        );
    } else {
        assert!(ready);
        let r = reply(b)?;
        assert_eq!(r[3], 0);
        if d.key == "battery" {
            assert_eq!(wire::word(&r, 6), expected)
        } else {
            assert_eq!(
                [wire::word(&r, 8), wire::word(&r, 9), wire::word(&r, 10)],
                [0, 0, 9807]
            )
        }
    }
    if matches!(action, "stream" | "linux" | "absent" | "controlled") {
        let mut unknown = wire::packet(32, 2, 3, ch, app, epoch);
        unknown[0] = 255;
        assert!(
            matches!(c.call_method(Some(name.as_str()),PATH,Some(API),"Capabilities",&(unknown,0u64,0u32)),Err(zbus::Error::MethodError(e,_,_)) if e.as_str()=="org.velox.Unsupported")
        );
        let mut n = 2;
        let mut request = |op: &str, id: u64, rate: u32| {
            n += 1;
            c.call_method(
                Some(name.as_str()),
                PATH,
                Some(API),
                op,
                &(wire::packet(32, 2, n, ch, app, epoch), id, rate),
            )
        };
        let (version, key, source, status, g, rates): (u32, String, String, String, u64, Vec<u32>) =
            request("Capabilities", 0, 0)?.body().deserialize()?;
        assert_eq!(version, 1);
        assert_eq!(key, d.key);
        println!("HAL capability key={key} source={source} status={status} generation={g} rates={rates:?}");
        if action == "absent" {
            assert_eq!(status, "Absent");
            assert!(source.is_empty());
        } else {
            assert_eq!(status, "Ready");
            assert_eq!(
                source,
                if action == "linux" {
                    "Linux"
                } else {
                    "Controlled"
                }
            );
            if d.key == "battery" {
                let (generation, cap, power, state, at, age, expired): (
                    u64,
                    i32,
                    i32,
                    String,
                    u64,
                    u64,
                    bool,
                ) = request("Battery", 0, 0)?.body().deserialize()?;
                assert_eq!(generation, g);
                assert_eq!(cap, expected as i32);
                if action == "linux" {
                    assert_eq!(power, -1);
                    assert_eq!(state, "Discharging");
                } else {
                    assert_eq!(power, 1);
                    assert_eq!(state, "Idle");
                }
                assert!(!expired);
                println!("HAL battery source={source} generation={g} percent={cap} powered={power} state={state} at={at} age={age}");
            } else {
                assert_eq!(rates, hal::RATES);
                assert!(
                    matches!(request("Subscribe",0,49),Err(zbus::Error::MethodError(e,_,_)) if e.as_str()=="org.velox.Unsupported")
                );
                let mut token = 0;
                for hz in hal::RATES {
                    let (id, actual, generation): (u64, u32, u64) =
                        request("Subscribe", token, hz)?.body().deserialize()?;
                    assert!(id > 0 && (token == 0 || token == id));
                    token = id;
                    assert_eq!((actual, generation), (hz, g));
                    thread::sleep(Duration::from_millis(550));
                    type Row = (u64, u64, u64, f64, f64, f64, i32);
                    let (lost, frames): (u64, Vec<Row>) =
                        request("Drain", id, 0)?.body().deserialize()?;
                    assert!(!frames.is_empty() && frames.len() <= 64);
                    assert!(frames.iter().all(|r| r.0 == g
                        && r.3 == 0.
                        && r.4 == 0.
                        && r.5 == 9.807
                        && r.6 == -1));
                    assert!(frames
                        .windows(2)
                        .all(|w| w[0].1 < w[1].1 && w[0].2 < w[1].2));
                    println!("HAL stream hz={hz} received={} lost={lost}", frames.len());
                }
                for _ in 0..2 {
                    assert!(request("Cancel", token, 0)?.body().deserialize::<bool>()?)
                }
                assert!(
                    matches!(request("Drain",token,0),Err(zbus::Error::MethodError(e,_,_)) if e.as_str()=="org.velox.Stale")
                );
                request("Subscribe", 0, 10)?;
                drop(request);
                assert_eq!(reply(wire::packet(32, 6, n + 1, ch, app, epoch))?[3], 0);
                assert!(
                    invoke(wire::packet(32, 2, n + 2, ch, app, epoch))?
                        .body()
                        .deserialize::<Vec<u8>>()?[3]
                        != 0
                );
            }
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
