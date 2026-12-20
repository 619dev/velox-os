use super::*;
const NAME: Option<&str> = Some("org.velox.Network1");
const ORIGIN: &str = "https://velox.test:8443";
type Snap = (u64, u64, String, u32);
fn snapshot(c: &Connection) -> Result<Snap> {
    Ok(c.call_method(NAME, PATH, Some(API), "Snapshot", &())?
        .body()
        .deserialize()?)
}
fn get(c: &Connection, origin: &str, path: &str, front: bool) -> Result<Token> {
    let (e, g, _, _) = snapshot(c)?;
    Ok(
        c.call_method(NAME, PATH, Some(API), "Get", &(e, g, origin, path, front))?
            .body()
            .deserialize()?,
    )
}
fn poll(c: &Connection, t: Token) -> Result<String> {
    loop {
        let state: String = c
            .call_method(NAME, PATH, Some(API), "Poll", &t)?
            .body()
            .deserialize()?;
        if state != "Pending" {
            return Ok(state);
        }
        thread::sleep(Duration::from_millis(25));
    }
}
fn take(c: &Connection, t: Token) -> Result<(u32, u32, OwnedFd)> {
    Ok(c.call_method(NAME, PATH, Some(API), "Take", &t)?
        .body()
        .deserialize()?)
}
pub fn run(c: &Connection, args: &[String]) -> Result<()> {
    let cmd = args[1].as_str();
    if cmd == "net-state" {
        for _ in 0..60 {
            let s = snapshot(c)?;
            if args[2] == s.2 {
                println!("M53 state {} {} {}", s.2, s.1, s.3);
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100))
        }
        return Err(format!("state mismatch {:?}", snapshot(c)?).into());
    }
    if cmd == "net-deny" {
        assert!(snapshot(c).is_err());
        println!("M53 denied");
        return Ok(());
    }
    if cmd == "net-offline" {
        assert_eq!(snapshot(c)?.2, "Absent");
        assert!(get(c, ORIGIN, "/ok", true).is_err());
        println!("M53 absent");
        return Ok(());
    }
    if cmd == "net-hold" {
        let t = get(c, ORIGIN, "/slow", true)?;
        assert_eq!(poll(c, t)?, "Headers");
        println!("M53 headers");
        for _ in 0..60 {
            if snapshot(c)?.1 != t.1 {
                assert!(take(c, t).is_err());
                println!("M53 discarded");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(75))
        }
        return Err("missing link change".into());
    }
    let other = Builder::address(BUS)?.build()?;
    for k in 1..=10 {
        for origin in [
            "http://velox.test:8443",
            "https://other.test:8443",
            "https://user@velox.test:8443",
            "https://127.0.0.1",
            "https://velox.test:8443.evil",
        ] {
            assert!(get(c, origin, "/ok", true).is_err());
        }
        assert!(get(c, ORIGIN, "//other.test", true).is_err());
        assert!(get(c, ORIGIN, "/ok", false).is_err());
        println!("M53 blocked {k}");
        for (path, expected) in [
            ("/dns", "DNS"),
            ("/cert", "TLS"),
            ("/redirect", "HTTP"),
            ("/limit", "Limit"),
        ] {
            let t = get(c, ORIGIN, path, true)?;
            let state = poll(c, t)?;
            assert_eq!(state, expected);
            assert!(take(c, t).is_err());
            assert_eq!(snapshot(c)?.2, "Restricted");
            println!("M53 {state} {k} {}", t.2);
        }
        for method in ["Cancel", "Revoke", "Background"] {
            let t = get(c, ORIGIN, "/slow", true)?;
            assert_eq!(poll(c, t)?, "Headers");
            assert!(other
                .call_method(NAME, PATH, Some(API), "Cancel", &t)
                .is_err());
            c.call_method(NAME, PATH, Some(API), method, &t)?;
            assert!(take(c, t).is_err());
            assert!(c.call_method(NAME, PATH, Some(API), method, &t).is_err());
            println!("M53 {method} {k} {}", t.2);
        }
    }
    let t = get(c, ORIGIN, "/timeout", true)?;
    let u = get(&other, ORIGIN, "/slow", true)?;
    assert!(get(c, ORIGIN, "/ok", true).is_err());
    drop(other);
    assert_eq!(poll(c, t)?, "Headers");
    thread::sleep(Duration::from_millis(10300));
    assert!(take(c, t).is_err());
    assert_eq!(snapshot(c)?.3, 0);
    println!("M53 quota-timeout {} {}", t.2, u.2);
    for k in 1..=100 {
        let start = Instant::now();
        let t = get(c, ORIGIN, "/ok", true)?;
        loop {
            match poll(c, t)?.as_str() {
                "Headers" => thread::sleep(Duration::from_millis(15)),
                "Ready" => break,
                s => return Err(s.to_owned().into()),
            }
        }
        let (status, len, fd) = take(c, t)?;
        assert_eq!((status, len), (200, 65536));
        assert_eq!(data::read(fd, len)?, b"Velox05!".repeat(8192));
        assert!(take(c, t).is_err());
        assert_eq!(snapshot(c)?.2, "Verified");
        println!("M53 ok {k} {} {}", t.2, start.elapsed().as_millis());
    }
    Ok(())
}
