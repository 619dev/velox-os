use super::*;
fn jpeg() -> Check<Vec<u8>> {
    fs::read("/etc/velox-test.jpg").disk()
}
fn grant(s: &mut Session) -> Check<String> {
    s.request("files.pick", true, true, true, true)?;
    Ok(string(&s.decide("allow", jpeg)?, "handle")?.into())
}
fn batch(n: u64, h: &str) -> Value {
    json!({"transactionId":format!("{n:032x}"),"changes":[{"key":"note","expectedRevision":if n==1{Value::Null}else{json!((n-1).to_string())},"value":format!("今天去公园 {n}"),"attachments":[{"handle":h}]}]})
}
fn verify(d: &Path, n: u64) -> Check<()> {
    let db = Index::open(d)?;
    ensure(
        db.seq == n
            && db.records["note"]["value"] == format!("今天去公园 {n}")
            && db.objects().len() == 1
            && db.receipts.len() == n as usize,
        OFF,
    )?;
    let count = fs::read_dir(d)
        .disk()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("blob-"))
        .count();
    ensure(count == 1, OFF)?;
    let b = jpeg()?;
    let (id, m) = db.objects().into_iter().next().unwrap();
    ensure(
        m["sha256"] == digest(&b) && fs::read(d.join(format!("blob-{id}"))).disk()? == b,
        OFF,
    )
}
pub(in crate::store) fn run(action: &str, n: u64) -> Check<()> {
    let root = Path::new("/srv");
    if action == "v5-server" {
        return server();
    }
    if action == "v5-services" {
        services()?;
        println!("V5 v5-services PASS");
        return Ok(());
    }
    let d = root.join("alpha");
    let mut s = Session::default();
    if action == "v5-full" || action == "v5-ro" {
        let h = grant(&mut s)?;
        let expected = if action == "v5-full" { "NO_SPACE" } else { OFF };
        let result = s.execute(&d, "storage.commit", &batch(2, &h), || Ok(()));
        ensure(result == Err(expected), FAIL)?;
        ensure(Index::open(&d)?.seq == 1, FAIL)?;
        println!("V5 {action} {expected} old seq=1 PASS");
        return Ok(());
    }
    if action == "v5-seed" {
        fs::create_dir(&d).disk()?;
        sync(root)?;
        let h = grant(&mut s)?;
        s.execute(&d, "storage.commit", &batch(1, &h), || Ok(()))?;
        verify(&d, 1)?;
    } else if action == "v5-tests" {
        tests()?
    } else {
        verify(&d, n)?;
        println!("V5 recovery seq={n} one-blob PASS");
        if action == "v5-write" {
            let h = grant(&mut s)?;
            let _ = lab::ARMED.set(());
            let result = s.execute(&d, "storage.commit", &batch(n + 1, &h), || Ok(()))?;
            let (mut peer, _client) = UnixStream::pair().disk()?;
            respond(&mut peer, &json!({"ok":result})).disk()?;
            return Err(OFF);
        }
    }
    println!("V5 {action} PASS");
    Ok(())
}
fn tests() -> Check<()> {
    quota(64 * M)?;
    ensure(quota(64 * M + 1) == Err("QUOTA_EXCEEDED"), OFF)?;
    for i in 1..=10 {
        let mut s = Session::default();
        for (decl, front, tap, device, code) in [
            (false, true, true, true, "NOT_DECLARED"),
            (true, false, true, true, "NOT_FOREGROUND"),
            (true, true, false, true, "DENIED"),
            (true, true, true, false, "UNAVAILABLE"),
        ] {
            ensure(
                s.request("camera.capture", decl, front, tap, device) == Err(code),
                OFF,
            )?;
        }
        for (answer, code) in [
            ("deny", "DENIED"),
            ("cancel", "CANCELLED"),
            ("reset", OLD),
            ("timeout", "TIMEOUT"),
            ("busy", BUSY),
        ] {
            s.request("camera.capture", true, true, true, true)?;
            ensure(
                s.request("files.pick", true, true, true, true) == Err(BUSY),
                OFF,
            )?;
            if answer == "reset" {
                s.reset()
            }
            if answer == "timeout" {
                s.pending.as_mut().unwrap().1 -= Duration::from_secs(120)
            }
            ensure(
                s.decide(if answer == "busy" { "allow" } else { answer }, || {
                    Err(BUSY)
                }) == Err(code),
                OFF,
            )?;
            ensure(s.handles.is_empty() && s.pending.is_none(), OFF)?;
        }
        s.request("camera.capture", true, true, true, true)?;
        ensure(
            s.decide("allow", || Err("CANCELLED")) == Err("CANCELLED"),
            OFF,
        )?;
        let h = grant(&mut s)?;
        s.reset();
        ensure(s.bytes(&h) == Err(OLD), OFF)?;
        let h = grant(&mut s)?;
        s.handles.get_mut(&h).unwrap().0 -= Duration::from_secs(59);
        s.bytes(&h)?;
        s.handles.get_mut(&h).unwrap().0 -= Duration::from_secs(1);
        ensure(s.bytes(&h) == Err(OLD), OFF)?;
        for (a, b) in [("first", "second"), ("second", "first")] {
            let d = PathBuf::from(format!("/srv/{a}{i}"));
            let other = PathBuf::from(format!("/srv/{b}-isolated{i}"));
            fs::create_dir(&d).disk()?;
            fs::create_dir(&other).disk()?;
            let h = grant(&mut s)?;
            let p = batch(1, &h);
            let mut foreign = Session::default();
            ensure(
                foreign.execute(&other, "storage.commit", &p, || Ok(())) == Err(OLD),
                OFF,
            )?;
            ensure(
                s.execute(&d, "storage.commit", &p, || Err("NOT_FOREGROUND"))
                    == Err("NOT_FOREGROUND"),
                OFF,
            )?;
            let res = s.execute(&d, "storage.commit", &p, || Ok(()))?;
            for _ in 0..2 {
                s.execute(&d, "files.release", &json!({"handle":h}), || Ok(()))?;
            }
            s = Session::default();
            ensure(s.execute(&d, "storage.commit", &p, || Ok(()))? == res, OFF)?;
            let record = s.execute(&d, "storage.get", &json!({"key":"note"}), || Ok(()))?;
            let read = json!({"attachmentId":record["attachments"][0]["attachmentId"],"offset":0,"length":M});
            ensure(
                foreign.execute(&other, "files.read", &read, || Ok(())) == Err(OLD),
                OFF,
            )?;
            ensure(
                foreign
                    .execute(&other, "storage.get", &json!({"key":"note"}), || Ok(()))?
                    .is_null(),
                OFF,
            )?;
            ensure(
                s.execute(&d, "files.read", &read, || Ok(()))?["eof"] == true,
                OFF,
            )?;
            let mut bad = p.clone();
            bad["changes"][0]["value"] = json!("other");
            ensure(
                s.execute(&d, "storage.commit", &bad, || Ok(())) == Err(CONFLICT),
                OFF,
            )?;
            bad["transactionId"] = json!("f".repeat(32));
            ensure(
                s.execute(&d, "storage.commit", &bad, || Ok(())) == Err(CONFLICT),
                OFF,
            )?;
            verify(&d, 1)?;
        }
        println!("V5 round {i} permissions expiry release isolation retry conflict PASS")
    }
    Ok(())
}

fn send(op: &str, p: Value) -> Check<Value> {
    let mut stream = UnixStream::connect("/run/vapp/data").disk()?;
    let msg = json!({"sid":"test","epoch":1,"op":op,"activation":true,"params":p});
    writeln!(stream, "{msg}").disk()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).disk()?;
    serde_json::from_str(&reply).map_err(|_| OFF)
}
fn wait(path: &str) -> Check<()> {
    for _ in 0..300 {
        if Path::new(path).exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10))
    }
    Err("TIMEOUT")
}
fn services() -> Check<()> {
    use std::sync::Arc;
    fs::create_dir_all("/run/velox-tasks").disk()?;
    let sock = UnixListener::bind("/run/velox-tasks/control").disk()?;
    let phase = Arc::new(AtomicU64::new(0));
    let state = phase.clone();
    std::thread::spawn(move || {
        for mut peer in sock.incoming().flatten() {
            let mut buf = [0; 8];
            let _ = peer.read_exact(&mut buf);
            let v = state.load(Ordering::SeqCst);
            let _ = writeln!(
                peer,
                "OK 0 3:1:{v}:{}",
                if v % 2 == 0 { "Front" } else { "Back" }
            );
        }
    });
    let mut registry: State = load("state")?;
    registry.dev = true;
    registry.seq = 2;
    for i in 1..=2 {
        let a = App {
            generation: i,
            id: format!("org.test.app{i}"),
            dev: true,
            version: 1,
            permissions: vec!["camera.capture".into()],
            name: "Test".into(),
            hash: String::new(),
            signer: String::new(),
            entry: String::new(),
            icon: String::new(),
            bytes: 0,
        };
        fs::create_dir_all(a.dir().join("private")).disk()?;
        registry.apps.insert(a.key(), a);
    }
    save("state", &registry)?;
    let start = || -> Check<std::process::Child> {
        erase(Path::new("/run/vapp/data"))?;
        let child = Command::new("/bin/store")
            .args(["--lab", "v5-server", "0"])
            .spawn()
            .disk()?;
        wait("/run/vapp/data")?;
        Ok(child)
    };
    let mut child = start()?;
    for i in 1..=10 {
        for app in 1..=2 {
            let path = generation(app);
            replace(
                Path::new(ACTIVE),
                path.as_os_str().as_encoded_bytes(),
                0o644,
            )?;
            let ask = || send("camera.capture", json!({}));
            let allow = || send("decision", json!({"choice":"allow"}));
            ensure(ask()?["ok"].is_object(), FAIL)?;
            phase.fetch_add(1, Ordering::SeqCst);
            ensure(allow()?["error"] == "NOT_FOREGROUND", FAIL)?;
            phase.fetch_add(1, Ordering::SeqCst);
            ensure(allow()?["error"] == OLD, FAIL)?;
            ask()?;
            let handle = allow()?["ok"]["handle"].clone();
            ensure(handle.is_string(), FAIL)?;
            let read = json!({"handle":handle,"offset":0,"length":10});
            ensure(
                send("files.read", read.clone())?["ok"]["bytes"].is_array(),
                FAIL,
            )?;
            phase.fetch_add(2, Ordering::SeqCst);
            ensure(send("files.read", read.clone())?["error"] == OLD, FAIL)?;
            ask()?;
            let h = allow()?["ok"]["handle"].clone();
            let read = json!({"handle":h,"offset":0,"length":10});
            let mut p = batch(i, h.as_str().ok_or(OFF)?);
            p["changes"][0]["value"] = json!(format!("{app}-{i}"));
            ensure(send("storage.commit", p)?["ok"].is_object(), FAIL)?;
            let record = send("storage.get", json!({"key":"note"}))?["ok"].clone();
            let private = json!({"attachmentId":record["attachments"][0]["attachmentId"],"offset":0,"length":10});
            replace(
                Path::new(ACTIVE),
                generation(3 - app).as_os_str().as_encoded_bytes(),
                0o644,
            )?;
            ensure(
                send("files.read", read)?["error"] == OLD
                    && send("files.read", private)?["error"] == OLD,
                FAIL,
            )?;
            ensure(
                send("storage.get", json!({"key":"note"}))?["ok"]["value"] != record["value"],
                FAIL,
            )?;
        }
        let ask = || send("camera.capture", json!({}));
        let allow = || send("decision", json!({"choice":"allow"}));
        let revoke = || -> Check<()> {
            let mut socket = UnixStream::connect("/run/revoke").disk()?;
            socket.write_all(b"x").disk()?;
            let mut b = [0];
            socket.read_exact(&mut b).disk()?;
            Ok(())
        };
        ask()?;
        revoke()?;
        ensure(allow()?["error"] == OLD, FAIL)?;
        ask()?;
        fs::write("/run/pause", b"1").disk()?;
        let work = std::thread::spawn(allow);
        wait("/run/capturing")?;
        revoke()?;
        ensure(work.join().map_err(|_| FAIL)??["error"] == OLD, FAIL)?;
        erase(Path::new("/run/pause"))?;
        erase(Path::new("/run/capturing"))?;
        ask()?;
        let h = allow()?["ok"]["handle"].clone();
        revoke()?;
        ensure(
            send("files.read", json!({"handle":h,"offset":0,"length":10}))?["error"] == OLD,
            FAIL,
        )?;
        ask()?;
        let h = allow()?["ok"]["handle"].clone();
        child.kill().disk()?;
        child.wait().disk()?;
        child = start()?;
        ensure(
            send("files.read", json!({"handle":h,"offset":0,"length":10}))?["error"] == OLD,
            FAIL,
        )?;
        ensure(
            send("storage.get", json!({"key":"note"}))?["ok"]["value"] == format!("1-{i}"),
            FAIL,
        )?;
        println!("V5 RPC {i} background lock revoke-before during after bidirectional restart PASS")
    }
    child.kill().disk()?;
    child.wait().disk()?;
    Ok(())
}
fn server() -> Check<()> {
    erase(Path::new("/run/revoke"))?;
    let sock = UnixListener::bind("/run/revoke").disk()?;
    start()?;
    for mut peer in sock.incoming().flatten() {
        let mut b = [0];
        peer.read_exact(&mut b).disk()?;
        interrupt();
        if let Some(s) = SESSION.lock().map_err(|_| OFF)?.as_mut() {
            s.reset()
        }
        peer.write_all(b"x").disk()?;
    }
    Ok(())
}
