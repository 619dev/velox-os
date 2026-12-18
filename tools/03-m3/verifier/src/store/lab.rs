//! Never linked into the desktop service. Substitute only the Chromium
//! readiness callback so every crash exercises the same durable writes.
use super::*;
pub(super) static ARMED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
const ID: &str = "org.example.notes";
fn put(s: &mut State, version: u32) -> Check<()> {
    let c = inspect(s, &format!("{version}.vapp"))?;
    install(s, c, |_| Ok(()))
}
fn seed(s: &mut State) -> Check<()> {
    let k = key(true, ID);
    if s.apps.contains_key(&k) {
        remove(s, &k)?;
    }
    put(s, 1)?;
    let data = s.apps[&k].dir().join("private");
    write(&data.join("body"), "今天去公园".as_bytes(), 0o600)?;
    fs::create_dir(data.join("attachments")).disk()?;
    write(&data.join("attachments/image"), b"test attachment", 0o600)?;
    sync(&data.join("attachments"))?;
    sync(&data)
}
fn test(s: &State, version: u32) -> Check<()> {
    let k = key(true, ID);
    let list: Vec<_> = fs::read_dir(ROOT)
        .disk()?
        .flatten()
        .filter(|f| f.file_name().to_string_lossy().starts_with('g'))
        .collect();
    ensure(
        !Path::new("/srv/journal").exists()
            && !Path::new("/srv/trial").exists()
            && list.len() == s.apps.len(),
        OFF,
    )?;
    if version == 0 {
        return ensure(s.apps.is_empty(), OFF);
    }
    let a = s.apps.get(&k).ok_or(OFF)?;
    let d = a.dir().join("private");
    ensure(
        a.version == version
            && a.id == ID
            && a.generation == s.seq
            && a.dev
            && a.permissions.len() == version as usize
            && a.signer == digest(&hex_bytes(&policy(true)?.keys[0].public)),
        OFF,
    )?;
    ensure(
        fs::read(d.join("body")).disk()? == "今天去公园".as_bytes()
            && fs::read(d.join("attachments/image")).disk()? == b"test attachment"
            && fs::read(d.join("grants")).disk()? == b"[]"
            && fs::read_to_string(d.join("generation")).disk()? == s.seq.to_string(),
        OFF,
    )
}
fn hex_bytes(s: &str) -> Vec<u8> {
    (0..32)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}
pub(super) fn run(args: &[String]) -> Check<()> {
    let _lock = Lock::acquire()?;
    let mut s = recover()?;
    let k = key(true, ID);
    let action = args[2].as_str();
    if action == "cycles" {
        s.dev = true;
        save("state", &s)?;
        for i in 1..=10 {
            seed(&mut s)?;
            let before = s.seq;
            drop(inspect(&s, "2.vapp")?);
            ensure(s.seq == before, OFF)?;
            test(&s, 1)?;
            let cache = s.apps[&k].dir().join("cache");
            fs::create_dir(&cache).disk()?;
            fs::write(cache.join("tmp"), b"temporary").disk()?;
            clear(&s.apps[&k])?;
            ensure(!cache.exists(), OFF)?;
            put(&mut s, 2)?;
            test(&s, 2)?;
            remove(&mut s, &k)?;
            test(&s, 0)?;
            put(&mut s, 1)?;
            ensure(!s.apps[&k].dir().join("private/body").exists(), OFF)?;
            remove(&mut s, &k)?;
            println!("V4 CYCLE {i} install cancel cache update uninstall reinstall PASS");
        }
        seed(&mut s)?;
        put(&mut s, 2)?;
        for (file, error) in [
            ("4.vapp", MISS),
            ("5.vapp", SIG),
            ("1.vapp", "VERSION_CONFLICT"),
            ("2.vapp", "VERSION_CONFLICT"),
        ] {
            ensure(inspect(&s, file).err() == Some(error), FAIL)?;
            println!("V4 DENY {file} {error}");
        }
        ensure(Lock::acquire().err() == Some(BUSY), FAIL)?;
        let mut revoked = policy(true)?;
        revoked.keys[0].revoked = true;
        ensure(
            verify(&fs::read("/mnt/2.vapp").disk()?, &revoked) == Err(TRUST),
            FAIL,
        )?;
        let c = inspect(&s, "3.vapp")?;
        ensure(install(&mut s, c, |_| Err(FAIL)) == Err(FAIL), OFF)?;
        s = recover()?;
        test(&s, 2)?;
        println!("V4 DENY BUSY UNTRUSTED_SIGNER ACTIVATION_FAILED PASS");
        return Ok(());
    }
    if action == "check" {
        let v = args[3].parse().map_err(|_| OFF)?;
        test(&s, v)?;
        println!(
            "V4 CHECK volume={} seq={} version={v} PASS",
            s.volume, s.seq
        );
        return Ok(());
    }
    seed(&mut s)?;
    let _ = ARMED.set(());
    if action == "uninstall" {
        remove(&mut s, &k)?
    } else {
        put(&mut s, 2)?
    }
    Err("MISSING_CUT")
}
