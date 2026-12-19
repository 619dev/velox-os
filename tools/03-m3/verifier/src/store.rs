//! One durable registry is authoritative. Staged generations never become
//! runnable merely by existing, including after a lost directory sync.
use super::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

mod data;
#[cfg(feature = "fault-lab")]
mod lab;
const ROOT: &str = "/srv";
const RUN: &str = "/run/vapp";
const OFF: &str = "STORAGE_OFFLINE";
const BUSY: &str = "BUSY";
const FAIL: &str = "ACTIVATION_FAILED";

trait Disk<T> {
    fn disk(self) -> Check<T>;
}
impl<T> Disk<T> for io::Result<T> {
    fn disk(self) -> Check<T> {
        self.map_err(|e| {
            if e.raw_os_error() == Some(28) {
                "NO_SPACE"
            } else {
                OFF
            }
        })
    }
}
fn sync(p: &Path) -> Check<()> {
    File::open(p).disk()?.sync_all().disk()
}
fn chmod(p: &Path, mode: u32) -> Check<()> {
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).disk()
}
fn write(p: &Path, data: &[u8], mode: u32) -> Check<()> {
    let mut f = File::create(p).disk()?;
    f.write_all(data).disk()?;
    chmod(p, mode)?;
    f.sync_all().disk()
}
fn replace(p: &Path, bytes: &[u8], mode: u32) -> Check<()> {
    let parent = p.parent().ok_or(OFF)?;
    let temp = parent.join(".next");
    write(&temp, bytes, mode)?;
    fs::rename(&temp, p).disk()?;
    sync(parent)
}
fn erase(p: &Path) -> Check<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        v => v.disk(),
    }
}
fn save<T: Serialize>(name: &str, v: &T) -> Check<()> {
    let data = serde_json::to_vec(v).map_err(|_| OFF)?;
    let bytes = [digest(&data).as_bytes(), b"\n", &data].concat();
    replace(&Path::new(ROOT).join(name), &bytes, 0o600)
}
fn load<T: DeserializeOwned>(name: &str) -> Check<T> {
    let data = fs::read(Path::new(ROOT).join(name)).disk()?;
    ensure(
        data.len() > 65 && digest(&data[65..]).as_bytes() == &data[..64],
        OFF,
    )?;
    serde_json::from_slice(&data[65..]).map_err(|_| OFF)
}
#[derive(Serialize, Deserialize, Clone, Debug)]
struct App {
    generation: u64,
    version: u32,
    signer: String,
    hash: String,
    dev: bool,
    id: String,
    name: String,
    permissions: Vec<String>,
    icon: String,
    entry: String,
    bytes: u64,
}
impl App {
    fn dir(&self) -> PathBuf {
        generation(self.generation)
    }
    fn key(&self) -> String {
        key(self.dev, &self.id)
    }
}
fn key(dev: bool, id: &str) -> String {
    format!("{}-{id}", if dev { "dev" } else { "release" })
}
fn generation(n: u64) -> PathBuf {
    Path::new(ROOT).join(format!("g{n}"))
}
#[derive(Serialize, Deserialize, Default, Clone)]
struct State {
    volume: String,
    seq: u64,
    dev: bool,
    apps: BTreeMap<String, App>,
}
#[derive(Serialize, Deserialize)]
struct Journal {
    old: Option<u64>,
    target: u64,
    key: String,
    remove: bool,
    phase: String,
}

fn disk_id() -> Check<String> {
    ensure(
        fs::read_to_string("/proc/mounts").disk()?.lines().any(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            f.len() > 3 && f[1] == ROOT && f[2] == "ext4" && f[3].split(',').any(|v| v == "rw")
        }),
        OFF,
    )?;
    let id = fs::read_to_string("/srv/volume").disk()?;
    ensure(id.starts_with("V4.1-") && hex(&id[5..]), OFF)?;
    Ok(id)
}
fn check_space(bytes: u64) -> Check<()> {
    let output = Command::new("df").args(["-Pk", ROOT]).output().disk()?;
    let free = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|s| {
            s.lines()
                .last()?
                .split_whitespace()
                .nth(3)?
                .parse::<u64>()
                .ok()
        })
        .ok_or(OFF)?;
    ensure(
        output.status.success() && free.saturating_mul(1024) >= bytes + (4 * M) as u64,
        "NO_SPACE",
    )
}
fn tree(from: &Path, to: Option<&Path>) -> Check<u64> {
    let mut size = 4096u64;
    if let Some(dst) = to {
        fs::create_dir(dst).disk()?;
        chmod(dst, 0o700)?;
    }
    for e in fs::read_dir(from).disk()? {
        let e = e.disk()?;
        let ty = e.file_type().disk()?;
        let dst = to.map(|p| p.join(e.file_name()));
        if ty.is_dir() {
            size += tree(&e.path(), dst.as_deref())?;
        } else {
            ensure(ty.is_file(), OFF)?;
            let n = e.metadata().disk()?.len();
            size += n + 4096;
            if let Some(dest) = dst {
                ensure(fs::copy(e.path(), &dest).disk()? == n, OFF)?;
                sync(&dest)?;
            }
        }
    }
    if let Some(dst) = to {
        sync(dst)?;
    }
    Ok(size)
}
fn remove_tree(p: &Path) -> Check<()> {
    if p.try_exists().disk()? {
        fs::remove_dir_all(p).disk()?;
    }
    sync(p.parent().ok_or(OFF)?)
}
fn policy(dev: bool) -> Check<Policy> {
    let file = if dev {
        "/etc/developer.json"
    } else {
        "/etc/release.json"
    };
    let v: Policy = serde_json::from_slice(&fs::read(file).disk()?).map_err(|_| TRUST)?;
    ensure(v.installed.is_empty(), TRUST)?;
    Ok(v)
}
fn validate(a: &App) -> Check<()> {
    let p = a.dir();
    let data = fs::read(p.join("source.vapp")).disk()?;
    ensure(digest(&data) == a.hash, OFF)?;
    verify(&data, &policy(a.dev)?)?;
    let raw = fs::read(p.join(MAN)).disk()?;
    ensure(directory(&data)?[MAN].bytes == raw, OFF)?;
    let m = Manifest::parse(&raw)?;
    ensure(
        m.app_id == a.id
            && m.version_code == a.version
            && m.signer_id == a.signer
            && m.permissions == a.permissions
            && a.icon == m.icon
            && a.entry == m.entry,
        OFF,
    )?;
    for r in m.resources {
        ensure(digest(&fs::read(p.join(r.path)).disk()?) == r.sha256, OFF)?;
    }
    ensure(fs::read(p.join("private/schema")).disk()? == b"1", OFF)?;
    Ok(())
}
fn phase(j: &mut Journal, name: &str) -> Check<()> {
    j.phase = name.into();
    save("journal", j)?;
    cut(name);
    Ok(())
}
fn cut(_name: &str) {
    #[cfg(feature = "fault-lab")]
    if lab::ARMED.get().is_some() && env::var("FAULT").as_deref() == Ok(_name) {
        println!("V4 CUT {_name}");
        let _ = io::stdout().flush();
        loop {
            std::thread::park()
        }
    }
}

fn finish(s: &mut State, j: &Journal) -> Check<()> {
    let committed = s.seq == j.target;
    ensure(committed || s.seq.checked_add(1) == Some(j.target), OFF)?;
    if j.remove && !committed {
        ensure(s.apps.get(&j.key).map(|a| a.generation) == j.old, OFF)?;
        s.apps.remove(&j.key);
        s.seq = j.target;
        save("state", s)?;
    }
    let stale = if s.seq == j.target {
        j.old
    } else {
        Some(j.target)
    };
    if let Some(g) = stale {
        ensure(!s.apps.values().any(|a| a.generation == g), OFF)?;
        let dir = generation(g);
        if dir.join("private").exists() {
            remove_tree(&dir.join("private"))?;
        }
        cut(if j.remove { "uninstall" } else { "cleanup" });
        remove_tree(&dir)?;
    }
    erase(Path::new("/srv/trial"))?;
    erase(Path::new("/srv/journal"))?;
    sync(Path::new(ROOT))
}
fn recover() -> Check<State> {
    let volume = disk_id()?;
    let mut state: State = load("state")?;
    ensure(state.volume == volume, OFF)?;
    if Path::new("/srv/journal").try_exists().disk()? {
        let j: Journal = load("journal")?;
        eprintln!(
            "V4 replay phase={} seq={} target={}",
            j.phase, state.seq, j.target
        );
        finish(&mut state, &j)?;
    }
    erase(Path::new("/srv/.next"))?;
    for (k, a) in &state.apps {
        ensure(a.key() == *k && a.generation <= state.seq, OFF)?;
        if let Err(err) = validate(a) {
            if err != TRUST {
                return Err(err);
            }
        }
    }
    Ok(state)
}
struct Candidate {
    m: Manifest,
    bytes: Vec<u8>,
    size: u64,
}
fn inspect(s: &State, name: &str) -> Check<Candidate> {
    ensure(
        name.ends_with(".vapp")
            && name.len() <= 64
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c)),
        BAD,
    )?;
    let p = format!("/mnt/{name}");
    ensure(fs::symlink_metadata(&p).disk()?.is_file(), BAD)?;
    let bytes = read(&p, 128 * M)?;
    verify(&bytes, &policy(s.dev)?)?;
    let m = Manifest::parse(directory(&bytes)?[MAN].bytes)?;
    let mut size = bytes.len() as u64
        + m.resources
            .iter()
            .map(|r| r.size as u64 + 8192)
            .sum::<u64>()
        + M as u64;
    if let Some(a) = s.apps.get(&key(s.dev, &m.app_id)) {
        ensure(a.signer == m.signer_id, "SIGNER_MISMATCH")?;
        ensure(a.version < m.version_code, "VERSION_CONFLICT")?;
        size += tree(&a.dir().join("private"), None)?;
    }
    check_space(size)?;
    Ok(Candidate { m, bytes, size })
}
fn extract(dir: &Path, c: &Candidate) -> Check<()> {
    fs::create_dir(dir).disk()?;
    chmod(dir, 0o711)?;
    sync(Path::new(ROOT))?;
    write(&dir.join("source.vapp"), &c.bytes, 0o400)?;
    let files = directory(&c.bytes)?;
    write(&dir.join(MAN), files[MAN].bytes, 0o444)?;
    for (i, r) in c.m.resources.iter().enumerate() {
        let file = dir.join(&r.path);
        let parent = file.parent().ok_or(BAD)?;
        fs::create_dir_all(parent).disk()?;
        write(&file, &files[r.path.as_str()].output(32 * M)?, 0o444)?;
        for p in parent.ancestors().take_while(|p| *p != dir) {
            chmod(p, 0o755)?;
            sync(p)?;
        }
        if i == 0 {
            cut("unpack")
        }
    }
    sync(dir)
}
fn install(s: &mut State, c: Candidate, trial: impl FnOnce(&Path) -> Check<()>) -> Check<()> {
    let k = key(s.dev, &c.m.app_id);
    let old = s.apps.get(&k);
    let n = s.seq.checked_add(1).ok_or(OFF)?;
    let dir = generation(n);
    check_space(c.size)?;
    let mut j = Journal {
        key: k.clone(),
        old: old.map(|a| a.generation),
        target: n,
        remove: false,
        phase: String::new(),
    };
    phase(&mut j, "staging")?;
    extract(&dir, &c)?;
    phase(&mut j, "before-pointer")?;
    save("trial", &n)?;
    phase(&mut j, "after-pointer")?;
    // Schema 1 only permits identity migration. No application script runs.
    let data = dir.join("private");
    if let Some(a) = old {
        let src = a.dir().join("private");
        ensure(
            fs::read(src.join("schema")).disk()? == b"1",
            "MIGRATION_UNSUPPORTED",
        )?;
        tree(&src, Some(&data))?;
    } else {
        fs::create_dir(&data).disk()?;
        chmod(&data, 0o700)?;
        write(&data.join("schema"), b"1", 0o600)?;
    }
    cut("migration");
    // Grants are session-scoped. Neither copy nor a new declaration authorizes access.
    write(&data.join("grants"), b"[]", 0o600)?;
    write(&data.join("generation"), n.to_string().as_bytes(), 0o600)?;
    sync(&data)?;
    sync(&dir)?;
    ensure(load::<u64>("trial")? == n, OFF)?;
    trial(&dir)?;
    let m = c.m;
    let a = App {
        generation: n,
        id: m.app_id,
        version: m.version_code,
        signer: m.signer_id,
        dev: s.dev,
        name: m.name,
        permissions: m.permissions,
        icon: m.icon,
        entry: m.entry,
        hash: digest(&c.bytes),
        bytes: c.size,
    };
    validate(&a)?;
    phase(&mut j, "before-commit")?;
    s.apps.insert(k, a);
    s.seq = n;
    save("state", s)?;
    cut("after-commit");
    finish(s, &j)
}
fn remove(s: &mut State, k: &str) -> Check<()> {
    let a = s.apps.get(k).ok_or(OFF)?;
    let mut j = Journal {
        key: k.into(),
        old: Some(a.generation),
        target: s.seq.checked_add(1).ok_or(OFF)?,
        remove: true,
        phase: String::new(),
    };
    phase(&mut j, "removing")?;
    finish(s, &j)
}
fn clear(a: &App) -> Check<()> {
    remove_tree(&a.dir().join("cache"))
}

struct Lock(UnixListener);
impl Lock {
    fn acquire() -> Check<Self> {
        UnixListener::bind("/run/vapp/lock")
            .map(Self)
            .map_err(|_| BUSY)
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        if let Ok(a) = self.0.local_addr() {
            if let Some(p) = a.as_pathname() {
                let _ = erase(p);
            }
        }
    }
}
pub(super) fn run(args: &[String]) -> Check<()> {
    fs::create_dir_all(RUN).disk()?;
    #[cfg(feature = "fault-lab")]
    if args[1] == "--lab" {
        if args[2].starts_with("v5-") {
            return data::checks::run(&args[2], args[3].parse().map_err(|_| BAD)?);
        }
        return lab::run(args);
    }
    ensure(args[1] == "--service", "INPUT_ERROR")?;
    service()
}

const ACTIVE: &str = "/run/vapp/active";
fn stop() -> Check<()> {
    data::reset();
    erase(Path::new(ACTIVE))?;
    let mut stream = UnixStream::connect("/run/velox-tasks/control").disk()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .disk()?;
    stream.write_all(b"T2 revoke-web\n").disk()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).disk()?;
    ensure(reply.trim() == "OK", BUSY)
}
fn trial(dir: &Path) -> Check<()> {
    let result = Command::new("/usr/bin/timeout")
        .args([
            "-k",
            "2",
            "80",
            "/usr/bin/setpriv",
            "--reuid=61009",
            "--regid=61009",
            "--clear-groups",
            "--no-new-privs",
            "/usr/lib/velox/web-host",
            "--trial",
        ])
        .arg(dir)
        .status()
        .disk()?;
    ensure(result.success(), FAIL)
}
fn media() -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir("/mnt")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|v| v.file_name().into_string().ok())
        .filter(|v| {
            v.ends_with(".vapp")
                && v.len() <= 64
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
        .take(128)
        .collect();
    names.sort();
    names
}
fn summary(s: &State) -> Value {
    let apps: Vec<_> = s
        .apps
        .values()
        .filter(|a| a.dev == s.dev)
        .map(data::details)
        .collect();
    json!({"dev":s.dev,"seq":s.seq,"apps":apps,"media":media()})
}
fn handle(line: &str) -> Check<Value> {
    let _lock = if line.starts_with("revoke ") {
        data::interrupt();
        let start = std::time::Instant::now();
        loop {
            match Lock::acquire() {
                Ok(lock) => break lock,
                Err(_) if start.elapsed() < Duration::from_secs(4) => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        }
    } else {
        Lock::acquire()?
    };
    let mut s = recover()?;
    let args: Vec<_> = line.split_ascii_whitespace().collect();
    match args.as_slice() {
        ["status"] => {}
        ["mode", to] if matches!(*to, "on" | "off") => {
            stop()?;
            s.dev = *to == "on";
            save("state", &s)?;
        }
        ["preview", name] => {
            let c = inspect(&s, name)?;
            let old = s.apps.get(&key(s.dev, &c.m.app_id));
            let mut result = summary(&s);
            result["preview"] = json!({"name":c.m.name,"id":c.m.app_id,"signer":c.m.signer_id,"version":c.m.version_code,"bytes":c.size,"permissions":c.m.permissions,"previous":old,"hash":digest(&c.bytes),"file":name});
            return Ok(result);
        }
        ["confirm", name, hash, seq] => {
            let c = inspect(&s, name)?;
            ensure(
                digest(&c.bytes) == *hash && s.seq.to_string() == *seq,
                "STALE",
            )?;
            stop()?;
            let res = install(&mut s, c, trial);
            if let Err(error) = res {
                recover()?;
                return Err(error);
            }
        }
        [op, id, generation_id] => {
            let k = key(s.dev, id);
            let a = s.apps.get(&k).ok_or("NOT_INSTALLED")?;
            ensure(a.generation.to_string() == *generation_id, "STALE")?;
            match *op {
                "open" => {
                    validate(a)?;
                    let p = a.dir();
                    if fs::read_to_string(ACTIVE).ok().as_deref() != p.to_str() {
                        stop()?;
                        if a.dev {
                            replace(Path::new("/run/vapp/dev"), b"1", 0o644)?;
                        } else {
                            erase(Path::new("/run/vapp/dev"))?;
                        }
                        replace(Path::new(ACTIVE), p.as_os_str().as_encoded_bytes(), 0o644)?;
                    }
                }
                "revoke" => data::revoke(a)?,
                "clear" => {
                    stop()?;
                    clear(a)?;
                }
                "remove" => {
                    stop()?;
                    remove(&mut s, &k)?;
                }
                _ => return Err(BAD),
            }
        }
        _ => return Err(BAD),
    }
    Ok(summary(&s))
}
fn service() -> Check<()> {
    use std::io::BufRead;
    chmod(Path::new(RUN), 0o755)?;
    for p in ["/run/vapp/lock", "/run/vapp/control"] {
        erase(Path::new(p))?;
    }
    match recover() {
        Ok(s) => eprintln!(
            "V4 ready volume={} seq={} apps={}",
            s.volume,
            s.seq,
            s.apps.len()
        ),
        Err(_) => eprintln!("V4 limited storage"),
    }
    data::start()?;
    let path = "/run/vapp/control";
    let listener = UnixListener::bind(path).disk()?;
    // Only the trusted native desktop can connect. The containing directory
    // is root-owned, so the desktop cannot replace the endpoint.
    std::os::unix::fs::chown(path, Some(61002), None).disk()?;
    chmod(Path::new(path), 0o600)?;
    for mut peer in listener.incoming().flatten() {
        peer.set_read_timeout(Some(Duration::from_secs(2))).disk()?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .disk()?;
        std::thread::spawn(move || {
            let mut line = String::new();
            if io::BufReader::new((&peer).take(512))
                .read_line(&mut line)
                .is_err()
                || !line.ends_with('\n')
            {
                return;
            }
            let op = line.split_ascii_whitespace().next().unwrap_or("-");
            let reply = match handle(&line) {
                Ok(v) => {
                    eprintln!(
                        "V4 {op} OK seq={} dev={} apps={}",
                        v["seq"],
                        v["dev"],
                        v["apps"].as_array().map_or(0, Vec::len)
                    );
                    v
                }
                Err(code) => {
                    eprintln!("V4 {op} {code}");
                    json!({"error":code})
                }
            };
            let _ = writeln!(peer, "{reply}");
        });
    }
    Err(OFF)
}
