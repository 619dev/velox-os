//! One checksummed index per installed generation. Blobs are durable before publication.
use super::*;
mod device;
mod media;
#[cfg(feature = "replay-test")]
mod replay;
use std::time::Instant;
const ARG: &str = "INVALID_ARGUMENT";
const OLD: &str = "EXPIRED";
const CONFLICT: &str = "CONFLICT";
fn string<'a>(p: &'a Value, k: &str) -> Check<&'a str> {
    p[k].as_str().ok_or(ARG)
}
fn key_ok(k: &str) -> bool {
    k.len() <= 128
        && k.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
}
fn token() -> Check<String> {
    let mut b = [0; 16];
    File::open("/dev/urandom")
        .disk()?
        .read_exact(&mut b)
        .disk()?;
    Ok(format!("{:032x}", u128::from_ne_bytes(b)))
}
#[derive(Default, Serialize, Deserialize)]
struct Index {
    seq: u64,
    records: BTreeMap<String, Value>,
    receipts: BTreeMap<String, Value>,
}
impl Index {
    fn open(d: &Path) -> Check<Self> {
        let path = d.join("index");
        let db = if path.try_exists().disk()? {
            let raw = fs::read(path).disk()?;
            ensure(
                raw.len() > 65 && digest(&raw[65..]).as_bytes() == &raw[..64],
                OFF,
            )?;
            serde_json::from_slice(&raw[65..]).map_err(|_| OFF)?
        } else {
            Self::default()
        };
        db.collect(d)?;
        Ok(db)
    }
    fn objects(&self) -> BTreeMap<&str, &Value> {
        self.records
            .values()
            .flat_map(|r| r["attachments"].as_array().into_iter().flatten())
            .filter_map(|m| Some((m["attachmentId"].as_str()?, m)))
            .collect()
    }
    fn collect(&self, d: &Path) -> Check<()> {
        let live = self.objects();
        for f in fs::read_dir(d).disk()? {
            let f = f.disk()?;
            let n = f.file_name();
            let k = n.to_string_lossy();
            if k == ".next"
                || k.strip_prefix("blob-")
                    .is_some_and(|id| !live.contains_key(id))
            {
                erase(&f.path())?
            }
        }
        Ok(())
    }
    fn query(&self, op: &str, p: &Value) -> Check<Value> {
        match op {
            "storage.get" => {
                let k = string(p, "key")?;
                ensure(!k.is_empty() && key_ok(k), ARG)?;
                Ok(self.records.get(k).cloned().unwrap_or_default())
            }
            "storage.status" => Ok(self
                .receipts
                .get(txid(p)?)
                .map(|r| json!({"status":"committed","result":r["result"]}))
                .unwrap_or(json!({"status":"unknown"}))),
            "storage.list" => {
                let prefix = string(p, "prefix")?;
                let limit = p["limit"].as_u64().ok_or(ARG)? as usize;
                ensure(key_ok(prefix) && (1..=100).contains(&limit), ARG)?;
                let after = if p["cursor"].is_null() {
                    ""
                } else {
                    let (seq, key) = string(p, "cursor")?.split_once(':').ok_or(ARG)?;
                    ensure(
                        seq == self.seq.to_string() && key.starts_with(prefix),
                        CONFLICT,
                    )?;
                    key
                };
                let mut rows = self
                    .records
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix) && k.as_str() > after);
                let items: Vec<Value> = rows
                    .by_ref()
                    .take(limit)
                    .map(|(k, v)| json!({"key":k,"revision":v["revision"]}))
                    .collect();
                let cursor = rows.next().map(|_| {
                    format!(
                        "{}:{}",
                        self.seq,
                        items.last().unwrap()["key"].as_str().unwrap()
                    )
                });
                Ok(json!({"items":items,"cursor":cursor}))
            }
            _ => Err("UNSUPPORTED"),
        }
    }
    fn commit(
        mut self,
        d: &Path,
        p: &Value,
        session: &Session,
        guard: impl Fn() -> Check<()>,
    ) -> Check<Value> {
        let tx = txid(p)?;
        let hash = digest(&serde_json::to_vec(p).map_err(|_| ARG)?);
        if let Some(r) = self.receipts.get(tx) {
            ensure(r["hash"] == hash, CONFLICT)?;
            return Ok(r["result"].clone());
        }
        guard()?;
        let changes = p["changes"].as_array().ok_or(ARG)?;
        ensure((1..=32).contains(&changes.len()), ARG)?;
        let mut keys = BTreeSet::new();
        let mut revisions = vec![];
        self.seq = self.seq.checked_add(1).ok_or(LIMIT)?;
        let previous: BTreeMap<String, Value> = self
            .objects()
            .into_iter()
            .map(|(k, v)| (k.into(), v.clone()))
            .collect();
        let mut copies = BTreeMap::new();
        for c in changes {
            let k = string(c, "key")?;
            ensure(key_ok(k) && !k.is_empty() && keys.insert(k), ARG)?;
            let rev = self
                .records
                .get(k)
                .map(|v| &v["revision"])
                .unwrap_or(&Value::Null);
            ensure(c.get("expectedRevision") == Some(rev), CONFLICT)?;
            if c["delete"] == true {
                ensure(
                    !rev.is_null() && c.get("value").is_none() && c.get("attachments").is_none(),
                    ARG,
                )?;
                self.records.remove(k);
                revisions.push(Value::Null);
                continue;
            }
            let v = c.get("value").ok_or(ARG)?;
            ensure(v.to_string().len() <= 32768, LIMIT)?;
            let mut attachments = vec![];
            if let Some(list) = c.get("attachments") {
                let list = list.as_array().ok_or(ARG)?;
                ensure(list.len() <= 8, LIMIT)?;
                for a in list {
                    ensure(a.as_object().is_some_and(|o| o.len() == 1), ARG)?;
                    if let Some(h) = a["handle"].as_str() {
                        let b = session.bytes(h)?;
                        ensure(b.len() <= 16 * M, LIMIT)?;
                        let id = copies.entry(h).or_insert((token()?, b));
                        attachments.push(json!({"attachmentId":id.0,"size":b.len(),"sha256":digest(b),"mime":"image/jpeg"}))
                    } else {
                        attachments
                            .push(previous.get(string(a, "attachmentId")?).ok_or(OLD)?.clone())
                    }
                }
            }
            let r = json!(self.seq.to_string());
            revisions.push(r.clone());
            self.records.insert(
                k.into(),
                json!({"value":v,"revision":r,"attachments":attachments}),
            );
        }
        let size = self
            .records
            .values()
            .map(|r| r["value"].to_string().len())
            .sum::<usize>()
            + self
                .objects()
                .values()
                .map(|m| m["size"].as_u64().unwrap_or_default() as usize)
                .sum::<usize>();
        quota(size)?;
        let result = json!({"transactionId":tx,"revisions":revisions});
        self.receipts
            .insert(tx.into(), json!({"hash":hash,"result":result}));
        let raw = serde_json::to_vec(&self).map_err(|_| OFF)?;
        cut("copy");
        for (h, (id, b)) in &copies {
            let path = d.join(format!("blob-{id}"));
            replace(&path, b, 0o600)?;
            ensure(fs::read(path).disk()? == *b, OFF)?;
            session.bytes(h)?;
        }
        cut("blob");
        guard()?;
        let bytes = [digest(&raw).as_bytes(), b"\n", &raw].concat();
        write(&d.join(".next"), &bytes, 0o600)?;
        cut("index");
        guard()?;
        for h in copies.keys() {
            session.bytes(h)?;
        }
        fs::rename(d.join(".next"), d.join("index")).disk()?;
        sync(d)?;
        cut("committed");
        self.collect(d)?;
        Ok(result)
    }
}
fn txid(p: &Value) -> Check<&str> {
    let tx = string(p, "transactionId")?;
    ensure(
        tx.len() == 32
            && tx
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        ARG,
    )?;
    Ok(tx)
}
#[derive(Default)]
struct Session {
    owner: String,
    epoch: u64,
    identity: String,
    device: Option<device::Device>,
    media: media::Media,
    pending: Option<(String, Instant)>,
    handles: BTreeMap<String, (Instant, Vec<u8>)>,
    last: String,
}
impl Session {
    fn bytes(&self, h: &str) -> Check<&[u8]> {
        let (start, b) = self.handles.get(h).ok_or(OLD)?;
        ensure(start.elapsed() < Duration::from_secs(60), OLD)?;
        Ok(b)
    }
    fn reset(&mut self) {
        self.media = Default::default();
        self.device = None;
        self.pending = None;
        self.handles.clear();
    }
    fn request(
        &mut self,
        op: &str,
        declared: bool,
        front: bool,
        activation: bool,
        available: bool,
    ) -> Check<Value> {
        ensure(declared, "NOT_DECLARED")?;
        ensure(front, "NOT_FOREGROUND")?;
        ensure(self.pending.is_none(), BUSY)?;
        ensure(activation, "DENIED")?;
        ensure(available, "UNAVAILABLE")?;
        self.pending = Some((op.to_owned(), Instant::now()));
        Ok(json!({"prompt":op}))
    }
    fn decide(&mut self, decision: &str, image: impl FnOnce() -> Check<Vec<u8>>) -> Check<Value> {
        let (op, start) = self.pending.take().ok_or(OLD)?;
        ensure(start.elapsed() < Duration::from_secs(120), "TIMEOUT")?;
        self.last = format!("{op} {decision}");
        match decision {
            "deny" => return Err("DENIED"),
            "cancel" => return Err("CANCELLED"),
            "allow" => {}
            _ => return Err(ARG),
        }
        let bytes = image()?;
        ensure(start.elapsed() < Duration::from_secs(120), "TIMEOUT")?;
        let h = token()?;
        let n = bytes.len();
        self.handles.insert(h.clone(), (Instant::now(), bytes));
        Ok(json!({"handle":h,"name":"Sample.jpg","mime":"image/jpeg","size":n,"expiresInMs":60000}))
    }
    fn execute(
        &mut self,
        d: &Path,
        op: &str,
        p: &Value,
        guard: impl Fn() -> Check<()>,
    ) -> Check<Value> {
        let db = Index::open(d)?;
        match op {
            "storage.commit" => db.commit(d, p, self, guard),
            "files.release" => {
                self.handles.remove(string(p, "handle")?);
                Ok(Value::Null)
            }
            "files.read" => {
                let offset = p["offset"].as_u64().ok_or(ARG)? as usize;
                let length = p["length"].as_u64().ok_or(ARG)? as usize;
                ensure((1..=M).contains(&length), LIMIT)?;
                let blob;
                let bytes = if let Some(h) = p["handle"].as_str() {
                    self.bytes(h)?
                } else {
                    let id = string(p, "attachmentId")?;
                    let meta = db.objects().get(id).copied().ok_or(OLD)?;
                    blob = fs::read(d.join(format!("blob-{id}"))).disk()?;
                    ensure(meta["sha256"] == digest(&blob), OFF)?;
                    &blob
                };
                ensure(offset <= bytes.len(), ARG)?;
                let end = (offset + length).min(bytes.len());
                guard()?;
                Ok(json!({"bytes":&bytes[offset..end],"eof":end==bytes.len()}))
            }
            _ => db.query(op, p),
        }
    }
}
static SESSION: std::sync::Mutex<Option<Session>> = std::sync::Mutex::new(None);
fn task(epoch: u64) -> Check<String> {
    let mut socket = UnixStream::connect("/run/velox-tasks/control").disk()?;
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .disk()?;
    socket.write_all(b"T2 list\n").disk()?;
    let mut reply = String::new();
    socket.read_to_string(&mut reply).disk()?;
    reply
        .split_whitespace()
        .find(|row| row.starts_with(&format!("3:{epoch}:")) && row.ends_with(":Front"))
        .map(String::from)
        .ok_or("NOT_FOREGROUND")
}
fn diagnostic() -> bool {
    cfg!(any(feature = "diagnostic", feature = "fault-lab"))
        && Path::new("/etc/velox-test.jpg").is_file()
}
use std::sync::atomic::{AtomicU64, Ordering};
static REVOKES: AtomicU64 = AtomicU64::new(0);
pub(super) fn interrupt() {
    REVOKES.fetch_add(1, Ordering::SeqCst);
}
pub(super) fn reset() {
    interrupt();
    if let Ok(mut session) = SESSION.lock() {
        if let Some(s) = session.as_mut() {
            s.reset()
        }
    }
}
fn rpc(msg: &Value, pixels: &mut Vec<u8>) -> Check<Value> {
    let stamp = REVOKES.load(Ordering::SeqCst);
    let _lock = Lock::acquire()?;
    disk_id()?;
    let state: State = load("state")?;
    ensure(!Path::new("/srv/journal").exists(), BUSY)?;
    let path = fs::read_to_string(ACTIVE).map_err(|_| OLD)?;
    let a = state
        .apps
        .values()
        .find(|a| a.dev == state.dev && a.dir() == Path::new(&path))
        .ok_or(OLD)?;
    let epoch = msg["epoch"].as_u64().ok_or(ARG)?;
    let op = string(msg, "op")?;
    let p = &msg["params"];
    let mut session = SESSION.lock().map_err(|_| OFF)?;
    let s = session.get_or_insert_default();
    let identity = task(epoch).inspect_err(|_| s.reset())?;
    let owner = format!("{path}/{identity}/{}", string(msg, "sid")?);
    if owner != s.owner {
        s.reset();
        s.owner = owner;
        s.epoch = epoch;
        s.identity = identity.clone();
    }
    let guard = || {
        ensure(
            task(epoch)? == identity && REVOKES.load(Ordering::SeqCst) == stamp,
            OLD,
        )
    };
    s.handles
        .retain(|_, (t, _)| t.elapsed() < Duration::from_secs(60));
    let dir = a.dir().join("private");
    if Path::new("/etc/velox-media").exists() {
        if let Some(r) = media::dispatch(s, a, msg, op, p, pixels) {
            guard().inspect_err(|_| s.reset())?;
            if op == "decision" {
                replace(&dir.join("decision"), s.last.as_bytes(), 0o600)
                    .inspect_err(|_| s.reset())?;
            }
            return r;
        }
    }
    match op {
        "device.request" => {
            let declared = ["battery.read", "sensors.accelerometer"]
                .iter()
                .all(|k| a.permissions.iter().any(|x| x == k));
            ensure(s.device.is_none(), BUSY)?;
            let mut response = s.request(op, declared, true, msg["activation"] == true, true)?;
            let device = device::Device::open().inspect_err(|_| s.reset())?;
            response["app"] = json!(a.id);
            response["prompt"] = json!(if diagnostic() {
                "device.request.test"
            } else {
                "device.request"
            });
            s.device = Some(device);
            guard().inspect_err(|_| s.reset())?;
            Ok(response)
        }
        "battery.snapshot" | "sensors.subscribe" | "sensors.drain" | "sensors.cancel" => {
            #[cfg(feature = "replay-test")]
            let substituted;
            #[cfg(feature = "replay-test")]
            let p = if p["handle"] == "test-foreign" || p["stream"] == "test-foreign" {
                substituted = replay::substitute(&a.id, p)?;
                &substituted
            } else {
                p
            };
            let result = s.device.as_mut().ok_or(OLD)?.invoke(op, p);
            #[cfg(feature = "replay-test")]
            if msg["params"]["handle"] == "test-foreign"
                || msg["params"]["stream"] == "test-foreign"
            {
                eprintln!(
                    "V44 replay app={} op={op} result={}",
                    a.id,
                    result.as_ref().err().copied().unwrap_or("LEAK")
                );
            }
            #[cfg(feature = "replay-test")]
            if op == "sensors.subscribe" {
                if let Ok(value) = &result {
                    replay::record(&a.id, string(p, "handle")?, string(value, "stream")?)
                }
            }
            if matches!(result, Err("TIMEOUT" | "DISCONNECTED" | "UNAVAILABLE")) {
                s.device = None
            }
            guard().inspect_err(|_| s.reset())?;
            eprintln!(
                "V44 bridge app={} epoch={} op={op} accepted={}",
                a.id,
                epoch,
                result.is_ok()
            );
            result
        }
        "device.release" => {
            ensure(
                s.device
                    .as_ref()
                    .and_then(|d| d.valid())
                    .map(String::as_str)
                    == Some(string(p, "handle")?),
                OLD,
            )?;
            s.device = None;
            Ok(Value::Null)
        }
        "camera.capture" | "files.pick" => {
            if op == "files.pick" {
                ensure(
                    p["types"]
                        .as_array()
                        .is_some_and(|v| v.iter().any(|m| m == "image/jpeg")),
                    ARG,
                )?
            } else {
                ensure(*p == json!({}), ARG)?
            }
            let mut reply = s.request(
                op,
                a.permissions.iter().any(|x| x == op),
                true,
                msg["activation"] == true,
                diagnostic(),
            )?;
            reply["app"] = json!(a.id);
            Ok(reply)
        }
        "decision" => {
            let answer = string(p, "choice")?;
            let result = if s
                .pending
                .as_ref()
                .is_some_and(|(op, _)| op == "device.request")
            {
                let (_, start) = s.pending.take().ok_or(OLD)?;
                s.last = format!("device.request {answer}");
                if answer == "allow" && start.elapsed() < Duration::from_secs(120) {
                    s.device.as_mut().ok_or(OLD)?.allow()
                } else {
                    s.device = None;
                    Err(if answer == "deny" {
                        "DENIED"
                    } else {
                        "CANCELLED"
                    })
                }
            } else {
                s.decide(answer, || {
                    ensure(diagnostic(), "UNAVAILABLE")?;
                    #[cfg(feature = "fault-lab")]
                    if Path::new("/run/pause").exists() {
                        fs::write("/run/capturing", b"1").disk()?;
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    fs::read("/etc/velox-test.jpg").disk()
                })
            };
            guard().inspect_err(|_| s.reset())?;
            replace(&dir.join("decision"), s.last.as_bytes(), 0o600).inspect_err(|_| s.reset())?;
            result
        }
        "cancelSession" => {
            s.reset();
            Ok(Value::Null)
        }
        "check" => Ok(
            json!({"handles":s.handles.keys().chain(s.media.grants.keys()).chain(s.device.as_ref().and_then(|d|d.valid())).collect::<Vec<_>>(),"pending":s.pending.is_some()}),
        ),
        _ => s.execute(&dir, op, p, guard),
    }
}
pub(super) fn revoke(a: &App) -> Check<()> {
    if let Some(s) = SESSION.lock().map_err(|_| OFF)?.as_mut() {
        s.reset()
    }
    replace(&a.dir().join("private/decision"), b"Revoked", 0o600)
}
pub(super) fn details(a: &App) -> Value {
    let mut v = json!(a);
    v["last"] =
        json!(fs::read_to_string(a.dir().join("private/decision")).unwrap_or("None".into()));
    v["active"] = json!(
        SESSION
            .lock()
            .ok()
            .is_some_and(|x| x.as_ref().is_some_and(|s| s
                .owner
                .starts_with(&format!("{}/", a.dir().display()))
                && (!s.media.grants.is_empty()
                    || s.device.as_ref().and_then(|d| d.valid()).is_some()
                    || s.handles
                        .values()
                        .any(|(t, _)| t.elapsed() < Duration::from_secs(60)))))
    );
    v
}
pub(super) fn start() -> Check<()> {
    use std::io::BufRead;
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            if let Ok(mut session) = SESSION.try_lock() {
                if let Some(s) = session.as_mut() {
                    if (s.media.active() || !s.handles.is_empty())
                        && (task(s.epoch).ok().as_ref() != Some(&s.identity)
                            || s.pending
                                .as_ref()
                                .is_some_and(|(_, t)| t.elapsed() >= Duration::from_secs(120)))
                    {
                        s.reset()
                    }
                    s.media.expire();
                    if let Some(d) = s.device.as_mut() {
                        if d.expired() || task(s.epoch).ok().as_ref() != Some(&s.identity) {
                            s.reset()
                        }
                    }
                }
            }
        }
    });
    let path = "/run/vapp/data";
    erase(Path::new(path))?;
    let sock = UnixListener::bind(path).disk()?;
    std::os::unix::fs::chown(path, Some(61008), None).disk()?;
    chmod(Path::new(path), 0o600)?;
    std::thread::spawn(move || {
        for mut stream in sock.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            let mut line = String::new();
            if io::BufReader::new((&stream).take(70000))
                .read_line(&mut line)
                .is_err()
            {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let mut pixels = Vec::new();
            let res = rpc(&msg, &mut pixels);
            if msg["op"] == "native.frame" {
                if res.is_ok() && pixels.len() == 230400 {
                    let _ = stream.write_all(&pixels);
                }
                continue;
            }
            let op = msg["op"].as_str().unwrap_or("-");
            if op != "check" {
                eprintln!("V5 {op} {}", res.as_ref().err().copied().unwrap_or("OK"))
            }
            let reply = match res {
                Ok(v) => json!({"ok":v}),
                Err(e) => json!({"error":e}),
            };
            let _ = respond(&mut stream, &reply);
        }
    });
    Ok(())
}

fn quota(n: usize) -> Check<()> {
    ensure(n <= 64 * M, "QUOTA_EXCEEDED")
}
fn respond(stream: &mut UnixStream, reply: &Value) -> io::Result<()> {
    cut("before-reply");
    writeln!(stream, "{reply}")?;
    cut("after-reply");
    Ok(())
}
#[cfg(feature = "fault-lab")]
pub(super) mod checks;

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(test: impl FnOnce(&Path, &mut Session)) {
        let path = std::env::temp_dir().join(format!("v5-{}", token().unwrap()));
        fs::create_dir(&path).unwrap();
        test(&path, &mut Session::default());
        fs::remove_dir_all(path).unwrap();
    }
    fn tx(n: u32, changes: Value) -> Value {
        json!({"transactionId":format!("{n:032x}"),"changes":changes})
    }
    fn put(s: &mut Session, d: &Path, p: &Value) -> Check<Value> {
        s.execute(d, "storage.commit", p, || Ok(()))
    }
    #[test]
    fn atomic_batches_and_paging() {
        scope(|d, s| {
            let mut entries: Vec<Value> = (0..32)
                .map(|i| json!({"key":format!("p{i:02}"),"expectedRevision":null,"value":i}))
                .collect();
            let p = tx(1, json!(entries));
            let result = put(s, d, &p).unwrap();
            assert_eq!(result["revisions"].as_array().unwrap().len(), 32);
            let page = s
                .execute(d, "storage.list", &json!({"prefix":"p","limit":8}), || {
                    Ok(())
                })
                .unwrap();
            let next = json!({"prefix":"p","limit":8,"cursor":page["cursor"]});
            assert_eq!(
                s.execute(d, "storage.list", &next, || Ok(())).unwrap()["items"][0]["key"],
                "p08"
            );
            entries.push(json!({"key":"extra","value":0,"expectedRevision":null}));
            assert_eq!(put(s, d, &tx(2, json!(entries))), Err(ARG));
            let a = json!({"key":"a","value":null,"expectedRevision":null});
            assert_eq!(put(s, d, &tx(2, json!([a, a]))), Err(ARG));
            assert_eq!(put(s, d, &tx(2, json!([a, entries[0]]))), Err(CONFLICT));
            assert!(!Index::open(d).unwrap().records.contains_key("a"));
            put(s, d, &tx(3, json!([a]))).unwrap();
            assert_eq!(
                s.execute(d, "storage.list", &next, || Ok(())),
                Err(CONFLICT)
            );
            assert_eq!(
                s.execute(d, "storage.status", &p, || Ok(())).unwrap()["result"],
                result
            );
        });
    }
    #[test]
    fn quota_and_value_boundary() {
        assert!(quota(64 * M).is_ok());
        assert_eq!(quota(64 * M + 1), Err("QUOTA_EXCEEDED"));
        scope(|d, s| {
            let make = |n| {
                tx(
                    1,
                    json!([{"key":"a","expectedRevision":null,"value":"a".repeat(n)}]),
                )
            };
            assert_eq!(put(s, d, &make(32767)), Err(LIMIT));
            put(s, d, &make(32766)).unwrap();
        });
    }
    #[test]
    fn last_reference_and_recovery() {
        scope(|d, s| {
            s.handles
                .insert("x".into(), (Instant::now(), vec![42; 256]));
            let change = |k: &str| json!({"key":k,"expectedRevision":null,"value":null,"attachments":[{"handle":"x"}]});
            let p = tx(1, json!([change("a"), change("b")]));
            let calls = std::cell::Cell::new(0);
            assert_eq!(
                s.execute(d, "storage.commit", &p, || {
                    calls.set(calls.get() + 1);
                    ensure(calls.get() < 2, OLD)
                }),
                Err(OLD)
            );
            assert!(Index::open(d).unwrap().records.is_empty());
            assert_eq!(fs::read_dir(d).unwrap().count(), 0);
            put(s, d, &p).unwrap();
            s.reset();
            let delete = |k: &str| json!({"key":k,"expectedRevision":"1","delete":true});
            put(s, d, &tx(2, json!([delete("a")]))).unwrap();
            assert_eq!(Index::open(d).unwrap().objects().len(), 1);
            put(s, d, &tx(3, json!([delete("b")]))).unwrap();
            assert_eq!(fs::read_dir(d).unwrap().count(), 1);
        });
    }
}
