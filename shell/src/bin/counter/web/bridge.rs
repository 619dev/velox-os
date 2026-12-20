//! Document-scoped broker. No renderer-supplied identity is trusted.
use super::*;
use std::{collections::HashSet, os::unix::net::UnixStream, time::Instant};

fn identity() -> Result<(u64, bool)> {
    let mut socket = UnixStream::connect("/run/velox-tasks/web")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    if rustix::net::sockopt::socket_peercred(&socket)?.uid.as_raw() != 0 {
        return Err("broker uid".into());
    }
    let s = velox_session::line(&mut socket)?;
    let (epoch, phase) = s.split_once(' ').ok_or("broker denied")?;
    Ok((epoch.parse()?, matches!(phase, "Starting" | "Front")))
}

// Keep original key spelling until JSON string escapes have been decoded.
// serde_json validates syntax and UTF-8 but normally collapses repeated keys.
fn decode(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > 65536 {
        return None;
    }
    let mut stack: Vec<HashSet<String>> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                if stack.len() == 16 {
                    return None;
                }
                stack.push(HashSet::new())
            }
            b'}' | b']' => {
                stack.pop()?;
            }
            b'"' => {
                let start = i;
                i += 1;
                while *bytes.get(i)? != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1
                    }
                    i += 1;
                }
                if bytes[i + 1..].iter().find(|c| !c.is_ascii_whitespace()) == Some(&b':') {
                    let key = serde_json::from_slice(&bytes[start..=i]).ok()?;
                    if !stack.last_mut()?.insert(key) {
                        return None;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    fn safe(v: &Value) -> bool {
        match v {
            Value::Number(n) => n.as_f64().is_some_and(|x| x.abs() <= 9007199254740991.0),
            Value::Object(m) => m.values().all(safe),
            Value::Array(a) => a.iter().all(safe),
            _ => true,
        }
    }
    let v: Value = serde_json::from_slice(bytes).ok()?;
    (v.is_object() && safe(&v)).then_some(v)
}
fn capabilities() -> Value {
    json!({"api":1,"protocol":"1.0","operations":["app.getState","app.getCapabilities","app.subscribe"]})
}
fn snapshot(s: &Scene, front: bool, seq: u64) -> Value {
    let l = s.layout;
    let keyboard = (l.height - 98 - s.h / 2 - 40).max(0);
    json!({"sequence":seq,"visibility":if front{"foreground"}else{"background"},
        "focused":front&&s.focused,"width":l.width,"height":l.height,"safeArea":l.safe,
        "viewport":[0,98,s.w/2,s.h/2],
        "keyboard":if s.shown{json!([0,l.height-keyboard-40,l.width,keyboard])}else{Value::Null},
        "dark":s.dark,"fontScale":s.font as f64/16.0,"reducedMotion":true})
}
#[derive(Default)]
pub(super) struct Bridge {
    pub(super) panels: Option<SyncSender<Update>>,
    pub(super) repaint: bool,
    pending: Option<(Value, Instant)>,
    choice: u64,
    enabled: bool,
    grants: std::collections::BTreeMap<String, String>,
    requested: String,
    camera_panel: bool,
    activation: Option<Instant>,
    exchange: String,
    sid: String,
    epoch: u64,
    seq: u64,
    state: Value,
    last: u128,
}
impl Bridge {
    pub(super) fn activate(&mut self) {
        self.activation = Some(Instant::now());
    }
    pub(super) fn deactivate(&mut self) {
        self.activation = None;
    }
    fn caps(&self) -> Value {
        let mut c = capabilities();
        if self.enabled {
            for op in access::OPS {
                if (op.starts_with("audio.") || op.starts_with("network.")) && !access::media() {
                    continue;
                }
                if (op == "files.pick" || op == "camera.capture" && !access::media())
                    && !std::path::Path::new("/etc/velox-test.jpg").exists()
                {
                    continue;
                }
                c["operations"].as_array_mut().unwrap().push(json!(op))
            }
        }
        c
    }
    fn result(&mut self, mut response: Value, r: Value) -> Value {
        self.repaint = true;
        if let Some(code) = r["error"].as_str() {
            response["status"] = json!("error");
            response["error"] = json!({"code":code,"retryable":matches!(code,"BUSY"|"TIMEOUT")});
        } else {
            response["status"] = json!("ok");
            response["result"] = r["ok"].clone();
            if response.to_string().len() > 65536 {
                return self.result(json!({"kind":"response","protocol":"1.0","sessionId":self.sid,"requestId":response["requestId"]}),json!({"error":"LIMIT_EXCEEDED"}));
            }
        }
        response
    }
    fn sync(&mut self, s: &Scene, front: bool, frames: &mut Vec<Value>) {
        let fresh = s.decision.0 != self.choice;
        self.choice = s.decision.0;
        if !front || !s.focused {
            self.activation = None;
        }
        if fresh && s.decision.1 == 3 {
            access::rpc(self.epoch, &self.sid, "cancelSession", &Value::Null, false);
        }
        if self.pending.is_none() && self.grants.is_empty() {
            return;
        }
        let check = access::rpc(self.epoch, &self.sid, "check", &Value::Null, false);
        let lost = !front || !s.focused || check["error"].is_string();
        let valid = check["ok"]["handles"].as_array();
        for (handle, capability) in self.grants.clone() {
            if !lost && valid.is_some_and(|list| list.iter().any(|id| id == &handle)) {
                continue;
            }
            self.grants.remove(&handle);
            if self.grants.is_empty() {
                if let Some(tx) = &self.panels {
                    let _ = tx.send(Update::Device(false));
                }
            }
            self.seq += 1;
            self.state["sequence"] = json!(self.seq);
            let reason = if !s.focused || !front {
                "background"
            } else if lost {
                "disconnected"
            } else {
                "expired_or_revoked"
            };
            frames.push(json!({"kind":"event","name":"capabilityRevoked","capability":capability,"reason":reason,"sessionId":self.sid,"sequence":self.seq,"protocol":"1.0","payload":self.state}));
        }
        if lost {
            access::rpc(self.epoch, &self.sid, "cancelSession", &Value::Null, false);
        }
        if let Some((_, deadline)) = &self.pending {
            let expired = Instant::now() >= *deadline;
            let gone = lost || check["ok"]["pending"] != true;
            if self.camera_panel && !gone && !expired && !fresh {
                if let (Some(tx), Ok(pixels)) = (&self.panels, access::frame(self.epoch, &self.sid))
                {
                    let _ = tx.try_send(Update::Preview(pixels));
                }
            }
            if gone || expired || fresh {
                let deadline = *deadline;
                self.camera_panel = false;
                let (base, _) = self.pending.take().unwrap();
                let r = if gone {
                    json!({"error":"CANCELLED"})
                } else {
                    let choice = if expired {
                        "cancel"
                    } else {
                        ["allow", "deny", "cancel", "cancel"][s.decision.1]
                    };
                    let r = access::rpc(
                        self.epoch,
                        &self.sid,
                        "decision",
                        &json!({"choice":choice}),
                        false,
                    );
                    if expired {
                        json!({"error":"TIMEOUT"})
                    } else {
                        r
                    }
                };
                // Never expose the shutter or share action before its corresponding image.
                let r = if let Some(prompt) = r["ok"]["prompt"].as_str() {
                    if let (Some(tx), Ok(pixels)) =
                        (&self.panels, access::frame(self.epoch, &self.sid))
                    {
                        let panel = (r["ok"]["app"].as_str().unwrap_or("").into(), prompt.into());
                        if tx.send(Update::Camera(panel, pixels)).is_ok() {
                            self.pending = Some((base, deadline));
                            self.camera_panel = prompt.starts_with("camera.live ");
                            eprintln!("M55 panel {prompt}");
                            return;
                        }
                    }
                    access::rpc(
                        self.epoch,
                        &self.sid,
                        "decision",
                        &json!({"choice":"cancel"}),
                        false,
                    );
                    json!({"error":"DISCONNECTED"})
                } else {
                    r
                };
                if let Some(h) = r["ok"]["handle"].as_str() {
                    self.grants.insert(h.into(), self.requested.clone());
                    if self.requested != "files.pick" {
                        if let Some(tx) = &self.panels {
                            let _ = tx.send(Update::Device(true));
                        }
                    }
                }
                frames.push(self.result(base, r));
                if let Some(tx) = &self.panels {
                    let _ = tx.send(Update::Panel(None));
                }
            }
        }
    }

    fn reply(&mut self, frame: &str, index: usize, start: Instant) -> Option<Value> {
        let m = decode(frame.as_bytes())?;
        let id = m["requestId"].as_str()?;
        if m["kind"] == "cancel"
            && m["sessionId"] == self.sid
            && m["protocol"] == "1.0"
            && self
                .pending
                .as_ref()
                .is_some_and(|(r, _)| r["requestId"] == id)
        {
            self.camera_panel = false;
            self.pending = None;
            access::rpc(
                self.epoch,
                &self.sid,
                "decision",
                &json!({"choice":"cancel"}),
                false,
            );
            if let Some(tx) = &self.panels {
                let _ = tx.send(Update::Panel(None));
            }
            return None;
        }
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || m["sessionId"] != self.sid
            || m["kind"] != "request"
        {
            return None;
        }
        let n = u128::from_str_radix(id, 16).ok()?;
        if n <= self.last {
            return None;
        }
        self.last = n;
        let mut response =
            json!({"kind":"response","protocol":"1.0","sessionId":self.sid,"requestId":id});
        let budget = m["deadlineMs"].as_u64().unwrap_or_default();
        let op = m["operation"].as_str()?;
        if self.enabled
            && access::OPS.contains(&op)
            && m["protocol"] == "1.0"
            && index < 32
            && m.as_object()?.len() == 7
            && m["params"].is_object()
        {
            let interactive = matches!(
                op,
                "camera.capture"
                    | "files.pick"
                    | "device.request"
                    | "audio.play"
                    | "network.observe"
                    | "network.get"
            );
            let max = if interactive {
                120000
            } else if op == "storage.commit" {
                15000
            } else {
                5000
            };
            if !(1..=max).contains(&budget) {
                return Some(self.result(response, json!({"error":"INVALID_ARGUMENT"})));
            }
            let active = interactive
                && self
                    .activation
                    .take()
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            let r = if interactive && self.pending.is_some() {
                json!({"error":"BUSY"})
            } else if self.state["focused"] != true {
                json!({"error":"NOT_FOREGROUND"})
            } else {
                access::rpc(self.epoch, &self.sid, op, &m["params"], active)
            };
            if let Some(prompt) = r["ok"]["prompt"].as_str() {
                self.requested = op.to_owned();
                self.pending = Some((response, start + Duration::from_millis(budget)));
                if let Some(tx) = &self.panels {
                    let _ = tx.send(Update::Panel(Some((
                        r["ok"]["app"].as_str()?.into(),
                        prompt.into(),
                    ))));
                }
                eprintln!("V5 native prompt {prompt}");
                return None;
            }
            if op == "device.release" && self.grants.len() == 1 && r["error"].is_null() {
                if let Some(tx) = &self.panels {
                    let _ = tx.send(Update::Device(false));
                }
            }
            if matches!(
                op,
                "files.release"
                    | "device.release"
                    | "network.cancel"
                    | "network.unwatch"
                    | "audio.stop"
            ) && r["error"].is_null()
            {
                if let Some(h) = m["params"]["handle"].as_str() {
                    self.grants.remove(h);
                    if self.grants.is_empty() {
                        if let Some(tx) = &self.panels {
                            let _ = tx.send(Update::Device(false));
                        }
                    }
                }
            }
            return Some(self.result(response, r));
        }
        let result = if m["protocol"] != "1.0" {
            Err("UNSUPPORTED")
        } else if index >= 32 {
            Err("BUSY")
        } else if !(1..=5000).contains(&budget)
            || m["params"] != json!({})
            || m.as_object()?.len() != 7
        {
            Err("INVALID_ARGUMENT")
        } else if start.elapsed() >= Duration::from_millis(budget) {
            Err("TIMEOUT")
        } else {
            match m["operation"].as_str() {
                Some("app.getState") => Ok(self.state.clone()),
                Some("app.getCapabilities") => Ok(self.caps()),
                _ => Err("UNSUPPORTED"),
            }
        };
        match result {
            Ok(v) => {
                response["status"] = json!("ok");
                response["result"] = v;
            }
            Err(code) => {
                response["status"] = json!("error");
                response["error"] =
                    json!({"code":code,"retryable":matches!(code,"BUSY"|"TIMEOUT")});
            }
        }
        Some(response)
    }
}
impl Pipe {
    pub(super) fn pump(&mut self, s: &Scene) -> Result<()> {
        let (epoch, front) = if self.trial { (0, false) } else { identity()? };
        let b = &mut self.bridge;
        if self.package.is_some() && !self.trial && b.sid.is_empty() && (!front || !s.focused) {
            return Ok(());
        }
        let mut frames = Vec::new();
        let next = snapshot(s, front, b.seq);
        if b.sid.is_empty() {
            let mut nonce = [0; 16];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            b.sid = format!("{:032x}", u128::from_be_bytes(nonce));
            b.epoch = epoch;
            b.state = next;
            b.enabled = self.package.is_some()
                && !self.trial
                && std::path::Path::new("/etc/velox-data").exists();
            let hello =
                json!({"protocol":"1.0","sessionId":b.sid,"capabilities":b.caps(),"state":b.state});
            let expression = format!("{}({hello})", include_str!("transport.js").trim());
            let binding = self.call(
                "Runtime.evaluate",
                json!({"expression":expression,"uniqueContextId":self.context}),
            )?;
            self.bridge.exchange = binding["result"]["objectId"]
                .as_str()
                .ok_or("bridge binding")?
                .into();
            eprintln!("W2 handshake epoch={epoch}");
        } else if epoch != b.epoch {
            return Err("stale registration".into());
        } else if b.state != next {
            let name = if b.state["visibility"] != next["visibility"] {
                "visibilityChanged"
            } else if b.state["focused"] != next["focused"] {
                "focusChanged"
            } else if b.state["dark"] != next["dark"] || b.state["fontScale"] != next["fontScale"] {
                "appearanceChanged"
            } else {
                "windowChanged"
            };
            b.seq += 1;
            b.state = next;
            b.state["sequence"] = json!(b.seq);
            frames.push(json!({"kind":"event","name":name,"sessionId":b.sid,"sequence":b.seq,"protocol":"1.0","payload":b.state}));
            eprintln!("W2 event {name} seq={}", b.seq);
        }
        self.bridge.sync(s, front, &mut frames);
        for _ in 0..16 {
            // Keep the exchange function in a CDP remote object. No public
            // page API can impersonate the host by submitting a response.
            let result=self.call("Runtime.callFunctionOn",json!({
                "objectId":self.bridge.exchange, "functionDeclaration":"function(frames){return this(frames)}",
                "arguments":[{"value":frames}], "returnByValue":true
            }))?;
            let outgoing = result["result"].get("value").ok_or("exchange failed")?;
            if outgoing.is_null() {
                self.call(
                    "Runtime.releaseObject",
                    json!({"objectId":self.bridge.exchange}),
                )?;
                if self.bridge.enabled {
                    access::rpc(
                        self.bridge.epoch,
                        &self.bridge.sid,
                        "cancelSession",
                        &Value::Null,
                        false,
                    );
                    if let Some(tx) = &self.bridge.panels {
                        let _ = tx.send(Update::Panel(None));
                        let _ = tx.send(Update::Device(false));
                    }
                }
                self.bridge = Bridge {
                    panels: self.bridge.panels.take(),
                    ..Bridge::default()
                };
                eprintln!("W2 revoked");
                return Ok(());
            }
            let messages = outgoing.as_array().ok_or("invalid transport")?;
            if messages.is_empty() {
                return Ok(());
            }
            let start = Instant::now();
            frames = messages
                .iter()
                .enumerate()
                .filter_map(|(i, x)| self.bridge.reply(x.as_str()?, i, start))
                .collect();
        }
        Err("bridge flood".into())
    }
}

#[cfg(feature = "web-test")]
pub(super) struct Probe {
    script: String,
    round: u32,
    waiting: bool,
    delivered: u64,
}
#[cfg(feature = "web-test")]
impl Probe {
    pub(super) fn new() -> Result<Self> {
        let active = std::fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|x| x == "velox.bridge=1");
        let script = if active {
            std::fs::read_to_string("/usr/lib/velox/probe.js")?
        } else {
            String::new()
        };
        Ok(Self {
            script,
            round: 0,
            waiting: false,
            delivered: 0,
        })
    }
    pub(super) fn step(&mut self, p: &mut Pipe, s: &Scene) -> Result<()> {
        if self.round == 0 && !self.script.is_empty() && !self.waiting {
            boundaries();
            eprintln!("W2 Rust vectors limits contracts PASS");
        }
        if self.round == 20 {
            let delivered = p
                .eval("window.observedSequence")?
                .as_u64()
                .ok_or("missing subscription")?;
            if delivered > self.delivered {
                if delivered != p.bridge.seq {
                    return Err("stale event acknowledgement".into());
                }
                self.delivered = delivered;
                eprintln!("W2 delivered seq={delivered}");
            }
            return Ok(());
        }
        if self.script.is_empty() {
            return Ok(());
        }
        if !self.waiting {
            let old = std::mem::take(&mut p.bridge);
            p.call("Runtime.disable", json!({}))?;
            let context = std::mem::take(&mut p.context);
            p.served = false;
            p.loaded = false;
            p.call("Page.reload", json!({"ignoreCache":true}))?;
            p.verify_document()?;
            if context == p.context || p.eval("typeof window.veloxPort")? != "undefined" {
                return Err("bridge survived".into());
            }
            p.pump(s)?;
            let stale = json!({"sessionId":old.sid,"kind":"request","protocol":"1.0","requestId":"00000000000000000000000000000001","operation":"app.getState","params":{},"deadlineMs":5000});
            if p.bridge
                .reply(&stale.to_string(), 0, Instant::now())
                .is_some()
            {
                return Err("stale accepted".into());
            }
            p.eval(&self.script)?;
            self.waiting = true;
        }
        for _ in 0..8 {
            p.pump(s)?;
            let status = p.eval("window.probeStatus")?;
            if status == "PASS" {
                self.round += 1;
                self.waiting = false;
                eprintln!(
                    "W2 PASS round={} react vue reload restore cancel timeout late disconnect gap contracts limits",
                    self.round
                );
                if self.round == 20 {
                    let _ = p.render(s)?;
                }
                break;
            }
            if !status.is_null() {
                eprintln!("W2 FAIL {status}");
                return Err("probe".into());
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "web-test"))]
fn boundaries() {
    let rows: Vec<(String, usize, bool)> =
        serde_json::from_str(include_str!("vectors.json")).unwrap();
    for (input, n, valid) in rows {
        let bytes = match input.as_str() {
            "depth" => format!("{}0{}", r#"{"x":"#.repeat(n), "}".repeat(n)).into_bytes(),
            "length" => format!("{:<n$}", "{}").into_bytes(),
            "invalid-utf8" => b"{\"\xff\":1}".to_vec(),
            _ => input.into_bytes(),
        };
        assert_eq!(decode(&bytes).is_some(), valid);
    }
    let mut b = Bridge {
        sid: "a".repeat(32),
        ..Default::default()
    };
    let request = |i: usize, op: &str| {
        json!({"sessionId":"a".repeat(32),"kind":"request","requestId":format!("{i:032x}"),"protocol":"1.0","params":{},"operation":op,"deadlineMs":5000}).to_string()
    };
    for i in 1..=33 {
        let req = request(i, "app.getCapabilities");
        let r = b.reply(&req, i - 1, Instant::now()).unwrap();
        if i > 32 {
            assert_eq!(r["error"]["code"], "BUSY")
        } else {
            assert_eq!(r["status"], "ok")
        }
        assert!(b.reply(&req, 0, Instant::now()).is_none());
    }
    for (i, op) in [
        "storage.get",
        "storage.list",
        "storage.commit",
        "storage.status",
        "files.pick",
        "files.read",
        "files.release",
        "camera.capture",
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            b.reply(&request(34 + i, op), 0, Instant::now()).unwrap()["error"]["code"],
            "UNSUPPORTED"
        );
    }
}
#[test]
fn wire_contract() {
    boundaries()
}
