//! Bind bridge authority to one verified Chromium document.
mod input;
mod package;
pub(super) use package::trial;
mod access;
mod bridge;
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Cursor, Read, Write},
    process::{ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender},
};
const PAGE: &[u8] = include_bytes!("../../../../tools/03-m0/page.html");
const ORIGIN: &str = "https://fixture.velox.invalid";
#[cfg(feature = "web-test")]
const OTHER: &str = "https://second.velox.invalid";

struct Pipe {
    origin: String,
    package: Option<package::Package>,
    trial: bool,
    broken: bool,
    url: String,
    tx: ChildStdin,
    rx: BufReader<ChildStdout>,
    seq: u64,
    session: String,
    root: String,
    context: String,
    bridge: bridge::Bridge,
    served: bool,
    loaded: bool,
    editing: bool,
    scroll: i32,
    field: Option<draft::Field>,
    click: u32,
}
impl Pipe {
    fn send(&mut self, method: &str, params: Value) -> Result<u64> {
        self.seq += 1;
        let mut msg = json!({"id":self.seq,"method":method,"params":params});
        if !self.session.is_empty() && !method.starts_with("Browser.") {
            msg["sessionId"] = json!(self.session);
        }
        serde_json::to_writer(&mut self.tx, &msg)?;
        self.tx.write_all(&[0])?;
        Ok(self.seq)
    }
    fn read(&mut self) -> Result<Value> {
        let mut buf = Vec::new();
        self.rx.by_ref().take(8 << 20).read_until(0, &mut buf)?;
        if buf.pop() != Some(0) {
            return Err("engine disconnected or oversized message".into());
        }
        let m: Value = serde_json::from_slice(&buf)?;
        let p = &m["params"];
        match m["method"].as_str().unwrap_or("") {
            "Runtime.executionContextCreated" if m["sessionId"] == self.session => {
                let c = &p["context"];
                if c["auxData"]["frameId"] == self.root
                    && c["auxData"]["isDefault"] == true
                    && c["origin"] == self.origin
                {
                    if !self.context.is_empty() {
                        return Err("context replaced".into());
                    }
                    self.context = c["uniqueId"].as_str().ok_or("context id")?.into();
                }
            }
            "Runtime.executionContextsCleared" | "Runtime.executionContextDestroyed"
                if !self.context.is_empty() =>
            {
                return Err("context lost".into());
            }
            "Fetch.requestPaused" => {
                let id = &p["requestId"];
                if let Some(bundle) = &self.package {
                    if let Some(response) = bundle.serve(p, &self.root, self.served)? {
                        self.served = true;
                        self.send("Fetch.fulfillRequest", response)?;
                    } else {
                        if matches!(
                            p["resourceType"].as_str(),
                            Some("Stylesheet" | "Script" | "Document")
                        ) {
                            self.broken = true;
                        }
                        self.send(
                            "Fetch.failRequest",
                            json!({"requestId":id,"errorReason":"BlockedByClient"}),
                        )?;
                    }
                } else if !self.served
                    && p["frameId"] == self.root
                    && p["resourceType"] == "Document"
                    && p["request"]["url"] == self.url
                    && p["request"]["method"] == "GET"
                {
                    self.served = true;
                    self.send("Fetch.fulfillRequest",json!({"requestId":id,"responseCode":200,"responseHeaders":[
                        {"name":"Content-Type","value":"text/html;charset=utf-8"},
                        {"name":"Cache-Control","value":"no-store"},
                        {"name":"Content-Security-Policy","value":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox allow-scripts allow-same-origin"}
                    ],"body":STANDARD.encode(PAGE)}))?;
                } else {
                    self.send(
                        "Fetch.failRequest",
                        json!({"requestId":id,"errorReason":"BlockedByClient"}),
                    )?;
                }
            }
            "Runtime.exceptionThrown" if self.package.is_some() => self.broken = true,
            "Page.loadEventFired" if self.served => self.loaded = true,
            "Page.frameNavigated" if self.served => {
                if p["frame"]["url"] != self.url || p["frame"]["id"] != self.root {
                    return Err("navigation denied".into());
                }
            }
            "Inspector.targetCrashed"
            | "Target.targetCrashed"
            | "Page.windowOpen"
            | "Page.frameAttached"
            | "Page.navigatedWithinDocument" => return Err("unexpected target change".into()),
            _ => {}
        }
        Ok(m)
    }
    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.send(method, params)?;
        loop {
            let mut m = self.read()?;
            if m["id"] == id {
                if m.get("error").is_some() {
                    return Err(format!("CDP {method} failed {:?}", m["error"]["code"]).into());
                }
                return Ok(m["result"].take());
            }
        }
    }
    fn eval(&mut self, expression: &str) -> Result<Value> {
        let m = self.call(
            "Runtime.evaluate",
            json!({"expression":expression,"returnByValue":true,"uniqueContextId":self.context}),
        )?;
        if m.get("exceptionDetails").is_some() {
            return Err("page evaluation failed".into());
        }
        Ok(m["result"]["value"].clone())
    }
    fn connect(&mut self) -> Result<()> {
        self.call("Browser.setDownloadBehavior", json!({"behavior":"deny"}))?;
        self.call("Browser.grantPermissions", json!({"permissions":[]}))?;
        self.call(
            "Browser.setPermission",
            json!({"permission":{"name":"geolocation"},"setting":"denied"}),
        )?;
        let targets = self.call("Target.getTargets", json!({}))?;
        let pages: Vec<_> = targets["targetInfos"]
            .as_array()
            .ok_or("targets")?
            .iter()
            .filter(|v| v["type"] == "page")
            .collect();
        if pages.len() != 1 {
            return Err("unexpected pages".into());
        }
        let attach = self.call(
            "Target.attachToTarget",
            json!({"targetId":pages[0]["targetId"],"flatten":true}),
        )?;
        self.session = attach["sessionId"].as_str().ok_or("session")?.into();
        #[cfg(feature = "web-test")]
        if std::fs::read_to_string("/proc/cmdline")?
            .split_whitespace()
            .any(|x| x == "velox.bridge=1")
        {
            let check=self.call("Runtime.evaluate",json!({"expression":include_str!("web/untrusted.js"),"returnByValue":true,"awaitPromise":true}))?;
            if check["result"]["value"] != true {
                return Err("unexpected privileged context".into());
            }
            eprintln!("W2 ordinary child external worker denied PASS");
        }
        self.call("Page.enable", json!({}))?;
        self.call("Inspector.enable", json!({}))?;
        self.call("Network.setBypassServiceWorker", json!({"bypass":true}))?;
        self.call("Fetch.enable", json!({}))?;
        let tree = self.call("Page.getFrameTree", json!({}))?;
        self.root = tree["frameTree"]["frame"]["id"]
            .as_str()
            .ok_or("root")?
            .into();
        self.call("Page.navigate", json!({"url":self.url}))?;
        self.verify_document()
    }
    fn verify_document(&mut self) -> Result<()> {
        while !self.loaded {
            self.read()?;
        }
        let tree = self.call("Page.getFrameTree", json!({}))?;
        self.call("Runtime.enable", json!({}))?;
        let f = &tree["frameTree"]["frame"];
        if self.context.is_empty()
            || f["url"] != self.url
            || f["id"] != self.root
            || f["securityOrigin"] != self.origin
            || f.get("parentId").is_some()
            || self.package.is_none() && self.eval("document.querySelectorAll('li').length")? != 100
        {
            return Err("invalid document".into());
        }
        if let Some(v) = &self.package {
            eprintln!(
                "V4 verified installed id={} version={}",
                v.manifest["appId"], v.manifest["versionCode"]
            );
        } else {
            eprintln!("W1 verified top-level notes=100");
        }
        Ok(())
    }
    fn render(&mut self, s: &Scene) -> Result<Vec<u8>> {
        self.call(
            "Emulation.setDeviceMetricsOverride",
            json!({"width":s.w/2,"height":s.h/2,"mobile":true,"deviceScaleFactor":1}),
        )?;
        if self.package.is_some() {
            if self.broken {
                return Err("package entry failed".into());
            }
            if s.click.0 > 0 && s.click.0 != self.click {
                self.click = s.click.0;
                for ty in ["mousePressed", "mouseReleased"] {
                    self.call("Input.dispatchMouseEvent",json!({"type":ty,"button":"left","buttons":u8::from(ty=="mousePressed"),"clickCount":1,"x":s.click.1,"y":s.click.2}))?;
                }
                // Drain the trusted click before the expensive screenshot. Activation
                // belongs only to this turn and never survives a later idle tick.
                self.bridge.activate();
                self.pump(s)?;
                self.bridge.deactivate();
                self.import_field()?;
                eprintln!("V4 input delivered");
            }
            self.write_field(s)?;
            if self.scroll != s.offset {
                let delta = s.offset - self.scroll;
                self.scroll = s.offset;
                self.eval(&format!(
                    r#"(()=>{{
                  const e=document.activeElement;
                  const dy={delta};
                  const before=e?.scrollTop||0;
                  if(e instanceof HTMLTextAreaElement)e.scrollBy(0,dy);
                  window.scrollBy(0,dy-((e?.scrollTop||0)-before));
                  return true}})()"#
                ))?;
            }
        } else {
            let state = json!([s.body, s.pre, s.start, s.end, s.dark, s.offset, s.font]);
            let ok=self.eval(&format!(r#"(()=>{{
        const [value,pre,a,b,dark,y,size]={state};
        const el=document.querySelector('textarea');
        document.body.style.cssText='margin:6px 12px;font-size:'+size+'px;background:'+(dark?'#101418;color:#f2f5f8':'#e6f1fa;color:#15202b');
        document.querySelector('header').style.display='none';
        document.querySelector('h2').style.cssText='font-size:16px;margin:0 0 4px';
        el.style.cssText='font-size:'+size+'px;height:54px;padding:4px;border-radius:10px;background:'+(dark?'#1b222a;color:white':'white;color:#15202b');
        if(innerHeight<90){{
            document.querySelector('h2').style.display='none';
            el.style.height='34px';el.style.width='70%';
        }}
        el.value=value;el.focus({{preventScroll:true}});el.setSelectionRange(a,b);
        const tip=document.querySelector('aside');tip.textContent=pre;tip.style.cssText=innerHeight<90?'float:right;width:28%;color:inherit':'height:20px;color:inherit';
        window.scrollTo(0,y);
        return el.value===value && el.selectionStart===a && el.selectionEnd===b && window.scrollY===y;
        }})()"#))?;
            if ok != true {
                return Err("DOM state mismatch".into());
            }
        }
        let m = self.call(
            "Page.captureScreenshot",
            json!({"format":"png","fromSurface":true,"optimizeForSpeed":true}),
        )?;
        let png = STANDARD.decode(m["data"].as_str().ok_or("no image")?)?;
        let mut decoder = png::Decoder::new(Cursor::new(png)).read_info()?;
        if decoder.info().size() != (s.w as u32 / 2, s.h as u32 / 2) {
            return Err("wrong viewport".into());
        }
        let mut bytes = vec![0; decoder.output_buffer_size().ok_or("image size")?];
        let info = decoder.next_frame(&mut bytes)?;
        let stride = match info.color_type {
            png::ColorType::Rgba => 4,
            png::ColorType::Rgb => 3,
            _ => return Err("format".into()),
        };
        let mut pixels = Vec::with_capacity((s.w * s.h * 4) as usize);
        for row in bytes.chunks_exact(s.w as usize / 2 * stride) {
            let at = pixels.len();
            for c in row.chunks_exact(stride) {
                pixels.extend([c[2], c[1], c[0], 255, c[2], c[1], c[0], 255]);
            }
            pixels.extend_from_within(at..);
        }
        Ok(pixels)
    }
}

#[derive(Clone, PartialEq)]
struct Scene {
    layout: Layout,
    decision: (u64, usize),
    click: (u32, i32, i32),
    focused: bool,
    shown: bool,
    w: i32,
    h: i32,
    body: String,
    pre: String,
    start: usize,
    end: usize,
    dark: bool,
    offset: i32,
    font: u32,
    #[cfg(feature = "web-test")]
    fault: u32,
}
impl Scene {
    fn new(app: &Counter) -> Self {
        let (w, h) = app.layout.size();
        let f = app.editor.field();
        let range = f.range();
        let utf = |i| f.body[..i].encode_utf16().count();
        Self {
            layout: app.layout,
            decision: app.decision,
            click: app.page_click,
            focused: app.web_focus,
            shown: app.editor.shown,
            w,
            h: h - 196
                - if app.editor.shown {
                    if app.layout.wide() {
                        432
                    } else if app.editor.pre.is_empty() {
                        768
                    } else {
                        868
                    }
                } else {
                    206
                },
            body: f.body.clone(),
            pre: app.editor.pre.clone(),
            start: utf(range.start),
            end: utf(range.end),
            dark: app.dark,
            offset: app.count as i32 * 96,
            font: app.web_font.max(16),
            #[cfg(feature = "web-test")]
            fault: app.fault,
        }
    }
}
enum Update {
    Camera((String, String), Vec<u8>),
    Preview(Vec<u8>),
    Device(bool),
    Field(draft::Field),
    Panel(Option<(String, String)>),
    Pulse,
    Paint(Scene, Vec<u8>),
}
fn browser(
    origin: &'static str,
    package: Option<package::Package>,
) -> Result<(std::process::Child, Pipe)> {
    // Only the two CDP descriptors cross the sandbox. Never mount the guest bus.
    let passwd = if cfg!(feature = "private-bus") {
        "/usr/lib/velox/browser-passwd"
    } else {
        "/etc/passwd"
    };
    let mut launcher = String::new();
    #[cfg(feature = "browser-compat")]
    launcher.push_str("power_view=1\n");
    #[cfg(feature = "private-bus")]
    launcher.push_str(include_str!("web/private-bus.sh"));
    launcher.push_str("exec /usr/lib/chromium/chromium --headless --disable-gpu --disable-background-networking --disable-component-update --disable-sync --no-first-run --no-default-browser-check --password-store=basic --user-data-dir=/tmp/profile --remote-debugging-pipe about:blank 3<&0 4>&1 </dev/null >/dev/null");
    let mut sandbox = Command::new("/usr/bin/bwrap");
    sandbox
        .env_clear().env("HOME","/tmp").env("LANG","C.UTF-8").env("PATH","/usr/bin")
        .args(["--unshare-all","--die-with-parent","--new-session","--ro-bind","/usr","/usr","--symlink","usr/bin","/bin","--symlink","usr/lib","/lib","--proc","/proc","--dev","/dev","--tmpfs","/tmp","--ro-bind","/etc/fonts","/etc/fonts","--ro-bind",passwd,"/etc/passwd","--ro-bind","/etc/group","/etc/group","--ro-bind","/etc/ld.so.cache","/etc/ld.so.cache","--ro-bind","/var/cache/fontconfig","/var/cache/fontconfig","--chdir","/tmp"]);
    #[cfg(feature = "browser-compat")]
    for item in ["possible", "present", "online"] {
        let file = format!("/sys/devices/system/cpu/{item}");
        sandbox.args(["--ro-bind", &file, &file]);
    }
    let mut child = sandbox.args(["/bin/sh", "-c", &launcher])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut pipe = Pipe {
        origin: package
            .as_ref()
            .map_or_else(|| origin.to_owned(), package::Package::origin),
        url: package
            .as_ref()
            .map_or_else(|| format!("{origin}/index.html?3"), package::Package::entry),
        package,
        trial: false,
        broken: false,
        editing: false,
        scroll: 0,
        field: None,
        click: 0,
        tx: child.stdin.take().unwrap(),
        rx: BufReader::new(child.stdout.take().unwrap()),
        seq: 0,
        session: String::new(),
        root: String::new(),
        context: String::new(),
        bridge: bridge::Bridge::default(),
        served: false,
        loaded: false,
    };
    pipe.connect()?;
    if pipe.package.is_some() {
        pipe.eval("(()=>{let dirty=true;new MutationObserver(()=>dirty=true).observe(document.documentElement,{childList:true,subtree:true,attributes:true,characterData:true});window.__veloxPaint=()=>{const v=dirty;dirty=false;return v};return true})()")?;
    }
    Ok((child, pipe))
}

fn close_browser(child: &mut std::process::Child, pipe: &mut Pipe) -> Result<()> {
    // Keep both CDP descriptors alive until Chromium has finished shutting down.
    pipe.send("Browser.close", json!({}))?;
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err("browser close failed".into());
            }
            eprintln!("W1 browser closed cleanly");
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(3) {
            child.kill()?;
            child.wait()?;
            return Err("browser close timed out".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn engine(input: Receiver<Scene>, output: SyncSender<Update>) -> Result<()> {
    let package = if std::path::Path::new("/etc/velox-vapp").exists() {
        Some(package::Package::open(
            std::fs::read_to_string("/run/vapp/active")?.into(),
        )?)
    } else {
        None
    };
    let (mut child, mut pipe) = browser(ORIGIN, package)?;
    pipe.bridge.panels = Some(output.clone());
    let mut current = None;
    #[cfg(feature = "web-test")]
    let mut probe = bridge::Probe::new()?;
    let phone = cfg!(feature = "web-test") && std::path::Path::new("/etc/velox-phone").exists();
    let mut painted = std::time::Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            return Err("engine exit".into());
        }
        match input.recv_timeout(Duration::from_millis(if phone { 120 } else { 600 })) {
            Ok(s) => {
                #[cfg(feature = "web-test")]
                match s.fault {
                    110 => {
                        eprintln!("W1 inject page");
                        pipe.eval("(()=>{for(;;){}})()")?;
                    }
                    111 => {
                        eprintln!("W1 inject renderer");
                        pipe.call("Page.crash", json!({}))?;
                    }
                    _ => {}
                }
                pipe.pump(&s)?;
                current = Some(s.clone());
                let pixels = pipe.render(&s)?;
                if let Some(f) = pipe.field.take() {
                    output.send(Update::Field(f))?;
                }
                if pipe.package.is_some() {
                    eprintln!("V4 application frame");
                }
                output.send(Update::Paint(s, pixels))?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return close_browser(&mut child, &mut pipe),
            Err(_) => {
                if let Some(s) = &current {
                    pipe.pump(s)?;
                    #[cfg(feature = "web-test")]
                    if pipe.package.is_some()
                        && std::path::Path::new("/etc/velox-notes-test").exists()
                    {
                        let status = pipe.eval("document.documentElement.dataset.test||''")?;
                        if let Some(t) = status.as_str().filter(|t| {
                            !t.is_empty()
                                && t.len() < 96
                                && t.bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || b" ._-".contains(&c))
                        }) {
                            eprintln!("N6 test {t}");
                        }
                    }
                    if (pipe.bridge.repaint
                        || (pipe.package.is_some()
                            && pipe.eval("window.__veloxPaint?.()===true")? == true))
                        && (!phone || painted.elapsed() >= Duration::from_millis(900))
                    {
                        painted = std::time::Instant::now();
                        pipe.bridge.repaint = false;
                        let img = pipe.render(s)?;
                        if output.send(Update::Paint(s.clone(), img)).is_err() {
                            return Ok(());
                        }
                    }
                    #[cfg(feature = "web-test")]
                    probe.step(&mut pipe, s)?;
                }
                if pipe.eval("document.readyState==='complete' && window===top")? != true {
                    return Err("document lost".into());
                }
                if output.send(Update::Pulse).is_err() {
                    return Ok(());
                }
            }
        }
    }
}
pub(super) struct Web {
    worker: std::thread::JoinHandle<bool>,
    tx: SyncSender<Scene>,
    rx: Receiver<Update>,
    requested: Option<Scene>,
    painted: Option<(Scene, Vec<u8>)>,
    ready: bool,
    started: std::time::Instant,
}
impl Web {
    pub(super) fn shutdown(self) -> Result<()> {
        drop(self.tx);
        // Drain the bounded queue so a pending frame cannot block shutdown.
        let limit = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let remaining = limit.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err("web worker shutdown timed out".into());
            }
            match self.rx.recv_timeout(remaining) {
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    while !self.worker.is_finished() {
                        if std::time::Instant::now() >= limit {
                            return Err("web worker shutdown timed out".into());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    return match self.worker.join() {
                        Ok(true) => Ok(()),
                        _ => Err("web worker shutdown failed".into()),
                    };
                }
                Err(_) => return Err("web worker shutdown timed out".into()),
            }
        }
    }

    pub fn start() -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let (out, events) = mpsc::sync_channel(2);
        let worker = std::thread::spawn(move || match engine(rx, out) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("W1 engine failure {e}");
                false
            }
        });
        Self {
            worker,
            tx,
            rx: events,
            requested: None,
            painted: None,
            ready: false,
            started: std::time::Instant::now(),
        }
    }
}
impl Counter {
    pub(super) fn web_poll(&mut self) -> Result<bool> {
        let scene = Scene::new(self);
        let web = self.web.as_mut().unwrap();
        let mut pulse = false;
        loop {
            match web.rx.try_recv() {
                Ok(Update::Field(f)) => {
                    self.editor.draft.current = 0;
                    self.editor.draft.fields[0] = f;
                    self.editor.start(self.layout);
                    self.dirty = true;
                    eprintln!("N6 input focused");
                }
                Ok(Update::Device(active)) => {
                    self.device_active = active;
                    self.dirty = true;
                }
                Ok(Update::Camera(panel, bytes)) => {
                    self.prompt = Some(panel);
                    self.media_pixels = bytes;
                    self.dirty = true;
                    pulse = true;
                }
                Ok(Update::Preview(bytes)) => {
                    if self.prompt.is_some() {
                        self.media_pixels = bytes;
                        self.dirty = true;
                    }
                }
                Ok(Update::Panel(p)) => {
                    self.media_pixels.clear();
                    self.prompt = p;
                    self.dirty = true;
                    pulse = true;
                }
                Ok(Update::Pulse) => pulse = true,
                Ok(Update::Paint(s, img)) => {
                    eprintln!(
                        "W1 DOM verified view={}x{} preedit={} selection={} scroll={} dark={} utf16={} emoji={}",
                        s.w,
                        s.h,
                        !s.pre.is_empty(),
                        s.start != s.end,
                        s.offset,
                        s.dark,
                        s.body.encode_utf16().count(),
                        s.body.contains('🙂')
                    );
                    web.painted = Some((s, img));
                    web.ready = true;
                    self.dirty = true;
                    pulse = true;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(_) => return Err("renderer gone".into()),
            }
        }
        if self.configured
            && web.requested.as_ref() != Some(&scene)
            && web.tx.try_send(scene.clone()).is_ok()
        {
            web.requested = Some(scene);
        }
        if !web.ready && web.started.elapsed() > Duration::from_secs(45) {
            return Err("first frame timeout".into());
        }
        if self
            .ack_due
            .is_some_and(|t| t.elapsed() > Duration::from_secs(5))
        {
            return Err("presentation timeout".into());
        }
        Ok(pulse || !web.ready)
    }
    pub(super) fn web_draw(&self, mut pixels: Vec<u8>) -> Vec<u8> {
        let scene = Scene::new(self);
        if let Some((s, p)) = self
            .web
            .as_ref()
            .and_then(|w| w.painted.as_ref())
            .filter(|(s, _)| {
                // Keep the previous frame while Chromium handles a tap in this viewport.
                *s == scene
                    || (self.installed
                        && s.layout == scene.layout
                        && s.w == scene.w
                        && s.h == scene.h
                        && s.focused == scene.focused
                        && s.dark == scene.dark
                        && s.shown == scene.shown)
            })
        {
            let start = 196 * s.w as usize * 4;
            pixels[start..start + p.len()].copy_from_slice(p);
        }
        pixels
    }
}

// This path is absent from normal images. Run under two real guest UIDs.
#[cfg(feature = "web-test")]
pub(super) fn audit() -> Result<()> {
    let uid = std::fs::read_to_string("/proc/self/status")?
        .lines()
        .find_map(|l| {
            l.strip_prefix("Uid:")?
                .split_whitespace()
                .next()?
                .parse::<u32>()
                .ok()
        })
        .ok_or("uid")?;
    let (origin, other, peer) = match uid {
        61008 => (ORIGIN, OTHER, 4),
        61009 => (OTHER, ORIGIN, 3),
        _ => return Err("audit uid".into()),
    };
    if std::fs::read_dir(format!("/var/lib/velox-test{peer}")).is_ok()
        || std::fs::File::open("/dev/input/event1").is_ok()
    {
        return Err("cross-uid read".into());
    }
    let (mut child, mut pipe) = browser(origin, None)?;
    let check=pipe.call("Runtime.evaluate",json!({"awaitPromise":true,"returnByValue":true,"expression":format!(r#"(async()=>{{
        if(location.origin!=={origin:?} || localStorage.getItem('audit')!==null || document.cookie || (await caches.keys()).length) return false;
        localStorage.setItem('audit','own');
        document.cookie='owner=own; Secure; SameSite=Strict';
        await caches.open('own');
        if(localStorage.audit!=='own'||!document.cookie.includes('owner=own')||!(await caches.has('own')))return false;
        try{{await fetch('{other}/index.html?3');return false}}catch{{}}
        if((await navigator.permissions.query({{name:'geolocation'}})).state!=='denied')return false;
        if(navigator.mediaDevices){{
          try{{await navigator.mediaDevices.getUserMedia({{video:true}});return false}}catch{{}}
        }}
        return true
    }})()"#)}))?;
    if check["result"]["value"] != true {
        return Err("isolation assertion failed".into());
    }
    let cookies = pipe.call("Network.getCookies", json!({"urls":[other]}))?;
    if cookies["cookies"] != json!([]) {
        return Err("foreign cookies".into());
    }
    // A frame-scoped query must work for this document first. Chromium can
    // refuse a foreign origin because no matching frame belongs to the target.
    let method = "CacheStorage.requestCacheNames";
    let own = pipe.call(method, json!({"securityOrigin":origin}))?;
    if own["caches"][0]["cacheName"] != "own" {
        return Err("cache control".into());
    }
    let id = pipe.send(method, json!({"securityOrigin":other}))?;
    loop {
        let reply = pipe.read()?;
        if reply["id"] != id {
            continue;
        }
        if let Some(e) = reply.get("error") {
            let msg = e["message"].as_str().unwrap_or("");
            eprintln!("W1 cache refusal {msg}");
            if e["code"] != -32602 || !msg.to_ascii_lowercase().contains("frame") {
                return Err("unexpected cache error".into());
            }
        } else if reply["result"]["caches"] != json!([]) {
            return Err("foreign caches".into());
        }
        break;
    }
    eprintln!("W1 isolation uid={uid} directory origin cache cookie device PASS");
    close_browser(&mut child, &mut pipe)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_is_utf16_and_keyboard_inset_is_applied_once() {
        let mut app = Counter::default();
        let f = &mut app.editor.draft.fields[0];
        f.body = "你🙂好".into();
        f.anchor = 7;
        f.cursor = 3;
        let portrait = Scene::new(&app);
        assert_eq!((portrait.start, portrait.end), (1, 3));
        assert_eq!(portrait.h, 1038);
        app.editor.shown = true;
        assert_eq!(Scene::new(&app).h, 476);
        app.editor.pre = "ni".into();
        assert_eq!(Scene::new(&app).h, 376);
        app.layout = Layout::new(2, 1, 0);
        assert_eq!(Scene::new(&app).h, 92);
    }
}
