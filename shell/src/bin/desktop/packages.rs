//! Only the trusted desktop can submit a confirmation. Never block Wayland on
//! archive verification or a Chromium cold start.
use super::*;
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    sync::mpsc::{Receiver, channel},
};

#[derive(Default)]
pub struct Packages {
    pub enabled: bool,
    pub status: Value,
    pub index: usize,
    media: usize,
    reply: Option<Receiver<(String, Value)>>,
    pub message: &'static str,
    pub icon: Option<tiny_skia::Pixmap>,
}
fn exchange(request: &str) -> Option<Value> {
    let mut peer = UnixStream::connect("/run/vapp/control").ok()?;
    peer.set_read_timeout(Some(Duration::from_secs(110))).ok()?;
    writeln!(peer, "{request}").ok()?;
    let mut bytes = Vec::new();
    peer.take(1024 * 1024).read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}
impl Packages {
    pub fn app(&self) -> &Value {
        &self.status["apps"][self.index]
    }
    pub fn dev(&self) -> bool {
        self.status["dev"] == true
    }
    pub fn file(&self) -> Option<&str> {
        self.status["media"][self.media].as_str()
    }
    pub fn loading(&self) -> bool {
        self.reply.is_some()
    }
    pub fn send(&mut self, req: String) {
        if self.loading() {
            return;
        }
        self.message = "Checking…";
        let (tx, rx) = channel();
        self.reply = Some(rx);
        std::thread::spawn(move || {
            let v = exchange(&req).unwrap_or_else(|| json!({"error":"STORAGE_OFFLINE"}));
            let _ = tx.send((req, v));
        });
    }
    pub fn rows(&self, overlay: u32) -> Vec<(usize, &'static str)> {
        if self.loading() {
            return vec![(0, "Back")];
        }
        match overlay {
            12 => vec![(0, "Back"), (32, "Revoke access")],
            9 => vec![(0, "Cancel"), (25, "Confirm")],
            10 => vec![(0, "Cancel"), (26, "Erase app and data")],
            11 => vec![(0, "Cancel"), (27, "Enable developer mode")],
            _ => {
                let mut rows = vec![(0, "Back")];
                if self.status.is_null() {
                    rows.push((20, "Retry"));
                    return rows;
                }
                rows.push((
                    21,
                    if self.dev() {
                        "Disable dev mode"
                    } else {
                        "Developer mode"
                    },
                ));
                if self.file().is_some() {
                    rows.push((22, "Review package"));
                    rows.push((23, "Next package"))
                }
                if !self.app().is_null() {
                    if std::path::Path::new("/etc/velox-data").exists() {
                        rows.push((31, "Permissions"));
                    }
                    rows.extend([(24, "Clear cache"), (28, "Uninstall"), (29, "Open app")]);
                    if self.status["apps"].as_array().is_some_and(|v| v.len() > 1) {
                        rows.push((30, "Next app"))
                    }
                }
                rows
            }
        }
    }
    pub fn lines(&self, overlay: u32) -> Vec<String> {
        if self.loading() || self.status.is_null() {
            return vec![self.message.to_string()];
        }
        if overlay == 12 {
            let a = self.app();
            let mut lines = vec![a["id"].as_str().unwrap_or("").into()];
            for x in a["permissions"].as_array().into_iter().flatten() {
                lines.push(x.as_str().unwrap_or("").into());
            }
            lines.push(format!("Last: {}", a["last"].as_str().unwrap_or("None")));
            lines.push(
                if a["active"] == true {
                    if a["last"].as_str().unwrap_or("").starts_with("device.") {
                        "Battery + motion in use"
                    } else {
                        "Temporary access"
                    }
                } else {
                    "No active access"
                }
                .into(),
            );
            return lines;
        }
        if overlay == 11 {
            return vec![
                "Development only".into(),
                "Use registered test keys".into(),
                "Separate apps and data".into(),
            ];
        }
        if overlay == 10 {
            return vec![
                format!("Remove {}?", self.app()["name"]),
                "Delete notes, files and grants".into(),
                "Exports will be kept".into(),
            ];
        }
        let mut lines = vec![];
        let app = if overlay == 9 {
            &self.status["preview"]
        } else {
            self.app()
        };
        if !app.is_null() {
            let old = if overlay == 9 {
                app["previous"]["version"].as_u64()
            } else {
                None
            };
            lines.push(format!(
                "{}  {}v{}",
                app["name"].as_str().unwrap_or_default(),
                old.map_or(String::new(), |v| format!("v{v} → ")),
                app["version"]
            ));
            lines.push(app["id"].as_str().unwrap_or_default().into());
            let signer = app["signer"].as_str().unwrap_or_default();
            lines.push(format!(
                "{} · {}…{} · {} KiB",
                if self.dev() { "DEV" } else { "Release" },
                &signer[..8],
                &signer[56..],
                app["bytes"].as_u64().unwrap_or_default().div_ceil(1024)
            ));
            let permissions = |v: &Value| {
                v["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|p| {
                        p.as_str().map(|s| {
                            match s {
                                "network.observe" => "Link",
                                "network.request" => "GET",
                                other => other.split('.').next().unwrap_or(""),
                            }
                            .to_owned()
                        })
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            if old.is_some() {
                lines.push(format!("Was: {}", permissions(&app["previous"])))
            }
            lines.push(format!("Declared: {}", permissions(app)));
        }
        if overlay == 8 {
            if let Some(name) = self.file() {
                lines.push(format!("USB · {name}"))
            }
            if !self.message.is_empty() {
                lines.push(self.message.into())
            }
        }
        lines
    }
}
impl Desktop {
    pub fn package_poll(&mut self) {
        let Some((req, value)) = self
            .packages
            .reply
            .as_ref()
            .and_then(|rx| rx.try_recv().ok())
        else {
            return;
        };
        let op = req.split_whitespace().next().unwrap_or("");
        let p = &mut self.packages;
        p.reply = None;
        p.message = match value["error"].as_str() {
            Some("STORAGE_OFFLINE") => {
                p.status = Value::Null;
                "Storage unavailable"
            }
            Some("UNTRUSTED_SIGNER" | "SIGNER_MISMATCH") => "Untrusted signer",
            Some("VERSION_CONFLICT") => "Version conflict",
            Some("NO_SPACE") => "Not enough space",
            Some("ACTIVATION_FAILED") => "Launch failed",
            Some("BUSY") => "Busy",
            Some(_) => "Invalid package",
            None => {
                p.status = value;
                if p.app().is_null() {
                    p.index = 0;
                }
                if p.file().is_none() {
                    p.media = 0;
                }
                match op {
                    "confirm" => "Installed",
                    "remove" => "Removed",
                    "revoke" => "Access revoked",
                    "clear" => "Cache cleared",
                    _ => "",
                }
            }
        };
        p.icon = p.app()["icon"]
            .as_str()
            .and_then(|path| load_icon(format!("/srv/g{}/{}", p.app()["generation"], path)));
        eprintln!(
            "V4 desktop {op} {} installed={} dev={}",
            p.message,
            !p.app().is_null(),
            p.dev()
        );
        if self.page != Page::Locked && self.overlay >= 8 {
            if op == "preview" && p.message.is_empty() {
                self.overlay = 9
            } else if op == "open" && p.message.is_empty() {
                self.overlay = 0;
                self.page = Page::Home;
                self.choose(103)
            } else {
                self.overlay = 8
            }
        }
        self.dirty = true;
        self.focus = None;
    }
    pub fn package_action(&mut self, id: usize) {
        self.dirty = true;
        self.focus = None;
        let p = &mut self.packages;
        if id == 0 {
            eprintln!("V4 panel back action=0");
            self.overlay = if self.overlay == 8 { 0 } else { 8 };
            return;
        }
        if p.loading() {
            return;
        }
        let a = p.app();
        let current = format!(
            "{} {}",
            a["id"].as_str().unwrap_or_default(),
            a["generation"]
        );
        let v = &p.status["preview"];
        match id {
            20 => {
                self.overlay = 8;
                p.send("status".into())
            }
            21 if !p.dev() => self.overlay = 11,
            21 => p.send("mode off".into()),
            27 if self.overlay == 11 => p.send("mode on".into()),
            22 => {
                if let Some(file) = p.file() {
                    p.send(format!("preview {file}"))
                }
            }
            23 => p.media = (p.media + 1) % p.status["media"].as_array().unwrap().len(),
            31 => self.overlay = 12,
            32 if self.overlay == 12 => p.send(format!("revoke {current}")),
            24 => p.send(format!("clear {current}")),
            25 if self.overlay == 9 => p.send(format!(
                "confirm {} {} {}",
                v["file"].as_str().unwrap_or_default(),
                v["hash"].as_str().unwrap_or_default(),
                p.status["seq"]
            )),
            28 => self.overlay = 10,
            26 if self.overlay == 10 => p.send(format!("remove {current}")),
            29 => {
                self.overlay = 8;
                p.send(format!("open {current}"))
            }
            30 => {
                p.index = (p.index + 1) % p.status["apps"].as_array().unwrap().len();
                p.send("status".into())
            }
            _ => {}
        }
        eprintln!("V4 panel {} action={id}", self.overlay);
    }
}

fn load_icon(path: String) -> Option<tiny_skia::Pixmap> {
    let mut decoder = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(path).ok()?));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    if reader.info().size() != (512, 512) {
        return None;
    }
    let mut bytes = vec![0; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut bytes).ok()?;
    let mut pm = tiny_skia::Pixmap::new(512, 512)?;
    for (pixel, c) in pm
        .pixels_mut()
        .iter_mut()
        .zip(bytes.chunks_exact(info.color_type.samples()))
    {
        let (r, g, b, a) = match c {
            [r, g, b] => (*r, *g, *b, 255),
            [r, g, b, a] => (*r, *g, *b, *a),
            [v, a] => (*v, *v, *v, *a),
            [v] => (*v, *v, *v, 255),
            _ => return None,
        };
        *pixel = tiny_skia::ColorU8::from_rgba(r, g, b, a).premultiply();
    }
    Some(pm)
}
