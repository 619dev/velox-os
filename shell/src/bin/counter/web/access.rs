//! Native-only surface. The renderer never receives panel taps or the choice RPC.
use super::*;
pub(super) fn media() -> bool {
    std::path::Path::new("/etc/velox-media").exists()
}
pub(super) fn frame(epoch: u64, sid: &str) -> Result<Vec<u8>> {
    let mut socket = UnixStream::connect("/run/vapp/data")?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    if rustix::net::sockopt::socket_peercred(&socket)?.uid.as_raw() != 0 {
        return Err("data uid".into());
    }
    writeln!(
        socket,
        "{}",
        json!({"epoch":epoch,"sid":sid,"op":"native.frame","params":{}})
    )?;
    let mut pixels = vec![0; 230400];
    socket.read_exact(&mut pixels)?;
    Ok(pixels)
}
pub(super) const OPS: [&str; 26] = [
    "audio.play",
    "audio.pause",
    "audio.resume",
    "audio.status",
    "audio.stop",
    "network.observe",
    "network.snapshot",
    "network.unwatch",
    "network.get",
    "network.poll",
    "network.read",
    "network.cancel",
    "device.request",
    "device.release",
    "battery.snapshot",
    "sensors.subscribe",
    "sensors.drain",
    "sensors.cancel",
    "storage.get",
    "storage.list",
    "storage.commit",
    "storage.status",
    "files.pick",
    "files.read",
    "files.release",
    "camera.capture",
];
pub(super) fn rpc(epoch: u64, sid: &str, op: &str, params: &Value, activation: bool) -> Value {
    fn send(msg: Value) -> Result<Value> {
        let mut socket = UnixStream::connect("/run/vapp/data")?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        if rustix::net::sockopt::socket_peercred(&socket)?.uid.as_raw() != 0 {
            return Err("data uid".into());
        }
        writeln!(socket, "{msg}")?;
        let mut line = String::new();
        BufReader::new(socket.take(5 << 20)).read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    }
    send(json!({"epoch":epoch,"sid":sid,"op":op,"params":params,"activation":activation}))
        .unwrap_or(json!({"error":"DISCONNECTED"}))
}
impl Counter {
    pub(crate) fn permission_view(&self, font: &Font, dark: bool) -> Vec<u8> {
        let (w, h) = self.layout.size();
        let mut p = Pixmap::new(w as u32, h as u32).unwrap();
        let (bg, fg, paper, accent) = if dark {
            (0x101418, 0xf2f5f8, 0x1b222a, 0x8fc5ff)
        } else {
            (0xe6f1fa, 0x15202b, 0xffffff, 0x005bb8)
        };
        p.fill(color(bg));
        let (id, kind) = self.prompt.as_ref().unwrap();
        let live = kind.starts_with("camera.live ");
        let review = kind.starts_with("camera.review ");
        let scale = (self.web_font.max(16) as f32 / 16.).clamp(1., 2.);
        if live || review {
            let source = kind.split_whitespace().nth(1).unwrap_or("V4L2");
            let lines = if live {
                "Camera in use"
            } else {
                "Review photo"
            };
            if live {
                velox_shell::ui::circle(&mut p, 68., 100., 13., 0x008860)
            }
            text(
                &mut p,
                font,
                &format!("{lines} · {source}"),
                w / 2,
                112,
                26. * scale.min(1.6),
                fg,
            );
            if self.media_pixels.len() == 230400 {
                let height = (h - 610).min(480);
                let width = height * 4 / 3;
                for y in 0..height {
                    for x in 0..width {
                        let j = 3 * ((y * 240 / height) * 320 + x * 320 / width) as usize;
                        let i = 4 * ((y + 130) * w + (w - width) / 2 + x) as usize;
                        p.data_mut()[i..i + 3].copy_from_slice(&self.media_pixels[j..j + 3]);
                    }
                }
            }
        } else if media()
            && (kind.starts_with("network.") || kind == "audio.play" || kind == "camera.capture")
        {
            let question = if kind == "audio.play" {
                "Play audio at 25%?"
            } else if kind == "network.observe" {
                "Read network state?"
            } else if kind == "camera.capture" {
                "Open the camera?"
            } else {
                "Read from this site?"
            };
            let scope = kind
                .strip_prefix("network.get ")
                .unwrap_or(match kind.as_str() {
                    "audio.play" => "Local output · foreground",
                    "camera.capture" => "Review before sharing",
                    _ => "Guest · no addresses",
                });
            #[cfg(feature = "web-test")]
            let scope = if std::fs::read_to_string("/run/m6/mode")
                .is_ok_and(|m| m.split_whitespace().next() == Some(kind.as_str()))
            {
                match kind.as_str() {
                    "network.observe" => "OnePlus 12 · link only",
                    "camera.capture" => "OnePlus 12 · single photo",
                    "audio.play" => "OnePlus 12 · 10 short tones",
                    _ => scope,
                }
            } else {
                scope
            };
            #[cfg(feature = "web-test")]
            let question = if kind == "audio.play" && scope.starts_with("OnePlus") {
                "Play at low volume?"
            } else {
                question
            };
            let ys = device_lines(h);
            for (i, line) in ["Velox permissions", id, question, scope]
                .iter()
                .enumerate()
            {
                let size = (if i == 2 { 32. } else { 25. }) * scale;
                text(
                    &mut p,
                    font,
                    line,
                    w / 2,
                    ys[i].max(96 + (i as i32) * 45),
                    size.min((w - 72) as f32 / line.chars().count().max(1) as f32)
                        .min(if h < 1008 { 34. } else { 44. }),
                    if i == 0 { accent } else { fg },
                )
            }
        } else if kind.starts_with("device.request") {
            let cx = w / 2;
            // Reserve the top system inset and end above the first action at h - 460.
            let [title, owner, question, scope] = device_lines(h);
            text(
                &mut p,
                font,
                if kind.ends_with(".test") {
                    "Velox   /   Diagnostic data"
                } else {
                    "Velox   /   Device access"
                },
                cx,
                title,
                28.,
                accent,
            );
            text(
                &mut p,
                font,
                &id.chars().take(36).collect::<String>(),
                cx,
                owner,
                28.,
                fg,
            );
            text(
                &mut p,
                font,
                "Read battery and motion?",
                cx,
                question,
                36.,
                fg,
            );
            text(
                &mut p,
                font,
                "Only while this app is in front",
                cx,
                scope,
                26.,
                fg,
            );
        } else {
            text(
                &mut p,
                font,
                "Velox  /  Permissions",
                w / 2,
                140,
                34.,
                accent,
            );
            text(&mut p, font, id, w / 2, 206, 26., fg);
            text(
                &mut p,
                font,
                if kind == "files.pick" {
                    "Share Sample.jpg with this app?"
                } else {
                    "Capture a test photo for this app?"
                },
                w / 2,
                270,
                30.,
                fg,
            );
        }
        let labels = if review {
            ["Share photo", "Retake", "Cancel"]
        } else if live {
            ["Shutter", "Stop camera", "Cancel"]
        } else {
            ["Allow once", "Deny", "Cancel"]
        };
        for (i, label) in labels.iter().enumerate() {
            let y = h - 460 + i as i32 * 120;
            panel(&mut p, 32., y as f32, (w - 64) as f32, 104., 28., paper);
            text(
                &mut p,
                font,
                label,
                w / 2,
                y + 63,
                (32. * scale).min(44.),
                if i == 0 { accent } else { fg },
            );
        }
        let mut buf = p.take();
        for px in buf.chunks_exact_mut(4) {
            px.swap(0, 2)
        }
        buf
    }
}

fn device_lines(height: i32) -> [i32; 4] {
    if height < 1008 {
        [114, 152, 198, 238]
    } else {
        [34, 88, 150, 196].map(|offset| height / 3 + offset)
    }
}
#[test]
fn device_copy_clears_safe_area_and_actions() {
    for height in [720, 900, 1280, 1440] {
        let lines = device_lines(height);
        assert!(lines[0] - 28 >= 80);
        assert!(lines.windows(2).all(|p| p[1] - p[0] >= 38));
        assert!(lines[3] + 12 < height - 460);
    }
}
