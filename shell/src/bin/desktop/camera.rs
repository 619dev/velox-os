//! Trusted modal. Only the native helper sees the private resource bus.
use super::*;
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
};
pub struct Camera {
    child: Child,
    send: mpsc::SyncSender<u8>,
    receive: mpsc::Receiver<(u8, Vec<u8>)>,
    pub angle: u8,
    pub pixels: Vec<u8>,
    pub source: &'static str,
    pub review: bool,
    busy: bool,
    next: Instant,
    queued: Option<u8>,
    started: Instant,
    count: u64,
    armed: Instant,
}
impl Drop for Camera {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Camera {
    fn start() -> std::io::Result<Self> {
        let mut child = Command::new("/usr/bin/velox-normal")
            .args(["resource", "camera", "view"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let (send, rx) = mpsc::sync_channel::<u8>(1);
        let (tx, receive) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            for cmd in rx {
                if input.write_all(&[cmd]).is_err() {
                    break;
                }
                let mut frame = vec![0; if matches!(cmd, 4 | 5) { 230404 } else { 1 }];
                if output.read_exact(&mut frame).is_err() || tx.send((cmd, frame)).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            send,
            receive,
            angle: 0,
            pixels: Vec::new(),
            source: "V4L2",
            review: false,
            busy: false,
            next: Instant::now(),
            queued: Some(0),
            started: Instant::now(),
            count: 0,
            armed: Instant::now() + Duration::from_millis(250),
        })
    }
}
impl Desktop {
    pub fn leave_camera(&mut self) {
        if self.overlay == 12 || self.overlay == 13 {
            self.camera = None;
            self.overlay = 0;
            self.focus = self.saved_focus.take();
            self.pressed = None;
            self.tap = Tap::default();
            self.dirty = true;
            eprintln!("M54 UI closed");
        }
    }
    pub fn camera_action(&mut self, id: usize) {
        if self.overlay == 0 && id == 42 {
            self.saved_focus = self.focus.take();
            self.overlay = 12;
            self.dirty = true;
            eprintln!("M54 UI permission");
            return;
        }
        if id == 0 {
            self.leave_camera();
            return;
        }
        if self.overlay == 12 && id == 43 {
            if let Ok(cam) = Camera::start() {
                self.camera = Some(cam);
                self.overlay = 13;
                self.dirty = true;
                self.focus = None;
                eprintln!("M54 UI active")
            } else {
                self.leave_camera();
                self.notice = "Camera unavailable"
            }
            return;
        }
        if let Some(c) = &mut self.camera {
            if c.queued.is_some() {
                return;
            }
            c.queued = match id {
                44 if !c.review && !c.pixels.is_empty() => Some(5),
                45 if c.review => Some(c.angle),
                46 if c.review => Some(6),
                47 if !c.review => Some((c.angle + 1) % 4),
                _ => None,
            };
        }
    }
    pub fn camera_poll(&mut self) {
        let Some(c) = &mut self.camera else { return };
        match c.receive.try_recv() {
            Ok((cmd, pixels)) => {
                c.busy = false;
                match cmd {
                    0..=3 => {
                        c.angle = cmd;
                        c.review = false;
                        c.pixels.clear();
                        c.source = if pixels[0] == 1 { "Vivid" } else { "V4L2" };
                        self.focus = None;
                        self.dirty = true
                    }
                    4 | 5 => {
                        if c.pixels.is_empty() {
                            eprintln!("M54 UI live {} {}", c.source, c.angle)
                        }
                        c.pixels = pixels;
                        c.review = cmd == 5;
                        self.dirty = true;
                        c.count += 1;
                        if c.count % 30 == 0 {
                            eprintln!("M54 UI frames {}", c.count)
                        }
                        if c.review {
                            self.focus = None;
                            eprintln!("M54 UI review")
                        }
                    }
                    6 => {
                        self.leave_camera();
                        self.notice = "Photo saved";
                        eprintln!("M54 UI saved");
                        return;
                    }
                    _ => unreachable!(),
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.leave_camera();
                self.notice = "Camera unavailable";
                return;
            }
            _ => (),
        }
        if c.review && c.started.elapsed() > Duration::from_secs(60) {
            self.leave_camera();
            return;
        }
        if Instant::now() < c.armed {
            return;
        }
        if c.busy && c.started.elapsed() > Duration::from_secs(3) {
            self.leave_camera();
            self.notice = "Camera timeout";
            return;
        }
        if !c.busy && (c.queued.is_some() || (!c.review && Instant::now() >= c.next)) {
            let cmd = c.queued.take().unwrap_or(4);
            if c.send.try_send(cmd).is_err() {
                self.leave_camera();
                return;
            }
            c.started = Instant::now();
            c.busy = true;
            c.next = c.started + Duration::from_millis(if cmd == 4 { 60 } else { 0 });
        }
    }
    pub fn camera_items(&self) -> Vec<shell::Item> {
        let (w, h) = self.layout.size();
        let buttons = &match &self.camera {
            None => vec![(0, "Deny"), (43, "Allow once")],
            Some(c) if c.review => vec![(0, "Cancel"), (45, "Retake"), (46, "Save")],
            _ => vec![(0, "Cancel"), (44, "Shutter"), (47, "Rotate")],
        };
        let width = (w - 48) / buttons.len() as i32;
        buttons
            .iter()
            .enumerate()
            .map(|(i, &(id, label))| shell::Item {
                id,
                label,
                x: 32 + i as i32 * width,
                y: h - 208,
                w: width - 16,
                h: 112,
            })
            .collect()
    }
}
