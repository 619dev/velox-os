#![forbid(unsafe_code)]

mod draft;
mod editor;
#[cfg(feature = "touch-test")]
mod exercise;
mod keyboard;
mod web;
use std::{os::unix::net::UnixStream, time::Duration};
use velox_shell::mobile::{Layout, Tap, client::velox_layout_v1::VeloxLayoutV1 as LayoutProxy};
use velox_shell::{APP_SOCKET, Result};
use wayland_client::{
    Connection, Dispatch, QueueHandle, WEnum, delegate_noop,
    protocol::{
        wl_buffer, wl_compositor, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm,
        wl_shm_pool, wl_surface,
    },
};

use fontdue::{Font, FontSettings};
use tiny_skia::Pixmap;
use velox_shell::ui::*;
use wayland_protocols::xdg::shell::client::{xdg_surface, xdg_toplevel, xdg_wm_base};
#[derive(Default)]
struct Counter {
    web: Option<web::Web>,
    web_font: u32,
    media_pixels: Vec<u8>,
    device_active: bool,
    prompt: Option<(String, String)>,
    decision: (u64, usize),
    installed: bool,
    page_click: (u32, i32, i32),
    web_focus: bool,
    clip: String,
    ack_due: Option<std::time::Instant>,
    #[cfg(feature = "web-test")]
    fault: u32,
    slot: Option<u32>,
    dark: bool,
    editor: editor::Editor,
    layout: Layout,
    channel: Option<LayoutProxy>,
    tap: Tap,
    surface: Option<wl_surface::WlSurface>,
    shm: Option<wl_shm::WlShm>,
    wm: Option<xdg_wm_base::XdgWmBase>,
    count: u32,
    focus: usize,
    pressed: Option<usize>,
    pos: (i32, i32),
    dirty: bool,
    closed: bool,
    configured: bool,
}
impl Counter {
    #[cfg(any(feature = "touch-test", feature = "mobile-probe"))]
    fn private_input(&self) -> bool {
        self.editor.open
    }
    fn feedback(&mut self, _id: Option<usize>) {}
    fn navigate(&mut self, action: u32, serial: u32) {
        if action == 35 {
            self.ack_due = None;
            return;
        }
        if self.web.is_some() && (32..=34).contains(&action) {
            self.web_font = 16 + (action - 32) * 2;
            self.dirty = true;
            return;
        }
        if action == 30 || action == 31 {
            self.dark = action == 31;
            self.dirty = true;
            return;
        }
        if action == 0 && matches!(self.slot, Some(0 | 3)) && !self.editor.shown {
            if let Some(c) = &self.channel {
                c.back_result(serial);
            }
            return;
        }
        if action == 0 && self.editor.open {
            self.editor.back();
            self.dirty = true;
            if let Some(c) = &self.channel {
                c.handled(serial);
            }
            return;
        }
        if action == 0 {
            if let Some(channel) = &self.channel {
                channel.back_result(serial);
            }
        }
    }
    fn hit(&self) -> Option<usize> {
        self.hit_at(self.pos)
    }
    fn hit_at(&self, (px, py): (i32, i32)) -> Option<usize> {
        if self.prompt.is_some() {
            let (w, h) = self.layout.size();
            let y = py - h + 460;
            return ((32..w - 32).contains(&px) && (0..360).contains(&y) && y % 120 < 104)
                .then_some(8000 + (y.max(0) / 120) as usize);
        }
        if self.device_active
            && (88..186).contains(&py)
            && (32..self.layout.size().0 - 32).contains(&px)
        {
            return Some(8003);
        }
        if self.installed && py >= 196 && py < self.layout.size().1 - 206 && !self.editor.shown {
            return Some(10000 + ((py - 196) / 2 * 4096 + px / 2) as usize);
        }
        if self.editor.open {
            return self
                .editor
                .hit(self.layout, (px, py))
                .or_else(|| self.web.as_ref().map(|_| 400));
        }
        if self.slot == Some(2) {
            return Some(400);
        }
        if self.slot.is_none() && (484..688).contains(&px) && (88..186).contains(&py) {
            return Some(2);
        }
        let (cx, top) = self.layout.counter();
        let (x, y) = (px - cx + 360, py - top + 1000);
        if !(64..656).contains(&x) {
            return None;
        }
        match y {
            1000..=1111 => Some(0),
            1144..=1255 => Some(1),
            _ => None,
        }
    }
    fn activate(&mut self, n: usize) {
        if self.prompt.is_some() {
            if (8000..8003).contains(&n) {
                self.decision = (self.decision.0.wrapping_add(1), n - 8000);
                self.dirty = true;
            }
            return;
        }
        if self.device_active && n == 8003 {
            self.decision = (self.decision.0.wrapping_add(1), 3);
            self.dirty = true;
            return;
        }
        if self.installed && n >= 10000 {
            self.page_click = (
                self.page_click.0.wrapping_add(1),
                (n - 10000) as i32 % 4096,
                (n - 10000) as i32 / 4096,
            );
            self.dirty = true;
            return;
        }
        if self.web.is_some() && matches!(n, 400..=402) {
            self.count = match n {
                401 => (self.count + 1).min(32),
                402 => self.count.saturating_sub(1),
                _ => {
                    self.edit(editor::OPEN);
                    0
                }
            };
            self.dirty = true;
            return;
        }
        if self.editor.open {
            self.edit(n as u32);
            return;
        }
        if self.slot == Some(2) {
            self.count = match n {
                401 => (self.count + 4).min(90),
                402 => self.count.saturating_sub(4),
                _ => self.count,
            };
            self.dirty = true;
            eprintln!("M6 list offset={}", self.count);
            return;
        }
        if n == 2 && self.slot.is_some() {
            return;
        }
        if n == 2 {
            self.editor.start(self.layout);
            self.dirty = true;
            return;
        }
        if n == 0 {
            self.count = self.count.saturating_add(1);
        } else {
            self.closed = true;
        }
        self.focus = n;
        self.dirty = true;
    }
}
impl Dispatch<wl_buffer::WlBuffer, ()> for Counter {
    fn event(
        _: &mut Self,
        buf: &wl_buffer::WlBuffer,
        _: wl_buffer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        buf.destroy();
    }
}
impl Dispatch<wl_registry::WlRegistry, ()> for Counter {
    fn event(
        s: &mut Self,
        r: &wl_registry::WlRegistry,
        e: wl_registry::Event,
        _: &(),
        _: &Connection,
        q: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = e
        {
            match interface.as_str() {
                "zwp_text_input_manager_v3" => s.editor.manager = Some(r.bind(name, 1, q, ())),
                "zwp_input_method_manager_v2" => panic!("IME manager exposed to app"),
                "velox_layout_v1" => s.channel = Some(r.bind(name, 1, q, ())),
                "wl_compositor" => {
                    s.surface = Some(
                        r.bind::<wl_compositor::WlCompositor, _, _>(name, 3, q, ())
                            .create_surface(q, ()),
                    )
                }
                "xdg_wm_base" => s.wm = Some(r.bind(name, 1, q, ())),
                "wl_shm" => s.shm = Some(r.bind(name, 1, q, ())),
                "wl_seat" => {
                    s.editor.seat = Some(r.bind::<wl_seat::WlSeat, _, _>(name, 7, q, ()));
                }
                _ => {}
            }
        }
    }
}
delegate_noop!(Counter: ignore wl_surface::WlSurface);
delegate_noop!(Counter: ignore wl_compositor::WlCompositor);
delegate_noop!(Counter: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Counter: ignore wl_shm::WlShm);
impl Dispatch<wl_seat::WlSeat, ()> for Counter {
    fn event(
        _: &mut Self,
        seat: &wl_seat::WlSeat,
        e: wl_seat::Event,
        _: &(),
        _: &Connection,
        q: &QueueHandle<Self>,
    ) {
        if let wl_seat::Event::Capabilities {
            capabilities: WEnum::Value(c),
        } = e
        {
            if c.contains(wl_seat::Capability::Keyboard) {
                seat.get_keyboard(q, ());
            }
            if c.contains(wl_seat::Capability::Touch) {
                seat.get_touch(q, ());
            }
            if c.contains(wl_seat::Capability::Pointer) {
                seat.get_pointer(q, ());
            }
        }
    }
}
impl Dispatch<wl_pointer::WlPointer, ()> for Counter {
    fn event(
        s: &mut Self,
        _: &wl_pointer::WlPointer,
        e: wl_pointer::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use wl_pointer::{ButtonState, Event::*};
        match e {
            Enter {
                surface_x,
                surface_y,
                ..
            }
            | Motion {
                surface_x,
                surface_y,
                ..
            } => s.pos = ((surface_x * 2.) as i32, (surface_y * 2.) as i32),
            Button {
                button: 272,
                state: WEnum::Value(ButtonState::Pressed),
                ..
            } => {
                s.pressed = s.hit();
                s.dirty = true;
            }
            Button {
                button: 272,
                state: WEnum::Value(ButtonState::Released),
                ..
            } => {
                s.dirty = true;
                if let Some(n) = s.pressed.take() {
                    if Some(n) == s.hit() {
                        s.activate(n);
                    }
                }
            }
            Leave { .. } => s.pressed = None,
            _ => {}
        }
    }
}
impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Counter {
    fn event(
        _: &mut Self,
        wm: &xdg_wm_base::XdgWmBase,
        e: xdg_wm_base::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = e {
            wm.pong(serial);
        }
    }
}
impl Dispatch<xdg_surface::XdgSurface, ()> for Counter {
    fn event(
        s: &mut Self,
        x: &xdg_surface::XdgSurface,
        e: xdg_surface::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = e {
            x.ack_configure(serial);
            s.configured = true;
            s.dirty = true;
            eprintln!("M4 ack serial={serial}");
        }
    }
}
impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Counter {
    fn event(
        s: &mut Self,
        _: &xdg_toplevel::XdgToplevel,
        e: xdg_toplevel::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match e {
            xdg_toplevel::Event::Close => s.closed = true,
            xdg_toplevel::Event::Configure { width, height, .. }
                if (width, height) != (s.layout.width, s.layout.height) =>
            {
                s.closed = true
            }
            _ => {}
        }
    }
}
impl Dispatch<wl_keyboard::WlKeyboard, ()> for Counter {
    fn event(
        s: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        e: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match &e {
            wl_keyboard::Event::Enter { .. } => s.web_focus = true,
            wl_keyboard::Event::Leave { .. } => s.web_focus = false,
            _ => {}
        }
        if let wl_keyboard::Event::Key {
            key,
            state: WEnum::Value(wl_keyboard::KeyState::Pressed),
            ..
        } = e
        {
            #[cfg(feature = "touch-test")]
            if std::fs::read_to_string("/proc/cmdline")
                .unwrap_or_default()
                .split_whitespace()
                .any(|v| v.starts_with("velox.fault="))
            {
                eprintln!("M5 app input pid={}", std::process::id());
                if key == 67 {
                    eprintln!("M5 freeze UI");
                    std::thread::sleep(Duration::from_secs(60));
                }
            }
            #[cfg(feature = "touch-test")]
            if s.slot == Some(1) && key == 70 {
                eprintln!("M6 stalled");
                std::thread::sleep(Duration::from_secs(7));
                return;
            }
            if s.prompt.is_some() {
                return;
            }
            if s.slot == Some(2) && matches!(key, 103 | 108) {
                s.activate(if key == 103 { 402 } else { 401 });
                return;
            }
            #[cfg(feature = "web-test")]
            if s.web.is_some() && matches!(key, 70 | 110 | 111) {
                if key == 70 {
                    eprintln!("W1 inject host");
                    std::process::exit(70);
                }
                s.fault = key;
                return;
            }
            if s.web.is_some() && matches!(key, 15 | 107 | 104 | 109) {
                match key {
                    104 => s.edit(321),
                    109 => s.edit(322),
                    107 => s.closed = true,
                    _ => {}
                }
                return;
            }
            if s.editor.open {
                s.hardware(key);
                return;
            }
            match key {
                32 => s.activate(2),
                #[cfg(feature = "touch-test")]
                67 => {
                    eprintln!("M1 delayed client");
                    std::thread::sleep(Duration::from_millis(3200));
                }
                28 | 57 => s.activate(s.focus),
                1 => s.closed = true,
                15 | 103 | 108 => {
                    s.focus = 1 - s.focus;
                    s.dirty = true;
                }
                _ => {}
            }
        }
    }
}

impl Counter {
    fn draw(&self, font: &Font, dark: bool) -> Vec<u8> {
        if self.prompt.is_some() {
            return self.permission_view(font, dark);
        }
        if self.editor.open {
            let p = self.editor.draw(self.layout, font, dark);
            return if self.web.is_some() {
                let mut pixels = self.web_draw(p);
                if self.device_active {
                    let w = self.layout.size().0;
                    let mut bar = Pixmap::new(w as u32, 98).unwrap();
                    bar.fill(color(if dark { 0x101418 } else { 0xf5f7fa }));
                    panel(&mut bar, 32., 0., (w - 64) as f32, 98., 26., 0x005bb8);
                    let access_label = "Access active   ·   Stop all".to_string();
                    #[cfg(feature = "web-test")]
                    let access_label = std::fs::read_to_string("/run/m6/label")
                        .map(|label| format!("OnePlus 12 · {label} · Stop"))
                        .unwrap_or(access_label);
                    text(
                        &mut bar,
                        font,
                        if std::path::Path::new("/etc/velox-media").exists() {
                            &access_label
                        } else if std::path::Path::new("/etc/velox-test.jpg").exists() {
                            "Diagnostic  /  Battery + motion   ·   Stop"
                        } else {
                            "Battery + motion   ·   Stop"
                        },
                        w / 2,
                        60,
                        26.,
                        0xffffff,
                    );
                    let mut bytes = bar.take();
                    for px in bytes.chunks_exact_mut(4) {
                        px.swap(0, 2)
                    }
                    pixels[88 * w as usize * 4..186 * w as usize * 4].copy_from_slice(&bytes);
                }
                pixels
            } else {
                p
            };
        }
        let (bg, fg, muted, accent, on, surface) = if dark {
            (0x101418, 0xf2f5f8, 0xb6c2cf, 0x8fc5ff, 0x092644, 0x1b222a)
        } else {
            (0xf5f7fa, 0x15202b, 0x475569, 0x005bb8, 0xffffff, 0xffffff)
        };
        let (w, h) = self.layout.size();
        let (cx, top) = self.layout.counter();
        let (cy, r) = if self.layout.wide() {
            (360, 188.)
        } else {
            (564, 244.)
        };
        let mut p = Pixmap::new(w as u32, h as u32).unwrap();
        p.fill(color(bg));
        if self.slot == Some(2) {
            text(&mut p, font, "Reading list", w / 2, 152, 42., fg);
            for i in 0..((h - 300) / 110) {
                let y = 194 + i * 110;
                panel(&mut p, 36., y as f32, (w - 72) as f32, 98., 24., surface);
                let n = self.count + i as u32;
                text(
                    &mut p,
                    font,
                    &format!(
                        "{:02}    {}",
                        n + 1,
                        ["Orbit", "Glacier", "Dunes", "Aurora", "Lagoon", "Forest"][n as usize % 6]
                    ),
                    w / 2,
                    y + 60,
                    34.,
                    accent,
                );
            }
            text(&mut p, font, "Swipe to scroll", w / 2, h - 108, 28., muted);
            let mut bytes = p.take();
            for px in bytes.chunks_exact_mut(4) {
                px.swap(0, 2)
            }
            return bytes;
        }
        text(
            &mut p,
            font,
            "Counter",
            360,
            if self.layout.wide() { 134 } else { 158 },
            48.,
            fg,
        );
        circle(&mut p, 360., cy as f32, r, surface);
        for i in 0..10 {
            let angle = std::f32::consts::TAU * i as f32 / 10.;
            circle(
                &mut p,
                360. + angle.sin() * (r - 28.),
                cy as f32 - angle.cos() * (r - 28.),
                10.,
                if i < self.count % 10 { accent } else { muted },
            );
        }
        let size = match self.count {
            0..=999 if self.layout.wide() => 124.,
            0..=999 => 156.,
            1000..=99999 if self.layout.wide() => 78.,
            1000..=99999 => 94.,
            _ => 40.,
        };
        text(
            &mut p,
            font,
            &self.count.to_string(),
            360,
            cy + (size * 0.36) as i32,
            size,
            fg,
        );
        text(
            &mut p,
            font,
            "Current count",
            360,
            if self.layout.wide() { 614 } else { 902 },
            32.,
            muted,
        );
        for (i, label) in ["+  Add one", "Close"].iter().enumerate() {
            let y = top as f32 + i as f32 * 144.;
            if i == self.focus {
                panel(&mut p, (cx - 304) as f32, y - 8., 608., 128., 32., accent);
                panel(&mut p, (cx - 300) as f32, y - 4., 600., 120., 28., bg);
            }
            let down = self.pressed == Some(i);
            panel(
                &mut p,
                (cx - 296) as f32,
                y,
                592.,
                112.,
                24.,
                if down {
                    fg
                } else if i == 0 {
                    accent
                } else {
                    surface
                },
            );
            text(
                &mut p,
                font,
                label,
                cx,
                y as i32 + 68,
                32.,
                if down {
                    bg
                } else if i == 0 {
                    on
                } else {
                    accent
                },
            );
        }
        panel(
            &mut p,
            (w / 2 - 76) as f32,
            (h - 50) as f32,
            152.,
            9.,
            4.,
            fg,
        );
        if self.slot.is_none() {
            panel(&mut p, 484., 88., 204., 98., 26., accent);
            text(&mut p, font, "Draft", 586, 150, 32., on);
        }
        let mut bytes = p.take();
        for px in bytes.chunks_exact_mut(4) {
            px.swap(0, 2)
        }
        bytes
    }
}

const UI_TIMEOUT: Duration = Duration::from_secs(4);
fn stalled(age: Duration) -> bool {
    age >= UI_TIMEOUT
}

fn heartbeat(
    theme: std::sync::mpsc::Sender<bool>,
    progress: std::sync::Arc<std::sync::Mutex<std::time::Instant>>,
) -> Result<()> {
    use std::io::{Write, stdin, stdout};
    if std::env::var_os("VELOX_SLOT").is_some() {
        use std::io::BufRead;
        let mut input = stdin().lock().lines();
        theme.send(input.next().ok_or("no theme")?? == "dark")?;
        let base = std::time::Instant::now();
        for msg in input {
            if msg? != "ping" {
                break;
            }
            let tick = progress
                .lock()
                .unwrap()
                .saturating_duration_since(base)
                .as_nanos() as u64;
            stdout().write_all(&tick.to_le_bytes())?;
            stdout().flush()?;
        }
        return Ok(());
    }
    let notify = std::os::unix::net::UnixDatagram::unbound()?;
    notify.connect(std::env::var_os("NOTIFY_SOCKET").ok_or("no watchdog")?)?;
    let mut input = stdin().lock();
    let mut output = stdout().lock();
    let mut initialized = false;
    while let Ok(msg) = velox_session::line(&mut input) {
        if msg == "ping" {
            if stalled(progress.lock().unwrap().elapsed()) {
                eprintln!("M5 ui stalled pid={}", std::process::id());
                std::process::exit(70);
            }
            writeln!(output, "pong {}", std::process::id())?;
            output.flush()?;
            notify.send(b"WATCHDOG=1")?;
        } else if !initialized && matches!(msg.as_str(), "light" | "dark") {
            theme.send(msg == "dark")?;
            initialized = true;
        } else {
            break;
        }
    }
    Ok(())
}
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--trial") {
        return web::trial(std::env::args_os().nth(2).ok_or("trial path")?.into());
    }
    #[cfg(feature = "web-test")]
    if std::env::args().nth(1).as_deref() == Some("--audit") {
        return web::audit();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let tick = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
    let progress = tick.clone();
    let lease = std::thread::spawn(move || {
        if let Err(err) = heartbeat(tx, progress) {
            eprintln!("counter session ended: {err}");
        }
    });
    let dark = rx.recv_timeout(velox_session::WAIT)?;
    let connection = Connection::from_socket(UnixStream::connect(APP_SOCKET)?)?;
    let mut queue = connection.new_event_queue();
    let q = queue.handle();
    let slot = if velox_session::multi() {
        Some(std::env::var("VELOX_SLOT")?.parse::<u32>()?)
    } else {
        None
    };
    let mut app = Counter {
        slot,
        dark,
        ..Default::default()
    };
    connection.display().get_registry(&q, ());
    queue.roundtrip(&mut app)?;
    if slot == Some(3) {
        app.installed = std::path::Path::new("/etc/velox-vapp").exists();
        app.web = Some(web::Web::start());
        app.editor.web = true;
        app.editor.installed = app.installed;
        app.editor.developer = app.installed && std::path::Path::new("/run/vapp/dev").is_file();
    }
    if slot.is_none() || matches!(slot, Some(0 | 3)) {
        let e = &mut app.editor;
        e.text = Some(
            e.manager
                .as_ref()
                .ok_or("missing text manager")?
                .get_text_input(e.seat.as_ref().ok_or("missing seat")?, &q, ()),
        );
        eprintln!("Draft application manager isolated");
        if slot != Some(3) {
            match draft::Draft::read(std::path::Path::new(draft::ROOT)) {
                Ok(saved) => {
                    eprintln!(
                        "Draft recovered rev={} selected={}",
                        saved.revision,
                        !saved.fields[saved.current].range().is_empty()
                    );
                    e.draft = saved;
                    e.status = "Restored";
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => e.status = "Read failed",
            }
        }
        if matches!(slot, Some(0 | 3)) {
            e.start(app.layout);
            if app.installed {
                e.hide();
            }
        }
    }
    let surface = app.surface.as_ref().ok_or("no surface")?.clone();
    let x = app
        .wm
        .as_ref()
        .ok_or("no wm")?
        .get_xdg_surface(&surface, &q, ());
    let top = x.get_toplevel(&q, ());
    let name = match slot {
        Some(0) => "Draft",
        Some(2) => "List",
        Some(3) => "Web",
        _ => "Counter",
    };
    top.set_app_id(format!("org.velox.{name}"));
    top.set_title(name.into());
    surface.commit();
    let font = Font::from_bytes(
        std::fs::read("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")?,
        FontSettings::default(),
    )?;
    while !lease.is_finished() {
        if app.web.is_none() || app.web_poll()? {
            *tick.lock().unwrap() = std::time::Instant::now();
        }
        if let Some(guard) = queue.prepare_read() {
            if let Err(err) = guard.read() {
                if !matches!(&err,wayland_client::backend::WaylandError::Io(e) if e.kind()==std::io::ErrorKind::WouldBlock)
                {
                    return Err(err.into());
                }
            }
        }
        queue.dispatch_pending(&mut app)?;
        if app.closed || matches!(slot, Some(0 | 3)) && !app.editor.open {
            break;
        }
        #[cfg(feature = "touch-test")]
        if app.editor.test.running() {
            app.dirty = false;
        }
        if app.configured && app.dirty {
            app.channel
                .as_ref()
                .ok_or("no layout")?
                .ack(app.layout.revision);
            velox_shell::client::submit(
                &app.shm,
                &app.surface,
                &q,
                app.layout,
                &app.draw(&font, app.dark),
            )?;
            if app.web.is_some() && app.editor.focused() {
                app.ack_due.get_or_insert_with(std::time::Instant::now);
            }
            app.dirty = false;
            #[cfg(feature = "touch-test")]
            if app.editor.open {
                eprintln!(
                    "Draft frame turn={} field={} shown={} composing={} secure={}",
                    app.layout.turn,
                    app.editor.draft.current,
                    app.editor.shown,
                    !app.editor.pre.is_empty(),
                    app.editor.password
                );
            }
            eprintln!("M4 count={} pid={}", app.count, std::process::id());
        }
        queue.flush()?;
        std::thread::sleep(Duration::from_millis(16));
    }
    if let Some(web) = app.web.take() {
        web.shutdown()?;
    }
    top.destroy();
    x.destroy();
    surface.destroy();
    queue.flush()?;
    eprintln!("M4 closed pid={}", std::process::id());
    Ok(())
}
velox_shell::mobile_client!(Counter, activate);
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ui_deadline() {
        assert!(!stalled(UI_TIMEOUT - Duration::from_millis(1)));
        assert!(stalled(UI_TIMEOUT));
    }
    #[test]
    fn actions_are_separated() {
        let mut s = Counter::default();
        for (y, hit) in [
            (999, None),
            (1000, Some(0)),
            (1112, None),
            (1144, Some(1)),
            (1256, None),
        ] {
            s.pos = (360, y);
            assert_eq!(s.hit(), hit);
        }
    }
    #[test]
    fn each_launch_starts_at_zero() {
        let mut s = Counter::default();
        s.activate(0);
        s.activate(1);
        assert!(s.closed);
        assert_eq!(s.count, 1);
        assert_eq!(Counter::default().count, 0);
    }
}
