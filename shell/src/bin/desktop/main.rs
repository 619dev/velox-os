#![forbid(unsafe_code)]
mod paint;
use std::{
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
use velox_shell::mobile::{Layout, Tap, client::velox_layout_v1::VeloxLayoutV1 as LayoutProxy};
use velox_shell::{Result, SOCKET};
use wayland_client::{
    Connection, Dispatch, QueueHandle, WEnum, delegate_noop,
    protocol::{
        wl_buffer, wl_compositor, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm,
        wl_shm_pool, wl_surface,
    },
};

#[derive(Default, Clone, Copy, PartialEq, Debug)]
enum Page {
    #[default]
    Locked,
    Home,
    System,
}
#[derive(Default)]
struct Desktop {
    layout: Layout,
    channel: Option<LayoutProxy>,
    tap: Tap,
    surface: Option<wl_surface::WlSurface>,
    shm: Option<wl_shm::WlShm>,
    page: Page,
    overlay: u32,
    focus: Option<usize>,
    pressed: Option<usize>,
    pos: (i32, i32),
    night: bool,
    probe: bool,
    m4: bool,
    notice: &'static str,
    dirty: bool,
}

impl Desktop {
    fn navigate(&mut self, action: u32, _serial: u32) {
        if self.page == Page::Locked {
            return;
        }
        match action {
            0 if self.overlay != 0 => self.overlay = 0,
            0 | 1 => {
                self.overlay = 0;
                self.page = Page::Home;
            }
            2..=4 => self.overlay = action,
            _ => return,
        }
        self.focus = None;
        self.pressed = None;
        self.tap = Tap::default();
        self.dirty = true;
        eprintln!("M2 desktop page={:?} overlay={}", self.page, self.overlay);
    }
    fn action(&mut self, n: usize) -> Result<()> {
        if self.overlay != 0 {
            if let Some(channel) = &self.channel {
                channel.system_action(n as u32);
            }
            return Ok(());
        }
        match self.page {
            Page::Locked => {
                if velox_session::call("unlock")? != "OK READY" {
                    return Err("unlock denied".into());
                }
                self.page = Page::Home;
            }
            Page::System => self.page = Page::Home,
            Page::Home => match n {
                0 if self.m4 && !std::path::Path::new("/usr/lib/velox/counter").is_file() => {
                    self.notice = "Counter unavailable";
                    eprintln!("desktop launch failed: missing counter");
                }
                0 if self.m4 => {
                    let request = if self.night {
                        "start counter dark"
                    } else {
                        "start counter"
                    };
                    self.notice = match velox_session::call(request)?.as_str() {
                        "OK STARTED" => "",
                        "ERR RATE_LIMIT" => "Try again in one minute",
                        "ERR BUSY" => {
                            if let Some(channel) = &self.channel {
                                channel.resume();
                            }
                            ""
                        }
                        _ => "Counter unavailable",
                    };
                }
                0 => {
                    let reply =
                        velox_session::call(if self.probe { "stop" } else { "start probe" })?;
                    self.notice = match reply.as_str() {
                        "OK STARTED" => {
                            self.probe = true;
                            "Probe running"
                        }
                        "OK STOPPED" => {
                            self.probe = false;
                            "Probe stopped"
                        }
                        "ERR RATE_LIMIT" => "Try again in one minute",
                        _ => "Probe unavailable",
                    };
                }
                1 => {
                    self.night = !self.night;
                    self.notice = "";
                }
                2 => self.page = Page::System,
                3 => self.lock()?,
                _ => return Ok(()),
            },
        }
        self.focus = None;
        self.dirty = true;
        Ok(())
    }
    fn lock(&mut self) -> Result<()> {
        self.overlay = 0;
        self.page = Page::Locked;
        self.notice = "";
        self.probe = false;
        self.dirty = true;
        self.focus = None;
        if velox_session::call("lock")? != "OK LOCKED" {
            return Err("session lock failed".into());
        }
        Ok(())
    }
    fn click(&mut self, n: usize) {
        if let Err(err) = self.action(n) {
            eprintln!("desktop action failed: {err}");
            self.overlay = 0;
            self.page = Page::Locked;
            self.dirty = true;
        }
    }
    fn items(&self) -> &'static [(usize, &'static str)] {
        match self.overlay {
            3 => &[
                (3, "Toggle navigation keys"),
                (4, "Counter options"),
                (0, "Dismiss"),
            ],
            4 => &[(1, "Go to Home"), (2, "Recent apps"), (0, "Dismiss")],
            _ => &[(0, "Back"), (1, "Home"), (5, "Controls")],
        }
    }
    fn row(&self, h: i32, i: usize) -> i32 {
        h / 2 - 66 + i as i32 * 116
    }
    fn hit(&self) -> Option<usize> {
        self.hit_at(self.pos)
    }
    fn hit_at(&self, (px, py): (i32, i32)) -> Option<usize> {
        if self.overlay != 0 {
            let (w, h) = self.layout.size();
            if (px - w / 2).abs() >= 288 {
                return None;
            }
            return self.items().iter().enumerate().find_map(|(i, (index, _))| {
                let y = self.row(h, i);
                (y..y + 96).contains(&py).then_some(*index)
            });
        }
        let (cx, b) = self.layout.controls();
        let (x, y) = (px - cx + 360, py - b + 1360);
        match self.page {
            Page::Home if (1152..1352).contains(&y) && (32..688).contains(&x) => {
                Some(((x - 32) / 164) as usize)
            }
            Page::System | Page::Locked if (104..616).contains(&x) && (1216..1320).contains(&y) => {
                Some(0)
            }
            _ => None,
        }
    }
}
impl Dispatch<wl_buffer::WlBuffer, ()> for Desktop {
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
impl Dispatch<wl_registry::WlRegistry, ()> for Desktop {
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
            #[cfg(feature = "mobile-probe")]
            if matches!(
                interface.as_str(),
                "zwp_text_input_manager_v3" | "zwp_input_method_manager_v2"
            ) {
                eprintln!("M0 global={interface}");
            }
            match interface.as_str() {
                "velox_layout_v1" => s.channel = Some(r.bind(name, 1, q, ())),
                "wl_compositor" => {
                    s.surface = Some(
                        r.bind::<wl_compositor::WlCompositor, _, _>(name, 3, q, ())
                            .create_surface(q, ()),
                    )
                }
                "wl_shm" => s.shm = Some(r.bind(name, 1, q, ())),
                "wl_seat" => {
                    r.bind::<wl_seat::WlSeat, _, _>(name, 7, q, ());
                }
                _ => {}
            }
        }
    }
}
delegate_noop!(Desktop: ignore wl_surface::WlSurface);
delegate_noop!(Desktop: ignore wl_compositor::WlCompositor);
delegate_noop!(Desktop: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Desktop: ignore wl_shm::WlShm);
impl Dispatch<wl_seat::WlSeat, ()> for Desktop {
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
impl Dispatch<wl_keyboard::WlKeyboard, ()> for Desktop {
    fn event(
        s: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        e: wl_keyboard::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if matches!(e, wl_keyboard::Event::Enter { .. }) {
            if s.page == Page::Home && s.m4 && s.overlay == 0 {
                s.focus = Some(0);
                s.dirty = true;
                eprintln!("desktop focus=launcher");
            }
            eprintln!("desktop keyboard focus acquired");
        }
        if let wl_keyboard::Event::Key {
            key,
            state: WEnum::Value(wl_keyboard::KeyState::Pressed),
            ..
        } = e
        {
            if s.overlay != 0 {
                let count = s.items().len();
                match key {
                    1 => s.click(0),
                    28 | 57 => s.click(s.items()[s.focus.unwrap_or(0) % count].0),
                    15 | 103 | 108 => {
                        s.focus = Some((s.focus.unwrap_or(count - 1) + 1) % count);
                        s.dirty = true;
                    }
                    _ => {}
                }
                return;
            }
            let count = if s.page == Page::Home { 4 } else { 1 };
            match key {
                88 if s.page == Page::Home
                    && std::fs::read_to_string("/proc/cmdline")
                        .unwrap_or_default()
                        .split_whitespace()
                        .any(|arg| arg == "velox.verify=1") =>
                {
                    let _ = std::fs::write("/run/velox-ui/finish", "done");
                }
                28 | 57 => s.click(s.focus.unwrap_or(0)),
                1 if s.page == Page::System => s.click(0),
                1 => {
                    let _ = s.lock();
                }
                15 | 106 | 105 => {
                    let step = if key == 105 { count - 1 } else { 1 };
                    s.focus = Some(s.focus.map_or(0, |i| (i + step) % count));
                    s.dirty = true;
                }
                _ => {}
            }
        }
    }
}
impl Dispatch<wl_pointer::WlPointer, ()> for Desktop {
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
            } => s.pressed = s.hit(),
            Button {
                button: 272,
                state: WEnum::Value(ButtonState::Released),
                ..
            } => {
                if let Some(n) = s.pressed.take() {
                    if Some(n) == s.hit() {
                        s.click(n);
                    }
                }
            }
            Leave { .. } => s.pressed = None,
            _ => {}
        }
    }
}
fn main() -> Result<()> {
    let start = Instant::now();
    let socket = loop {
        match UnixStream::connect(SOCKET) {
            Ok(s) => break s,
            Err(_) if start.elapsed() < Duration::from_secs(45) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(err) => return Err(err.into()),
        }
    };
    let connection = Connection::from_socket(socket)?;
    let mut queue = connection.new_event_queue();
    let mut desktop = Desktop {
        m4: std::path::Path::new("/etc/systemd/system/velox-counter.socket").exists(),
        ..Desktop::default()
    };
    let q = queue.handle();
    connection.display().get_registry(&q, ());
    queue.roundtrip(&mut desktop)?;
    queue.roundtrip(&mut desktop)?;
    desktop.lock()?;
    let mut canvas = paint::Canvas::new()?;
    let mut minute = 0;
    let mut check = Instant::now();
    loop {
        if let Some(guard) = queue.prepare_read() {
            if let Err(err) = guard.read() {
                if !matches!(&err,wayland_client::backend::WaylandError::Io(e) if e.kind()==std::io::ErrorKind::WouldBlock)
                {
                    return Err(err.into());
                }
            }
        }
        queue.dispatch_pending(&mut desktop)?;
        if check.elapsed() >= Duration::from_secs(1) {
            check = Instant::now();
            if desktop.page != Page::Locked {
                match velox_session::call("status") {
                    Ok(v) if v.starts_with("OK state=ready ") => {
                        if desktop.probe && v.contains(" pid=0 ") {
                            desktop.probe = false;
                            desktop.notice = "Probe offline";
                            desktop.dirty = true;
                        }
                    }
                    _ => {
                        desktop.page = Page::Locked;
                        desktop.dirty = true;
                    }
                }
            }
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            / 60;
        if desktop.dirty || now != minute {
            minute = now;
            let pixels = canvas.draw(&desktop, now);
            let channel = desktop.channel.as_ref().ok_or("no layout")?;
            if desktop.page == Page::Locked {
                channel.lock_barrier();
            }
            channel.desktop_state(
                u32::from(desktop.page == Page::Locked),
                u32::from(desktop.page == Page::Home),
            );
            channel.ack(desktop.layout.revision);
            velox_shell::client::submit(
                &desktop.shm,
                &desktop.surface,
                &q,
                desktop.layout,
                &pixels,
            )?;
            desktop.dirty = false;
            eprintln!(
                "desktop page={:?} night={} probe={}",
                desktop.page, desktop.night, desktop.probe
            );
        }
        queue.flush()?;
        std::thread::sleep(Duration::from_millis(16));
    }
}

velox_shell::mobile_client!(Desktop, click);
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_surface_never_selects_dock_items() {
        let mut d = Desktop::default();
        for (x, y, action) in [
            (103, 1216, None),
            (104, 1216, Some(0)),
            (615, 1319, Some(0)),
            (616, 1320, None),
        ] {
            d.pos = (x, y);
            assert_eq!(d.hit(), action);
        }
    }

    #[test]
    fn four_disjoint_dock_targets() {
        let mut d = Desktop {
            page: Page::Home,
            ..Default::default()
        };
        for index in 0..4 {
            d.pos = (114 + 164 * index, 1226);
            assert_eq!(d.hit(), Some(index as usize));
        }
        d.pos = (40, 1352);
        assert_eq!(d.hit(), None);
    }

    #[test]
    fn system_returns_to_same_theme() {
        let mut d = Desktop {
            page: Page::Home,
            ..Default::default()
        };
        d.action(1).unwrap();
        d.action(2).unwrap();
        assert_eq!(d.page, Page::System);
        d.action(0).unwrap();
        assert_eq!(d.page, Page::Home);
        assert!(d.night);
    }
}
