#![forbid(unsafe_code)]
mod camera;
mod packages;
mod paint;
mod recent;
mod shell;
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
    camera: Option<camera::Camera>,
    packages: packages::Packages,
    cards: Vec<recent::Card>,
    layout: Layout,
    channel: Option<LayoutProxy>,
    tap: Tap,
    surface: Option<wl_surface::WlSurface>,
    shm: Option<wl_shm::WlShm>,
    page: Page,
    overlay: u32,
    focus: Option<usize>,
    pressed: Option<usize>,
    feedback: Option<(usize, Instant)>,
    pos: (i32, i32),
    settings: shell::Settings,
    busy: Option<Instant>,
    retry: bool,
    cleared: bool,
    saved_focus: Option<usize>,
    probe: bool,
    m4: bool,
    notice: &'static str,
    dirty: bool,
}

impl Desktop {
    #[cfg(any(feature = "touch-test", feature = "mobile-probe"))]
    fn private_input(&self) -> bool {
        false
    }
    fn feedback(&mut self, id: Option<usize>) {
        if let Some(id) = id {
            self.feedback = Some((id, Instant::now()));
            self.dirty = true;
        } else if self.feedback.take().is_some() {
            self.dirty = true;
        }
    }
    fn navigate(&mut self, action: u32, _serial: u32) {
        if self.page == Page::Locked {
            return;
        }
        self.leave_camera();
        if matches!(action, 40 | 41) {
            self.notice = if action == 40 {
                "Memory low"
            } else {
                eprintln!("desktop launch failed: unavailable");
                "Unavailable"
            };
            self.dirty = true;
            return;
        }
        if action == 8 {
            self.configure(11);
            return;
        }
        if action == 9 {
            let _ = self.lock();
            return;
        }
        if self.overlay == 0 && (2..=4).contains(&action) {
            self.saved_focus = self.focus;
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
        self.refresh();
        self.focus = if action == 0 {
            self.saved_focus.take()
        } else {
            None
        };
        self.pressed = None;
        self.feedback = None;
        self.tap = Tap::default();
        self.dirty = true;
        eprintln!("M2 desktop page={:?} overlay={}", self.page, self.overlay);
    }
    fn action(&mut self, n: usize) -> Result<()> {
        if self.page != Page::Locked && (n == 42 || matches!(self.overlay, 12 | 13)) {
            self.camera_action(n);
            return Ok(());
        }
        if self.page != Page::Locked
            && self.packages.enabled
            && (self.overlay >= 8 || (20..=30).contains(&n))
        {
            self.package_action(n);
            return Ok(());
        }
        if velox_session::multi() && (100..=113).contains(&n) {
            if n < 110 || self.overlay == 2 {
                self.choose(n);
            }
            return Ok(());
        }
        if self.overlay != 0 || self.page == Page::System && n != 0 {
            return self.panel(n);
        }
        match self.page {
            Page::Locked => {
                self.focus = None;
                if velox_session::call("unlock")? != "OK READY" {
                    return Err("unlock denied".into());
                }
                self.page = Page::Home;
            }
            Page::System => {
                self.page = Page::Home;
                self.focus = Some(2);
            }
            Page::Home => match n {
                0 if self.m4 && !std::path::Path::new("/usr/lib/velox/counter").is_file() => {
                    self.notice = "App missing";
                    self.retry = true;
                    eprintln!("desktop launch failed: missing counter");
                }
                0 if self.m4 && self.busy.is_some() => return Ok(()),
                0 if self.m4 => {
                    let request = if self.settings.night {
                        "start counter dark"
                    } else {
                        "start counter"
                    };
                    self.notice = match velox_session::call(request)?.as_str() {
                        "OK STARTED" => {
                            self.busy = Some(Instant::now());
                            self.retry = false;
                            ""
                        }
                        "ERR RATE_LIMIT" => {
                            self.retry = true;
                            "Rate limited"
                        }
                        "ERR BUSY" => {
                            if let Some(channel) = &self.channel {
                                channel.resume();
                            }
                            ""
                        }
                        _ => {
                            self.retry = true;
                            "Start failed"
                        }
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
                        "ERR RATE_LIMIT" => "Rate limited",
                        _ => "Probe unavailable",
                    };
                }
                1 => {
                    self.configure(10);
                }
                2 => {
                    self.page = Page::System;
                    self.focus = None;
                }
                3 => self.lock()?,
                _ => return Ok(()),
            },
        }
        if self.page == Page::Home && n != 0 {
            self.focus = None;
        }
        self.dirty = true;
        Ok(())
    }
    fn lock(&mut self) -> Result<()> {
        self.leave_camera();
        self.cards.clear();
        self.overlay = 0;
        self.busy = None;
        self.pressed = None;
        self.feedback = None;
        self.saved_focus = None;
        self.tap = Tap::default();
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
            let _ = self.lock();
            self.dirty = true;
        }
    }
    fn hit(&self) -> Option<usize> {
        self.hit_at(self.pos)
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
        if matches!(e, wl_keyboard::Event::Leave { .. }) {
            s.leave_camera();
            s.busy = None;
            s.dirty = true;
        }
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
            let items = s.items();
            let count = items.len();
            match key {
                #[cfg(feature = "touch-test")]
                87 => {
                    let _ = std::fs::write("/run/velox-ui/restart", "test");
                }
                88 if s.overlay == 0
                    && s.page == Page::Home
                    && std::fs::read_to_string("/proc/cmdline")
                        .unwrap_or_default()
                        .split_whitespace()
                        .any(|arg| arg == "velox.verify=1") =>
                {
                    let _ = std::fs::write("/run/velox-ui/finish", "done");
                }
                28 | 57 => s.click(items[s.focus.unwrap_or(0) % count].id),
                1 if s.overlay != 0 => s.click(0),
                1 if s.page == Page::System => s.click(0),
                1 => {
                    let _ = s.lock();
                }
                15 | 103 | 108 | 106 | 105 => {
                    let step = if key == 105 || key == 103 {
                        count - 1
                    } else {
                        1
                    };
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
            } => {
                s.pressed = s.hit();
                s.feedback(s.pressed);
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
                        s.click(n);
                    }
                }
            }
            Leave { .. } => {
                s.pressed = None;
                s.feedback(None);
            }
            _ => {}
        }
    }
}
fn disconnected(error: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    matches!(error.downcast_ref::<wayland_client::backend::WaylandError>(),
        Some(wayland_client::backend::WaylandError::Io(e))
        if matches!(e.kind(), BrokenPipe | ConnectionReset | UnexpectedEof))
}

fn main() -> Result<()> {
    // Do not charge losses of the display socket to the desktop crash budget.
    // Drop all Wayland objects and transient UI state before locking a new connection.
    let mut retries = 0;
    loop {
        let start = Instant::now();
        let result = serve();
        if start.elapsed() >= Duration::from_secs(60) {
            retries = 0;
        }
        match result {
            Err(e) if retries < 2 && disconnected(e.as_ref()) => {
                retries += 1;
                eprintln!("desktop display disconnected, reconnect={retries}");
                std::thread::sleep(Duration::from_secs(1));
            }
            other => return other,
        }
    }
}

fn serve() -> Result<()> {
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
        settings: shell::Settings::load(),
        m4: std::path::Path::new("/etc/systemd/system/velox-counter.socket").exists(),
        ..Desktop::default()
    };
    let q = queue.handle();
    connection.display().get_registry(&q, ());
    queue.roundtrip(&mut desktop)?;
    queue.roundtrip(&mut desktop)?;
    desktop.lock()?;
    if std::path::Path::new("/etc/velox-vapp").exists() {
        desktop.packages.enabled = true;
        desktop.packages.send("status".into());
    }
    let mut canvas = paint::Canvas::new()?;
    #[cfg(feature = "touch-test")]
    canvas.verify();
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
        desktop.package_poll();
        desktop.camera_poll();
        if check.elapsed() >= Duration::from_secs(1) {
            check = Instant::now();
            desktop.refresh();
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
                        let _ = desktop.lock();
                        desktop.dirty = true;
                    }
                }
            }
        }
        if desktop
            .busy
            .is_some_and(|t| t.elapsed() > Duration::from_secs(3))
        {
            desktop.busy = None;
            desktop.retry = true;
            desktop.notice = "Retry launch";
            desktop.dirty = true;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            / 60;
        if desktop
            .feedback
            .is_some_and(|(_, t)| t.elapsed() >= Duration::from_millis(80))
        {
            desktop.feedback(None);
        }
        if desktop.dirty || now != minute {
            minute = now;
            let pixels = canvas.draw(&desktop, now);
            let channel = desktop.channel.as_ref().ok_or("no layout")?;
            if desktop.page == Page::Locked {
                channel.lock_barrier();
            }
            channel.desktop_state(
                u32::from(desktop.page == Page::Locked),
                u32::from(desktop.page == Page::Home && desktop.overlay == 0),
            );
            let icon = desktop.items().remove(0);
            channel.icon(icon.x, icon.y, icon.w, icon.h);
            let prefs = desktop.settings;
            channel.preferences(
                prefs.buttons.into(),
                prefs.rotation.into(),
                prefs.reduce.into(),
            );
            #[cfg(feature = "touch-test")]
            eprintln!(
                "Shell frame {} focus={:?} {:?}",
                desktop.title(),
                desktop.focus,
                prefs
            );
            if velox_session::multi() {
                channel.system_action(200 + u32::from(prefs.night));
                if velox_session::web() {
                    channel.system_action(202 + u32::from(prefs.font));
                }
                if desktop.overlay == 2 {
                    for (i, card) in desktop.cards.iter().enumerate() {
                        channel.system_action(210 + i as u32 * 4 + card.id as u32);
                    }
                }
            }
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
                desktop.page, desktop.settings.night, desktop.probe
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
        assert!(d.settings.night);
    }
}
