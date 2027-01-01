#![forbid(unsafe_code)]
mod gesture;
mod kms;
mod navigation;
mod scanout;
use gesture::Action;
use navigation::Navigation;
mod layout;
mod touch;
use velox_shell::mobile::{Layout, server::velox_layout_v1::VeloxLayoutV1};
mod input;
use evdev::{AbsoluteAxisCode as Axis, EventSummary, KeyCode};
use smithay::{
    backend::{
        input::{ButtonState, KeyState},
        renderer::{
            Bind, Color32F, ExportMem, Frame, Offscreen, Renderer,
            element::{
                Kind,
                surface::{WaylandSurfaceRenderElement, render_elements_from_surface_tree},
            },
            pixman::PixmanRenderer,
            utils::{draw_render_elements, on_commit_buffer_handler},
        },
    },
    delegate_compositor, delegate_seat, delegate_shm,
    input::{
        Seat, SeatHandler, SeatState,
        keyboard::FilterResult,
        pointer::{ButtonEvent, MotionEvent},
    },
    reexports::{
        drm::buffer::DrmFourcc,
        wayland_server::{
            Client, Display, Resource,
            backend::{ClientData, ClientId, DisconnectReason},
            protocol::{wl_buffer::WlBuffer, wl_surface::WlSurface},
        },
    },
    utils::{Rectangle, SERIAL_COUNTER, Transform},
    wayland::{
        buffer::BufferHandler,
        compositor::{CompositorClientState, CompositorHandler, CompositorState},
        shm::{ShmHandler, ShmState},
    },
};
use smithay::{
    delegate_xdg_shell,
    reexports::{
        wayland_protocols::xdg::shell::server::xdg_toplevel, wayland_server::protocol::wl_seat,
    },
    utils::Serial,
    wayland::shell::xdg::{
        PopupSurface, PositionerState, ToplevelSurface, XdgShellHandler, XdgShellState,
    },
};
use std::os::unix::fs::PermissionsExt;
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::{UnixListener, UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use velox_shell::APP_SOCKET;
use velox_shell::{HEIGHT, Result, SOCKET, WIDTH};

#[derive(Default)]
struct Peer {
    slot: u32,
    ime: bool,
    compositor: CompositorClientState,
    application: bool,
    ack: std::sync::atomic::AtomicU32,
    disconnected: AtomicBool,
}
impl ClientData for Peer {
    fn disconnected(&self, _: ClientId, _: DisconnectReason) {
        self.disconnected.store(true, Ordering::Release);
    }
}
mod lifecycle;
mod multi;
struct State {
    switcher: multi::Switcher,
    lease: lifecycle::Lease,
    input: input::Bridge,
    nav: Navigation,
    layout: Layout,
    channels: Vec<VeloxLayoutV1>,
    barrier: bool,
    xdg: XdgShellState,
    top: Option<ToplevelSurface>,
    window: Option<WlSurface>,
    compositor: CompositorState,
    shm: ShmState,
    seats: SeatState<Self>,
    surface: Option<WlSurface>,
    dirty: bool,
}
impl State {
    fn active(&self) -> Option<&WlSurface> {
        if self.nav.locking {
            return None;
        }
        self.surface.as_ref()?;
        if self.nav.unlocked && self.top.is_some() && !self.nav.hidden && self.nav.overlay.is_none()
        {
            self.window.as_ref()
        } else {
            self.surface.as_ref()
        }
    }
}
fn is_app(s: &WlSurface) -> bool {
    s.client()
        .is_some_and(|c| c.get_data::<Peer>().is_some_and(|p| p.application))
}
impl XdgShellHandler for State {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }
    fn new_toplevel(&mut self, top: ToplevelSurface) {
        if !is_app(top.wl_surface()) || self.top.is_some() {
            top.send_close();
            return;
        }
        self.nav.hidden = false;
        self.top = Some(top);
    }
    fn toplevel_destroyed(&mut self, top: ToplevelSurface) {
        if self.top.as_ref() == Some(&top) {
            self.nav.pending = None;
            self.top = None;
            self.window = None;
            self.dirty = true;
        }
    }
    fn new_popup(&mut self, p: PopupSurface, _: PositionerState) {
        p.send_popup_done();
    }
    fn grab(&mut self, _: PopupSurface, _: wl_seat::WlSeat, _: Serial) {}
    fn reposition_request(&mut self, p: PopupSurface, _: PositionerState, _: u32) {
        p.send_popup_done();
    }
}
delegate_xdg_shell!(State);
impl CompositorHandler for State {
    fn compositor_state(&mut self) -> &mut CompositorState {
        &mut self.compositor
    }
    fn client_compositor_state<'a>(&self, client: &'a Client) -> &'a CompositorClientState {
        &client
            .get_data::<Peer>()
            .expect("registered Wayland peer")
            .compositor
    }
    fn commit(&mut self, s: &WlSurface) {
        on_commit_buffer_handler::<Self>(s);
        if is_app(s) {
            let Some(top) = self.top.as_ref().filter(|t| t.wl_surface() == s) else {
                return;
            };
            if !top.is_initial_configure_sent() {
                top.with_pending_state(|st| {
                    st.size = Some((self.layout.width, self.layout.height).into());
                    st.states.set(xdg_toplevel::State::Activated);
                    st.states.set(xdg_toplevel::State::Fullscreen);
                });
                top.send_configure();
                return;
            }
            if !top.ensure_configured() {
                return;
            }
        }
        let Some(client) = s.client() else { return };
        let Some(peer) = client.get_data::<Peer>() else {
            return;
        };
        let size = smithay::backend::renderer::utils::with_renderer_surface_state(s, |st| {
            st.buffer_size().filter(|_| st.buffer_scale() == 2)
        })
        .flatten();
        if peer.ack.swap(0, Ordering::AcqRel) != self.layout.revision
            || size != Some((self.layout.width, self.layout.height).into())
        {
            if peer.application {
                self.window = None;
            } else if !velox_session::multi() {
                self.surface = None;
            }
            self.dirty = true;
            return;
        }
        if peer.application {
            // The client may finish an already queued configure after the
            // shield went up. Never issue a foreground grant for that frame.
            if velox_session::multi()
                && (!self.nav.unlocked
                    || self.nav.locking
                    || self.switcher.replacing()
                    || peer.slot != self.lease.slot)
            {
                return;
            }
            if !velox_session::managed() || (!self.nav.hidden && self.lease.frame()) {
                self.frame_ready();
                self.window = Some(s.clone());
            }
        } else {
            self.surface = Some(s.clone());
        }
        self.dirty = true;
    }
}
impl BufferHandler for State {
    fn buffer_destroyed(&mut self, _: &WlBuffer) {}
}
impl ShmHandler for State {
    fn shm_state(&self) -> &ShmState {
        &self.shm
    }
}
impl SeatHandler for State {
    type KeyboardFocus = WlSurface;
    type PointerFocus = WlSurface;
    type TouchFocus = WlSurface;
    fn seat_state(&mut self) -> &mut SeatState<Self> {
        &mut self.seats
    }
    fn cursor_image(&mut self, _: &Seat<Self>, _: smithay::input::pointer::CursorImageStatus) {}
}
delegate_compositor!(State);
delegate_shm!(State);
delegate_seat!(State);

fn render(
    r: &mut PixmanRenderer,
    out: &mut kms::Output,
    surface: Option<&WlSurface>,
    cursor: Option<(i32, i32)>,
    layout: Layout,
    navigation: Option<(&Navigation, Option<&WlSurface>)>,
    previews: Option<(&mut multi::Switcher, u32, u64)>,
) -> Result<()> {
    let size = layout.size();
    let damage = Rectangle::from_size(size.into());
    let mut image = r.create_buffer(DrmFourcc::Xrgb8888, size.into())?;
    let mut target = r.bind(&mut image)?;
    let elements: Vec<WaylandSurfaceRenderElement<PixmanRenderer>> = surface
        .map(|s| render_elements_from_surface_tree(r, s, (0, 0), 2., 1., Kind::Unspecified))
        .unwrap_or_default();
    let bar: Vec<WaylandSurfaceRenderElement<PixmanRenderer>> = navigation
        .and_then(|(_, d)| d)
        .filter(|_| surface.is_some_and(is_app))
        .map(|trusted| {
            render_elements_from_surface_tree(r, trusted, (0, 0), 2., 1., Kind::Unspecified)
        })
        .unwrap_or_default();
    let mut frame = r.render(&mut target, size.into(), Transform::Normal)?;
    frame.clear(Color32F::new(0.06, 0.08, 0.1, 1.), &[damage])?;
    draw_render_elements(&mut frame, 2., &elements, &[damage])?;
    draw_render_elements(
        &mut frame,
        2.,
        &bar,
        &[Rectangle::from_size((size.0, 80).into())],
    )?;
    if let Some((nav, _)) = navigation.filter(|(n, _)| n.unlocked && surface.is_some()) {
        let (w, h) = size;
        let mut solid = |x, y, width, height, color| -> Result<()> {
            let rect = Rectangle::new((x, y).into(), (width, height).into());
            frame.draw_solid(rect, &[Rectangle::from_size(rect.size)], color)?;
            Ok(())
        };
        let ink = Color32F::new(0.95, 0.97, 1., 1.);
        if nav.buttons {
            solid(0, h - 96, w, 96, Color32F::new(0.07, 0.11, 0.18, 1.))?;
            for i in 0..14 {
                for sign in [-1, 1] {
                    solid(w / 6 - 8 + i, h - 42 + sign * i, 6, 5, ink)?;
                }
            }
            for (x, y, a, b) in [
                (w / 2 - 14, h - 55, 28, 5),
                (w / 2 - 14, h - 30, 28, 5),
                (w / 2 - 15, h - 55, 5, 30),
                (w / 2 + 10, h - 55, 5, 30),
            ] {
                solid(x, y, a, b, ink)?;
            }
            for i in [-12, 0, 12] {
                solid(w * 5 / 6 + i - 2, h - 55, 5, 30, ink)?;
            }
        }
        if let Some((action, progress)) = nav.indicator {
            let length = (progress * 240.) as i32;
            let y = match action {
                Action::Panel => 80,
                Action::Back => h / 2,
                _ => h - 88,
            };
            solid(
                (w - length) / 2,
                y,
                length,
                8,
                Color32F::new(0., 0.36, 0.72, 1.),
            )?;
        }
        if let Some((t, duration)) = nav.transition {
            let alpha = 0.16 * (1. - t.elapsed().as_secs_f32() / duration.as_secs_f32()).max(0.);
            solid(0, 0, w, h, Color32F::new(0., 0., 0., alpha))?;
        }
    }
    if let Some((x, y)) = cursor {
        for (offset, color) in [
            (0, Color32F::new(0.05, 0.1, 0.17, 1.)),
            (2, Color32F::new(1., 1., 1., 1.)),
        ] {
            for dy in offset * 2..28 - offset * 2 {
                let w = (dy * 2 / 3 + 1 - offset * 2).max(1);
                let rect = Rectangle::new((x + offset, y + dy).into(), (w, 1).into());
                frame.draw_solid(rect, &[Rectangle::from_size(rect.size)], color)?;
            }
        }
    }
    let _ = frame.finish()?;
    let data = r.copy_framebuffer(
        &target,
        Rectangle::from_size(size.into()),
        DrmFourcc::Xrgb8888,
    )?;
    let bytes = r.map_texture(&data)?;
    if let (Some((s, id, epoch)), Some((nav, _))) = (previews, navigation) {
        let app = surface
            .filter(|v| is_app(v) && cursor.is_none())
            .map(|_| (id, epoch));
        if let Some(frame) = s.present(bytes, layout, nav, app) {
            return layout::present(out, &frame, layout);
        }
    }
    layout::present(out, bytes, layout)
}

fn watch_session() -> Result<UnixStream> {
    let mut watch = UnixStream::connect(velox_session::CONTROL)?;
    watch.set_read_timeout(Some(velox_session::WAIT))?;
    watch.write_all(b"V1 watch-display\n")?;
    if velox_session::line(&mut watch)? != "OK WATCHING" {
        return Err("session watch denied".into());
    }
    watch.set_nonblocking(true)?;
    Ok(watch)
}

fn connected(mut socket: &UnixStream) -> bool {
    let mut byte = [0u8];
    matches!(socket.read(&mut byte),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
}

fn main() -> Result<()> {
    #[cfg(feature = "touch-test")]
    gesture::verify();
    let mut output = kms::Output::open()?;
    let mut renderer = PixmanRenderer::new()?;
    render(
        &mut renderer,
        &mut output,
        None,
        None,
        Layout::default(),
        None,
        None,
    )?;
    let (pw, ph) = output.scanout.size();
    eprintln!("M3 protected output {pw}x{ph}");
    if std::env::args().nth(1).as_deref() == Some("--protect") {
        let _ = velox_session::call("lock");
        return Ok(());
    }
    let mut display = Display::<State>::new()?;
    let mut dh = display.handle();
    let mut seats = SeatState::new();
    let mut seat = seats.new_wl_seat(&dh, "seat0");
    dh.create_global::<State, VeloxLayoutV1, _>(1, ());
    let mut mt = touch::Touch::new(&mut seat, output.scanout);
    input::register(&dh);
    let keyboard = seat.add_keyboard(Default::default(), 200, 25)?;
    let pointer = seat.add_pointer();
    let mut state = State {
        switcher: Default::default(),
        lease: Default::default(),
        input: Default::default(),
        nav: Navigation::default(),
        layout: Layout::default(),
        channels: vec![],
        barrier: false,
        xdg: XdgShellState::new::<State>(&dh),
        top: None,
        window: None,
        compositor: CompositorState::new::<State>(&dh),
        shm: ShmState::new::<State>(&dh, vec![]),
        seats,
        surface: None,
        dirty: false,
    };
    let mut devices = vec![];
    let mut ranges = [(0, 32767); 2];
    for (_, mut dev) in evdev::enumerate() {
        if !matches!(
            dev.name(),
            Some("QEMU Virtio Keyboard" | "QEMU Virtio Tablet")
        ) {
            continue;
        }
        if let Ok(info) = dev.get_absinfo() {
            for (axis, abs) in info {
                if axis.0 < 2 {
                    ranges[axis.0 as usize] = (abs.minimum(), abs.maximum());
                }
            }
        }
        dev.grab()?;
        dev.set_nonblocking(true)?;
        devices.push(dev);
    }
    if devices.len() != 2 {
        return Err("missing input devices".into());
    }
    let socket = UnixListener::bind(SOCKET)?;
    let apps = UnixListener::bind(APP_SOCKET)?;
    apps.set_nonblocking(true)?;
    std::fs::set_permissions(APP_SOCKET, std::fs::Permissions::from_mode(0o666))?;
    let start = Instant::now();
    let mut xy = [0., 0.];
    let mut raw_xy = [0., 0.];
    let mut visible = false;
    // A solid shield is orientation-independent. Keep it separate from
    // content buffers and never sample an old surface while reconfiguring.
    let shield = [26u8, 20, 15, 255].repeat((WIDTH * HEIGHT) as usize);
    loop {
        let (stream, _) = socket.accept()?;
        let watch = match watch_session() {
            Ok(watch) => watch,
            Err(err) => {
                eprintln!("M5 session unavailable: {err}");
                continue;
            }
        };
        let shell = stream.try_clone()?;
        let mut app = None;
        let peer = Arc::new(Peer::default());
        dh.insert_client(stream, peer.clone())?;
        let mut focused = None;
        let mut pending: Option<Instant> = None;
        loop {
            state.input.supervise(&mut dh)?;
            display.dispatch_clients(&mut state)?;
            if peer.disconnected.load(Ordering::Acquire)
                || !connected(&watch)
                || state.surface.as_ref().is_some_and(|s| !s.is_alive())
            {
                eprintln!("M5 revoke focus");
                break;
            }
            if state
                .top
                .as_ref()
                .is_some_and(|t| !t.wl_surface().is_alive())
            {
                state.nav.pending = None;
                state.top = None;
                state.window = None;
                state.dirty = true;
            }
            match apps.accept() {
                Ok((stream, _)) => {
                    let peer = rustix::net::sockopt::socket_peercred(&stream)?;
                    let pid = peer.pid.as_raw_nonzero().get();
                    let slot = peer.uid.as_raw().wrapping_sub(61005);
                    if (if velox_session::multi() {
                        state.switcher.target == Some(slot) && state.nav.unlocked
                    } else {
                        slot == 0
                    }) && state.surface.is_some()
                        && state.top.is_none()
                        && (velox_session::multi()
                            || velox_session::call("foreground")
                                .is_ok_and(|v| v == format!("OK counter={pid}")))
                    {
                        if !state.lease.attach(slot, pid) {
                            continue;
                        }
                        app = Some(stream.try_clone()?);
                        dh.insert_client(
                            stream,
                            Arc::new(Peer {
                                application: true,
                                slot,
                                ..Peer::default()
                            }),
                        )?;
                        eprintln!("M4 connected uid={} pid={pid}", peer.uid.as_raw());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            state.check_navigation();
            let time = start.elapsed().as_millis() as u32;
            if std::mem::take(&mut state.barrier) {
                mt.cancel(&mut state);
            }
            if focused.as_ref() != state.active() {
                mt.cancel(&mut state);
                focused = state.active().cloned();
                state.input.focus(focused.clone());
                keyboard.set_focus(&mut state, focused.clone(), SERIAL_COUNTER.next_serial());
                pointer.motion(
                    &mut state,
                    focused.clone().map(|s| (s, (0., 0.).into())),
                    &MotionEvent {
                        location: (xy[0], xy[1]).into(),
                        serial: SERIAL_COUNTER.next_serial(),
                        time,
                    },
                );
                pointer.frame(&mut state);
                if focused.is_some() {
                    eprintln!(
                        "M4 focus={}",
                        if focused.as_ref().is_some_and(is_app) {
                            "counter"
                        } else {
                            "desktop"
                        }
                    );
                }
            }
            state.sync_task();
            state.switch();
            mt.drain(&mut state, time);
            mt.tick(&mut state, time);
            for dev in &mut devices {
                let events = match dev.fetch_events() {
                    Ok(e) => e,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e.into()),
                };
                for event in events {
                    // Discard queued input while the replacement shell has no lock frame.
                    if state.active().is_none()
                        && !(velox_session::multi()
                            && state.nav.unlocked
                            && !state.nav.locking
                            && matches!(event.destructure(),EventSummary::Key(_,key,1) if (59..=68).contains(&key.0)))
                    {
                        continue;
                    }
                    let serial = SERIAL_COUNTER.next_serial();
                    match event.destructure() {
                        EventSummary::AbsoluteAxis(_, axis, v)
                            if axis == Axis::ABS_X || axis == Axis::ABS_Y =>
                        {
                            let i = axis.0 as usize;
                            let (min, max) = ranges[i];
                            raw_xy[i] =
                                ((v - min) as f64 / (max - min).max(1) as f64).clamp(0., 1.);
                            xy = state.layout.local(raw_xy).into();
                            let focus = state.active().cloned().map(|s| (s, (0., 0.).into()));
                            pointer.motion(
                                &mut state,
                                focus,
                                &MotionEvent {
                                    location: (xy[0], xy[1]).into(),
                                    serial,
                                    time,
                                },
                            );
                            pointer.frame(&mut state);
                            visible = true;
                            state.dirty = true;
                        }
                        EventSummary::Key(_, KeyCode::BTN_LEFT, v) => {
                            if state.pointer_action(xy, v == 1) {
                                continue;
                            }

                            pointer.button(
                                &mut state,
                                &ButtonEvent {
                                    button: 272,
                                    state: if v == 1 {
                                        ButtonState::Pressed
                                    } else {
                                        ButtonState::Released
                                    },
                                    serial,
                                    time,
                                },
                            );
                            pointer.frame(&mut state);
                        }
                        EventSummary::Key(_, KeyCode::KEY_ESC, v) if velox_session::multi() => {
                            if v == 1 {
                                mt.cancel(&mut state);
                                state.navigate(Action::Back);
                            }
                        }
                        EventSummary::Key(_, key, v) if (59..=63).contains(&key.0) => {
                            if v == 1 {
                                mt.cancel(&mut state);
                                state.navigate(
                                    [
                                        Action::Back,
                                        Action::Home,
                                        Action::Recent,
                                        Action::Panel,
                                        Action::Buttons,
                                    ][usize::from(key.0 - 59)],
                                );
                            }
                        }
                        EventSummary::Key(_, key, 1)
                            if velox_session::multi() && (65..=67).contains(&key.0) =>
                        {
                            mt.cancel(&mut state);
                            state.select(u32::from(key.0 - 65), state.switcher.dark);
                        }
                        EventSummary::Key(_, KeyCode::KEY_F12, 1)
                            if velox_session::web() && state.nav.unlocked =>
                        {
                            state.select(3, state.switcher.dark)
                        }
                        EventSummary::Key(_, KeyCode::KEY_F10, 1) if state.nav.unlocked => {
                            mt.cancel(&mut state);
                            eprintln!("M6 shield requested");
                            state.switcher = Default::default();
                            state.nav = Navigation {
                                locking: true,
                                ..Default::default()
                            };
                            state.notify(false, 9, 0);
                            state.dirty = true;
                        }
                        EventSummary::Key(_, KeyCode::KEY_F6, 1) => {
                            if state.nav.rotation {
                                eprintln!("Shell rotation locked");
                                continue;
                            }
                            mt.cancel(&mut state);
                            state.rotate();
                            let started = Instant::now();
                            // Release configure events before KMS work. A second rotation
                            // supersedes the revision, but the same shield remains valid.
                            display.flush_clients()?;
                            if pending.is_none() {
                                output.present(&shield)?;
                            }
                            pending = Some(started);
                            xy = state.layout.local(raw_xy).into();
                            visible = false;
                        }
                        #[cfg(feature = "touch-test")]
                        EventSummary::Key(_, KeyCode::KEY_F11, 1)
                            if velox_session::multi() && state.nav.unlocked && state.nav.hidden =>
                        {
                            state.switcher.trim();
                            std::fs::write("/run/velox-display/test-pressure", b"1")?;
                        }
                        #[cfg(feature = "touch-test")]
                        EventSummary::Key(_, KeyCode::KEY_F11, 1)
                            if state.active().is_some_and(is_app) =>
                        {
                            state.input.interrupt()
                        }
                        #[cfg(feature = "touch-test")]
                        EventSummary::Key(_, KeyCode::KEY_F7, 1) => {
                            mt.inject_loss(&mut state, time)
                        }
                        #[cfg(feature = "touch-test")]
                        EventSummary::Key(_, KeyCode::KEY_F8, 1) => {
                            std::fs::write("/run/velox-display/test-replug", b"1")?
                        }
                        EventSummary::Key(_, key, v) if v <= 1 && key.0 < 256 => {
                            keyboard.input::<(), _>(
                                &mut state,
                                (key.0 as u32 + 8).into(),
                                if v == 1 {
                                    KeyState::Pressed
                                } else {
                                    KeyState::Released
                                },
                                serial,
                                time,
                                |_, _, _| FilterResult::Forward,
                            );
                            visible = false;
                            state.dirty = true;
                        }
                        _ => {}
                    }
                }
            }
            for v in mt.buttons() {
                if state.pointer_action(xy, v == 1) {
                    continue;
                }
                if state.active().is_some() {
                    pointer.button(
                        &mut state,
                        &ButtonEvent {
                            button: 272,
                            state: if v == 1 {
                                ButtonState::Pressed
                            } else {
                                ButtonState::Released
                            },
                            serial: SERIAL_COUNTER.next_serial(),
                            time,
                        },
                    );
                    pointer.frame(&mut state);
                }
            }
            if state.active().is_some() {
                if let Some(started) = pending.take() {
                    eprintln!(
                        "M7 layout accepted rev={} elapsed_us={}",
                        state.layout.revision,
                        started.elapsed().as_micros()
                    );
                }
            }
            if pending.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
                eprintln!(
                    "M1 layout timed out, shield retained rev={}",
                    state.layout.revision
                );
                pending = None;
                state.dirty = true;
            }
            // Deliver input before expensive software rendering. Keep the back
            // deadline responsive even on emulated hardware.
            display.flush_clients()?;
            // Invalidations from partially updated clients do not change the
            // opaque frame. Keep dirty set until both surfaces are validated.
            // A lock barrier must always run the normal privacy path.
            if state.dirty
                && state.nav.pending.is_none()
                && (pending.is_none() || state.nav.locking || !state.nav.unlocked)
            {
                #[cfg(any(feature = "touch-test", feature = "mobile-probe"))]
                let before = Instant::now();
                let active = state.active().cloned();
                render(
                    &mut renderer,
                    &mut output,
                    active.as_ref(),
                    visible.then_some(((xy[0] * 2.) as i32, (xy[1] * 2.) as i32)),
                    state.layout,
                    Some((&state.nav, state.surface.as_ref())),
                    Some((&mut state.switcher, state.lease.slot, state.lease.epoch)),
                )?;
                #[cfg(feature = "mobile-probe")]
                eprintln!("M0 pixman_present_us={}", before.elapsed().as_micros());
                #[cfg(feature = "touch-test")]
                if let Some(surface) = state.active() {
                    eprintln!(
                        "Shell present_us={} transition={:?}",
                        before.elapsed().as_micros(),
                        state.nav.transition.map(|(_, d)| d.as_millis())
                    );
                    eprintln!(
                        "M1 ready rev={} app={}",
                        state.layout.revision,
                        is_app(surface)
                    );
                }
                #[cfg(feature = "touch-test")]
                if velox_session::multi() {
                    let plane = if state.nav.locking {
                        "shield"
                    } else if !state.nav.unlocked {
                        "locked"
                    } else if state.active().is_some_and(is_app) {
                        "app"
                    } else {
                        "shell"
                    };
                    eprintln!("M6 presented plane={plane} slot={}", state.lease.slot);
                }
                if velox_session::web()
                    && state.lease.slot == 3
                    && active.as_ref().is_some_and(is_app)
                {
                    state.notify(true, 35, 0);
                }
                #[cfg(feature = "web-test")]
                if velox_session::web() && state.nav.unlocked {
                    eprintln!(
                        "W1 present {}",
                        if active.as_ref().is_some_and(is_app) {
                            state.lease.slot.to_string()
                        } else {
                            "home".into()
                        }
                    );
                }
                state.dirty = false;
            }
            std::thread::sleep(Duration::from_millis(12));
        }
        mt.cancel(&mut state);
        keyboard.set_focus(&mut state, None, SERIAL_COUNTER.next_serial());
        pointer.motion(
            &mut state,
            None,
            &MotionEvent {
                location: (0., 0.).into(),
                serial: SERIAL_COUNTER.next_serial(),
                time: start.elapsed().as_millis() as u32,
            },
        );
        if let Some(stream) = app {
            let _ = stream.shutdown(Shutdown::Both);
        }
        let _ = shell.shutdown(Shutdown::Both);
        state.input.focus(None);
        state.switcher = Default::default();
        state.nav = Navigation::default();
        state.window = None;
        state.top = None;
        state.surface = None;
        render(
            &mut renderer,
            &mut output,
            None,
            None,
            Layout::default(),
            None,
            None,
        )?;
        eprintln!("M5 shield active");
        let _ = velox_session::call("lock");
        visible = false;
    }
}
