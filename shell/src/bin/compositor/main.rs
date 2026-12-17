#![forbid(unsafe_code)]
mod kms;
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
            backend::ClientData,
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
use std::{
    io,
    os::unix::net::UnixListener,
    sync::Arc,
    time::{Duration, Instant},
};
use velox_shell::{HEIGHT, Result, SOCKET, WIDTH};

#[derive(Default)]
struct Peer(CompositorClientState);
impl ClientData for Peer {}
struct State {
    compositor: CompositorState,
    shm: ShmState,
    seats: SeatState<Self>,
    surface: Option<WlSurface>,
    dirty: bool,
}
impl CompositorHandler for State {
    fn compositor_state(&mut self) -> &mut CompositorState {
        &mut self.compositor
    }
    fn client_compositor_state<'a>(&self, client: &'a Client) -> &'a CompositorClientState {
        &client
            .get_data::<Peer>()
            .expect("only the private shell can connect")
            .0
    }
    fn commit(&mut self, s: &WlSurface) {
        on_commit_buffer_handler::<Self>(s);
        self.surface = Some(s.clone());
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
) -> Result<()> {
    let size = (WIDTH, HEIGHT);
    let damage = Rectangle::from_size(size.into());
    let mut image = r.create_buffer(DrmFourcc::Xrgb8888, size.into())?;
    let mut target = r.bind(&mut image)?;
    let elements: Vec<WaylandSurfaceRenderElement<PixmanRenderer>> = surface
        .map(|s| render_elements_from_surface_tree(r, s, (0, 0), 1., 1., Kind::Unspecified))
        .unwrap_or_default();
    let mut frame = r.render(&mut target, size.into(), Transform::Normal)?;
    frame.clear(Color32F::new(0.06, 0.08, 0.1, 1.), &[damage])?;
    draw_render_elements(&mut frame, 1., &elements, &[damage])?;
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
    out.present(r.map_texture(&data)?)
}

fn main() -> Result<()> {
    let mut output = kms::Output::open()?;
    let mut renderer = PixmanRenderer::new()?;
    render(&mut renderer, &mut output, None, None)?;
    eprintln!("M3 protected output 720x1440");
    let mut display = Display::<State>::new()?;
    let mut dh = display.handle();
    let mut seats = SeatState::new();
    let mut seat = seats.new_wl_seat(&dh, "seat0");
    let keyboard = seat.add_keyboard(Default::default(), 200, 25)?;
    let pointer = seat.add_pointer();
    let mut state = State {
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
    let start = Instant::now();
    let mut xy = [0., 0.];
    let mut visible = false;
    loop {
        let (stream, _) = socket.accept()?;
        let _client = dh.insert_client(stream, Arc::new(Peer::default()))?;
        let mut focused = false;
        loop {
            display.dispatch_clients(&mut state)?;
            if state.surface.as_ref().is_some_and(|s| !s.is_alive()) {
                break;
            }
            if let Some(s) = state.surface.clone() {
                if !focused {
                    keyboard.set_focus(&mut state, Some(s), SERIAL_COUNTER.next_serial());
                    focused = true;
                }
            }
            let time = start.elapsed().as_millis() as u32;
            for dev in &mut devices {
                let events = match dev.fetch_events() {
                    Ok(e) => e,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e.into()),
                };
                for event in events {
                    let serial = SERIAL_COUNTER.next_serial();
                    match event.destructure() {
                        EventSummary::AbsoluteAxis(_, axis, v)
                            if axis == Axis::ABS_X || axis == Axis::ABS_Y =>
                        {
                            let i = axis.0 as usize;
                            let (min, max) = ranges[i];
                            xy[i] = ((v - min) as f64 / (max - min).max(1) as f64).clamp(0., 1.)
                                * ([WIDTH, HEIGHT][i] - 1) as f64;
                            let focus = state.surface.clone().map(|s| (s, (0., 0.).into()));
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
            if state.dirty {
                render(
                    &mut renderer,
                    &mut output,
                    state.surface.as_ref(),
                    visible.then_some((xy[0] as i32, xy[1] as i32)),
                )?;
                state.dirty = false;
            }
            display.flush_clients()?;
            std::thread::sleep(Duration::from_millis(12));
        }
        state.surface = None;
        render(&mut renderer, &mut output, None, None)?;
    }
}
