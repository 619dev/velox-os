//! M0 only: one controlled Type-B test device, output orientation 0°.
use super::*;
use evdev::SynchronizationCode;
use smithay::{
    delegate_input_method_manager, delegate_text_input_manager,
    input::touch::{DownEvent, MotionEvent, TouchHandle, UpEvent},
    utils::Logical,
    wayland::input_method::{InputMethodHandler, PopupSurface as ImePopup},
};

impl InputMethodHandler for State {
    fn new_popup(&mut self, _: ImePopup) {}
    fn dismiss_popup(&mut self, _: ImePopup) {}
    fn popup_repositioned(&mut self, _: ImePopup) {}
    fn parent_geometry(&self, _: &WlSurface) -> Rectangle<i32, Logical> {
        Rectangle::from_size((WIDTH, HEIGHT).into())
    }
}
delegate_input_method_manager!(State);
delegate_text_input_manager!(State);

#[derive(Default, Clone, Copy)]
struct Contact {
    next: Option<i32>,
    active: Option<i32>,
    xy: [i32; 2],
    moved: bool,
}
pub struct Probe {
    dev: evdev::Device,
    slot: usize,
    axes: [(i32, i32); 2],
    contacts: Vec<Contact>,
    handle: TouchHandle<State>,
}
impl Probe {
    pub fn open(seat: &mut Seat<State>) -> Result<Self> {
        let (path, dev) = evdev::enumerate()
            .find(|(_, dev)| {
                dev.supported_absolute_axes()
                    .is_some_and(|a| a.contains(Axis::ABS_MT_SLOT))
            })
            .ok_or("no Type-B device")?;
        dev.set_nonblocking(true)?;
        let mut axes = [(0, 0); 2];
        let mut slots = 0;
        for (axis, info) in dev.get_absinfo()? {
            match axis {
                Axis::ABS_MT_POSITION_X => axes[0] = (info.minimum(), info.maximum()),
                Axis::ABS_MT_POSITION_Y => axes[1] = (info.minimum(), info.maximum()),
                Axis::ABS_MT_SLOT => slots = info.maximum() + 1,
                _ => {}
            }
        }
        if !(2..=128).contains(&slots) || axes.iter().any(|(min, max)| min >= max) {
            return Err("invalid touch capabilities".into());
        }
        eprintln!(
            "M0 mt device={} name={:?} slots={slots} axes={axes:?}",
            path.display(),
            dev.name()
        );
        Ok(Self {
            dev,
            axes,
            slot: 0,
            contacts: vec![Contact::default(); slots as usize],
            handle: seat.add_touch(),
        })
    }
    pub fn drain(&mut self, state: &mut State, time: u32) -> Result<()> {
        let events = match self.dev.fetch_events() {
            Ok(events) => events,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for e in events {
            match e.destructure() {
                EventSummary::AbsoluteAxis(_, Axis::ABS_MT_SLOT, i) => {
                    self.slot = i as usize;
                    if self.slot >= self.contacts.len() {
                        return Err("invalid slot".into());
                    }
                }
                EventSummary::AbsoluteAxis(_, Axis::ABS_MT_TRACKING_ID, id) => {
                    self.contacts[self.slot].next = (id >= 0).then_some(id)
                }
                EventSummary::AbsoluteAxis(_, axis, v)
                    if matches!(axis, Axis::ABS_MT_POSITION_X | Axis::ABS_MT_POSITION_Y) =>
                {
                    let i = usize::from(axis == Axis::ABS_MT_POSITION_Y);
                    let c = &mut self.contacts[self.slot];
                    c.xy[i] = v;
                    c.moved = true;
                }
                EventSummary::Synchronization(_, SynchronizationCode::SYN_REPORT, _) => {
                    let focus = state.active().cloned().map(|s| (s, (0., 0.).into()));
                    for (i, c) in self.contacts.iter_mut().enumerate() {
                        let slot = Some(i as u32).into();
                        let coord = |k: usize, size: i32| {
                            let (lo, hi) = self.axes[k];
                            f64::from(c.xy[k].clamp(lo, hi) - lo) * f64::from(size - 1)
                                / f64::from(hi - lo)
                        };
                        let location = (coord(0, WIDTH), coord(1, HEIGHT)).into();
                        if c.active != c.next {
                            if let Some(old) = c.active {
                                self.handle.up(
                                    state,
                                    &UpEvent {
                                        slot,
                                        serial: SERIAL_COUNTER.next_serial(),
                                        time,
                                    },
                                );
                                eprintln!("M0 ev up {i} tracking={old} ms={time}");
                            }
                            if let Some(id) = c.next {
                                self.handle.down(
                                    state,
                                    focus.clone(),
                                    &DownEvent {
                                        slot,
                                        location,
                                        serial: SERIAL_COUNTER.next_serial(),
                                        time,
                                    },
                                );
                                eprintln!("M0 ev down {i} tracking={id} ms={time}");
                            }
                            c.active = c.next;
                        } else if c.moved && c.active.is_some() {
                            self.handle.motion(
                                state,
                                focus.clone(),
                                &MotionEvent {
                                    slot,
                                    location,
                                    time,
                                },
                            );
                            eprintln!("M0 ev move {i} ms={time}");
                        }
                        c.moved = false;
                    }
                    self.handle.frame(state);
                }
                _ => {}
            }
        }
        Ok(())
    }
    pub fn cancel(&mut self, state: &mut State) {
        self.handle.cancel(state);
        self.contacts.fill(Contact::default());
    }
}
