//! One exclusive Type-B device per seat. On loss, quarantine through all-up.
use super::*;
use evdev::{SynchronizationCode, raw_stream::RawDevice};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use smithay::input::touch::{DownEvent, MotionEvent, TouchHandle, UpEvent};

#[derive(Default, Clone)]
struct Contact {
    next: Option<i32>,
    active: Option<i32>,
    xy: [i32; 2],
    moved: bool,
    last: Option<MotionEvent>,
}
struct Device {
    raw: RawDevice,
    axes: [(i32, i32); 2],
    slot: usize,
    contacts: Vec<Contact>,
    dropped: bool,
    button: Option<i32>,
}
fn normalized(axes: &[(i32, i32); 2], c: &Contact) -> [f64; 2] {
    std::array::from_fn(|k| {
        let (a, b) = axes[k];
        (f64::from(c.xy[k]) - f64::from(a)) / (f64::from(b) - f64::from(a))
    })
}
impl Device {
    fn open() -> Result<Option<Self>> {
        let Some((path, raw)) = evdev::raw_stream::enumerate().find(|(_, d)| {
            d.supported_absolute_axes().is_some_and(|a| {
                a.contains(Axis::ABS_MT_SLOT) && a.contains(Axis::ABS_MT_TRACKING_ID)
            }) && d
                .supported_keys()
                .is_some_and(|k| k.contains(KeyCode::BTN_TOUCH))
        }) else {
            return Ok(None);
        };
        let mut axes = [(0, 0); 2];
        let mut slots = 0;
        let mut slot = 0;
        for (axis, a) in raw.get_absinfo()? {
            match axis {
                Axis::ABS_MT_POSITION_X => axes[0] = (a.minimum(), a.maximum()),
                Axis::ABS_MT_POSITION_Y => axes[1] = (a.minimum(), a.maximum()),
                Axis::ABS_MT_SLOT => {
                    slots = a.maximum().saturating_add(1);
                    slot = a.value() as usize;
                }
                _ => {}
            }
        }
        if !(2..=128).contains(&slots) || slot >= slots as usize || axes.iter().any(|(a, b)| a >= b)
        {
            return Err("invalid touch capabilities".into());
        }
        fcntl_setfl(&raw, fcntl_getfl(&raw)? | OFlags::NONBLOCK)?;
        #[cfg(not(feature = "mobile-probe"))]
        let raw = {
            let mut raw = raw;
            raw.grab()?;
            raw
        };
        #[cfg(feature = "mobile-probe")]
        eprintln!(
            "M0 mt device={} slots={slots} axes={axes:?}",
            path.display()
        );
        eprintln!("M1 attached {} slots={slots}", path.display());
        Ok(Some(Self {
            raw,
            axes,
            slot,
            contacts: vec![Contact::default(); slots as usize],
            dropped: false,
            button: None,
        }))
    }
    fn held(&self) -> io::Result<bool> {
        Ok(self.raw.get_key_state()?.contains(KeyCode::BTN_TOUCH))
    }
}
// evdev defaults to CLOCK_REALTIME. Use it only to measure the age of
// queued events. Keep timers in the seat's wrapping monotonic time domain.
fn sample_time(now: u32, previous: u32, age: Duration) -> u32 {
    let elapsed = now.wrapping_sub(previous);
    let lag = if age <= Duration::from_secs(5) {
        age.as_millis() as u32
    } else {
        0
    };
    now.wrapping_sub(lag.min(elapsed))
}

pub struct Touch {
    scanout: scanout::Scanout,
    last_sample: u32,
    tracking: Option<(gesture::Gesture, (f64, f64))>,
    handle: TouchHandle<State>,
    buttons: Vec<i32>,
    device: Option<Device>,
    retry: Instant,
    blocked: bool,
    target: Option<WlSurface>,
}
impl Touch {
    pub fn new(seat: &mut Seat<State>, scanout: scanout::Scanout) -> Self {
        Self {
            scanout,
            last_sample: 0,
            tracking: None,
            handle: seat.add_touch(),
            buttons: vec![],
            device: None,
            retry: Instant::now(),
            blocked: false,
            target: None,
        }
    }
    pub fn buttons(&mut self) -> impl Iterator<Item = i32> + '_ {
        self.buttons.drain(..)
    }
    pub fn cancel(&mut self, s: &mut State) {
        self.tracking = None;
        if s.nav.indicator.take().is_some() {
            s.dirty = true;
        }
        self.buttons.clear();
        if let Some(surface) = self.target.take() {
            // Smithay 0.7.1 skips already framed slots in cancel(). Mark each
            // active slot pending with its last delivered position, then cancel
            // the whole batch without another frame or a synthetic up.
            if surface.is_alive() {
                if let Some(d) = &self.device {
                    for event in d.contacts.iter().filter_map(|c| c.last.as_ref()) {
                        self.handle
                            .motion(s, Some((surface.clone(), (0., 0.).into())), event);
                    }
                }
            }
            self.handle.cancel(s);
            eprintln!("M1 cancel");
        }
        if let Some(d) = &mut self.device {
            d.button = None;
            self.blocked |= d
                .contacts
                .iter()
                .any(|c| c.next.is_some() || c.active.is_some());
            for c in &mut d.contacts {
                c.active = None;
                c.last = None;
            }
        }
    }
    pub fn detach(&mut self, s: &mut State) {
        self.cancel(s);
        self.device = None;
        eprintln!("M1 detached");
    }
    pub fn drain(&mut self, s: &mut State, time: u32) {
        if self.device.is_none() && Instant::now() >= self.retry {
            self.retry = Instant::now() + Duration::from_millis(300);
            match Device::open() {
                Ok(Some(d)) => {
                    self.blocked = d.held().unwrap_or(true);
                    self.device = Some(d);
                }
                Ok(None) => {}
                Err(e) => eprintln!("touch open {e}"),
            }
        }
        let Some(d) = self.device.as_mut() else {
            return;
        };
        let batch = match d.raw.fetch_events() {
            Ok(events) => events.collect::<Vec<_>>(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => vec![],
        };
        if batch.is_empty() {
            self.detach(s);
            return;
        }
        let wall = std::time::SystemTime::now();
        for e in batch {
            let age = wall.duration_since(e.timestamp()).unwrap_or_default();
            self.last_sample = sample_time(time, self.last_sample, age);
            self.event(s, self.last_sample, e.destructure());
        }
    }
    #[cfg(feature = "touch-test")]
    pub fn inject_loss(&mut self, s: &mut State, time: u32) {
        let event = evdev::InputEvent::new(
            evdev::EventType::SYNCHRONIZATION.0,
            SynchronizationCode::SYN_DROPPED.0,
            0,
        );
        self.event(s, time, event.destructure());
    }
    fn lost(&mut self, s: &mut State) {
        self.cancel(s);
        if let Some(d) = self.device.as_mut() {
            d.dropped = true;
        }
        self.blocked = true;
        eprintln!("M1 desync");
    }
    fn event(&mut self, s: &mut State, time: u32, e: EventSummary) {
        let Some(d) = self.device.as_mut() else {
            return;
        };
        if d.dropped {
            if matches!(
                e,
                EventSummary::Synchronization(_, SynchronizationCode::SYN_REPORT, _)
            ) {
                d.dropped = false;
                d.contacts.fill(Contact::default());
                self.blocked = d.held().unwrap_or(true);
                if let Ok(mut axes) = d.raw.get_absinfo() {
                    if let Some((_, a)) = axes.find(|(k, _)| *k == Axis::ABS_MT_SLOT) {
                        d.slot = (a.value() as usize).min(d.contacts.len() - 1);
                    }
                }
            }
            return;
        }
        match e {
            // QEMU 10 can route absolute axes to the tablet but BTN_LEFT to
            // its MT device. Only accept isolated button frames from that model.
            EventSummary::Key(_, KeyCode::BTN_LEFT, v @ (0 | 1))
                if d.raw.name() == Some("QEMU Virtio MultiTouch") =>
            {
                d.button = Some(v)
            }
            EventSummary::AbsoluteAxis(_, Axis::ABS_MT_SLOT, i) => {
                if i as usize >= d.contacts.len() {
                    self.lost(s);
                } else {
                    d.slot = i as usize;
                }
            }
            EventSummary::AbsoluteAxis(_, Axis::ABS_MT_TRACKING_ID, id) => {
                d.contacts[d.slot].next = (id >= 0).then_some(id)
            }
            EventSummary::AbsoluteAxis(
                _,
                a @ (Axis::ABS_MT_POSITION_X | Axis::ABS_MT_POSITION_Y),
                v,
            ) => {
                let c = &mut d.contacts[d.slot];
                c.xy[usize::from(a == Axis::ABS_MT_POSITION_Y)] = v;
                c.moved = true;
            }
            EventSummary::Synchronization(_, SynchronizationCode::SYN_DROPPED, _) => self.lost(s),
            EventSummary::Synchronization(_, SynchronizationCode::SYN_REPORT, _) => {
                self.frame(s, time)
            }
            _ => {}
        }
    }
    pub fn tick(&mut self, s: &mut State, time: u32) {
        if let Some((gesture, point)) = &mut self.tracking {
            if let Some(action) = gesture.update(*point, time, false) {
                self.cancel(s);
                s.navigate(action);
            }
        }
    }

    fn arbitrate(&mut self, s: &mut State, time: u32) -> bool {
        let d = self.device.as_ref().unwrap();
        if self.blocked || !s.nav.unlocked || s.active().is_none() {
            return false;
        }
        let mut held = d.contacts.iter().filter(|c| c.next.is_some());
        let first = held.next();
        let multi = held.next().is_some();
        let point = first.map(|c| s.layout.local(self.scanout.touch(normalized(&d.axes, c))));
        let pressed = first.is_some();
        if self.tracking.is_none() {
            let Some(p) = point else { return false };
            self.tracking = Some((
                gesture::Gesture::start(s.layout, p, time, s.nav.buttons, s.contextual(p)),
                p,
            ));
        }
        let (mut gesture, old) = self.tracking.take().unwrap();
        if multi {
            gesture.multiple();
        }
        let location = point.unwrap_or(old);
        let action = gesture.update(location, time, first.is_none());
        let indicator = if first.is_some() {
            gesture.indicator()
        } else {
            None
        };
        if s.nav.indicator != indicator {
            s.dirty = true;
            s.nav.indicator = indicator;
        }
        let owned = gesture.owns();
        if owned && self.target.is_some() {
            self.cancel(s);
            self.blocked = false;
            s.nav.indicator = indicator;
        }
        if let Some(action) = action {
            self.blocked = pressed;
            s.navigate(action);
        } else if pressed {
            self.tracking = Some((gesture, location));
        }
        owned
    }

    fn frame(&mut self, s: &mut State, time: u32) {
        if self.scanout == scanout::Scanout::Waffle
            && self.device.as_ref().is_some_and(|d| {
                d.contacts.iter().any(|c| {
                    c.next.is_some()
                        && !(0.0..=1.0).contains(&self.scanout.touch(normalized(&d.axes, c))[1])
                })
            })
        {
            self.cancel(s);
            return;
        }
        if self.arbitrate(s, time) {
            return;
        }
        let d = self.device.as_mut().unwrap();
        let button = d.button.take();
        let held = d.contacts.iter().any(|c| c.next.is_some());
        if self.blocked || s.active().is_none() {
            self.blocked = held || d.held().unwrap_or(true);
            return;
        }
        if !held && self.target.is_none() {
            if let Some(v) = button {
                self.buttons.push(v);
            }
        }
        if self.target.is_none() && held {
            self.target = s.active().cloned();
        }
        let focus = self
            .target
            .clone()
            .map(|surface| (surface, (0., 0.).into()));
        for (i, c) in d.contacts.iter_mut().enumerate() {
            let slot = Some(i as u32).into();
            let location = s
                .layout
                .local(self.scanout.touch(normalized(&d.axes, c)))
                .into();
            if c.active != c.next {
                #[cfg(feature = "mobile-probe")]
                if let Some(old) = c.active {
                    eprintln!("M0 ev up {i} tracking={old} ms={time}");
                }
                #[cfg(feature = "mobile-probe")]
                if let Some(id) = c.next {
                    eprintln!("M0 ev down {i} tracking={id} ms={time}");
                }
                if c.active.is_some() {
                    self.handle.up(
                        s,
                        &UpEvent {
                            slot,
                            serial: SERIAL_COUNTER.next_serial(),
                            time,
                        },
                    );
                }
                if c.next.is_some() {
                    self.handle.down(
                        s,
                        focus.clone(),
                        &DownEvent {
                            slot,
                            location,
                            serial: SERIAL_COUNTER.next_serial(),
                            time,
                        },
                    );
                }
                c.active = c.next;
            } else if c.moved && c.active.is_some() {
                #[cfg(feature = "mobile-probe")]
                eprintln!("M0 ev move {i} ms={time}");
                self.handle.motion(
                    s,
                    focus.clone(),
                    &MotionEvent {
                        slot,
                        location,
                        time,
                    },
                );
            }
            c.last = c.active.map(|_| MotionEvent {
                slot,
                location,
                time,
            });
            c.moved = false;
        }
        self.handle.frame(s);
        if !held {
            self.target = None;
        }
    }
}

#[test]
fn queued_release_preserves_short_swipe() {
    let l = Layout::default();
    let mut g = gesture::Gesture::start(l, (180., 710.), 980, false, false);
    let end = (180., 600.);
    assert_eq!(g.update(end, 1000, false), None);
    let up = sample_time(1341, 1000, Duration::from_millis(306));
    assert_eq!(up, 1035);
    assert_eq!(g.update(end, up, true), Some(Action::Home));
    assert_eq!(sample_time(1341, 1035, Duration::from_millis(400)), 1035);
    assert_eq!(
        sample_time(10, u32::MAX - 20, Duration::from_millis(12)),
        u32::MAX - 1
    );
}
