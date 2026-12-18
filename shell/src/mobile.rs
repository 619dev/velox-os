//! Full-screen mobile profile. Protocol units are logical, buffers use physical pixels.
use crate::{HEIGHT, WIDTH};
pub mod client {
    use wayland_client;
    pub mod __interfaces {
        wayland_scanner::generate_interfaces!("layout.xml");
    }
    use self::__interfaces::*;
    wayland_scanner::generate_client_code!("layout.xml");
}
pub mod server {
    use wayland_server;
    pub mod __interfaces {
        wayland_scanner::generate_interfaces!("layout.xml");
    }
    use self::__interfaces::*;
    wayland_scanner::generate_server_code!("layout.xml");
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub revision: u32,
    pub turn: u32,
    pub scale: i32,
    pub width: i32,
    pub height: i32,
    pub safe: [i32; 4],
    pub viewport_height: i32,
    pub keyboard: i32,
}
impl Default for Layout {
    fn default() -> Self {
        Self::new(1, 0, 0)
    }
}
impl Layout {
    pub fn new(revision: u32, turn: u32, keyboard: i32) -> Self {
        let (width, height) = if turn % 2 == 0 {
            (WIDTH / 2, HEIGHT / 2)
        } else {
            (HEIGHT / 2, WIDTH / 2)
        };
        let keyboard = keyboard.clamp(0, height);
        Self {
            revision,
            turn,
            scale: 2,
            width,
            height,
            safe: [16, 40, 16, (40 - keyboard).max(0)],
            viewport_height: height - keyboard,
            keyboard,
        }
    }
    pub fn size(self) -> (i32, i32) {
        (self.width * self.scale, self.height * self.scale)
    }
    pub fn wide(self) -> bool {
        self.width > self.height
    }
    pub fn map(self, [x, y]: [f64; 2], calibration: [f64; 6], origin: [f64; 2]) -> (f64, f64) {
        let [a, b, c, d, e, f] = calibration;
        let x1 = (a * x + b * y + c).clamp(0., 1.);
        let y1 = (d * x + e * y + f).clamp(0., 1.);
        let (u, v) = match self.turn {
            0 => (x1, y1),
            1 => (y1, 1. - x1),
            2 => (1. - x1, 1. - y1),
            _ => (1. - y1, x1),
        };
        let (w, h) = self.size();
        (
            u * f64::from(w - 1) / f64::from(self.scale) - origin[0],
            v * f64::from(h - 1) / f64::from(self.scale) - origin[1],
        )
    }
    pub fn local(self, p: [f64; 2]) -> (f64, f64) {
        self.map(p, [1., 0., 0., 0., 1., 0.], [0., 0.])
    }
    pub fn controls(self) -> (i32, i32) {
        let [left, _, right, bottom] = self.safe;
        let x = if self.wide() {
            self.width - right - 164
        } else {
            left + 164
        };
        (x * self.scale, (self.viewport_height - bottom) * self.scale)
    }
    pub fn counter(self) -> (i32, i32) {
        let (x, b) = self.controls();
        (x, if self.wide() { b - 400 } else { b - 360 })
    }
}
#[derive(Default)]
pub struct Tap {
    contacts: std::collections::HashSet<i32>,
    candidate: Option<(i32, f64, f64, usize)>,
    swipe: Option<(i32, f64, f64, usize, f64)>,
}
impl Tap {
    pub fn event(
        &mut self,
        event: wayland_client::protocol::wl_touch::Event,
        hit: impl Fn(f64, f64) -> Option<usize>,
    ) -> Option<usize> {
        use wayland_client::protocol::wl_touch::Event::*;
        match event {
            Down { id, x, y, .. } => {
                self.contacts.insert(id);
                self.candidate = if self.contacts.len() == 1 {
                    hit(x, y).map(|n| (id, x, y, n))
                } else {
                    None
                };
                self.swipe = self
                    .candidate
                    .filter(|(_, _, _, n)| {
                        velox_session::multi() && ((100..104).contains(n) || *n == 400)
                    })
                    .map(|(f, x, y, n)| (f, x, y, n, y));
            }
            Motion { id, x, y, .. } => {
                if let Some((finger, u, _, _, dy)) = &mut self.swipe {
                    if *finger != id || (x - *u).abs() > 34. {
                        self.swipe = None;
                    } else {
                        *dy = y;
                    }
                }
                if let Some((first, u, v, n)) = self.candidate {
                    if first != id || (x - u).hypot(y - v) > 8. || hit(x, y) != Some(n) {
                        self.candidate = None;
                    }
                }
            }
            Up { id, .. } => {
                self.contacts.remove(&id);
                if let Some((finger, _, from, n, to)) = self.swipe.take() {
                    if finger == id && self.contacts.is_empty() && (from - to).abs() >= 52. {
                        self.candidate = None;
                        if (100..104).contains(&n) && from > to {
                            return Some(n + 10);
                        }
                        if n == 400 {
                            return Some(if from > to { 401 } else { 402 });
                        }
                    }
                }
                if let Some((first, _, _, n)) = self.candidate.take() {
                    if first == id && self.contacts.is_empty() {
                        return Some(n);
                    }
                }
            }
            Cancel => *self = Self::default(),
            _ => {}
        }
        None
    }
}
#[macro_export]
macro_rules! mobile_client {
    ($state:ty,$click:ident) => {
        impl Dispatch<LayoutProxy, ()> for $state {
            fn event(
                s: &mut Self,
                _: &LayoutProxy,
                event: $crate::mobile::client::velox_layout_v1::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
                if let $crate::mobile::client::velox_layout_v1::Event::Navigate { action, serial } =
                    event
                {
                    s.navigate(action, serial);
                    return;
                }
                let $crate::mobile::client::velox_layout_v1::Event::Configure {
                    revision,
                    turn,
                    width,
                    height,
                    scale,
                    left,
                    top,
                    right,
                    bottom,
                    viewport_height,
                    keyboard,
                } = event
                else {
                    return;
                };
                s.layout = $crate::mobile::Layout {
                    revision,
                    turn,
                    width,
                    height,
                    scale,
                    safe: [left, top, right, bottom],
                    viewport_height,
                    keyboard,
                };
                s.pressed = None;
                s.tap = Default::default();
                s.dirty = true;
            }
        }
        impl Dispatch<wayland_client::protocol::wl_touch::WlTouch, ()> for $state {
            fn event(
                s: &mut Self,
                _: &wayland_client::protocol::wl_touch::WlTouch,
                event: wayland_client::protocol::wl_touch::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
                #[cfg(feature = "touch-test")]
                if !s.private_input() {
                    use wayland_client::protocol::wl_touch::Event::*;
                    let name = stringify!($state);
                    match &event {
                        Down { id, x, y, .. } => eprintln!("MT {name} down {id} {x:.3} {y:.3}"),
                        Motion { id, x, y, .. } => eprintln!("MT {name} move {id} {x:.3} {y:.3}"),
                        Up { id, .. } => eprintln!("MT {name} up {id}"),
                        Cancel => eprintln!("MT {name} cancel"),
                        _ => {}
                    }
                }
                #[cfg(feature = "mobile-probe")]
                if !s.private_input() {
                    // The original M0 comparison uses display pixels, not surface units.
                    use wayland_client::protocol::wl_touch::Event::*;
                    match &event {
                        Down { id, x, y, .. } => {
                            eprintln!("M0 wl down {id} {:.0} {:.0}", 2. * x, 2. * y)
                        }
                        Motion { id, x, y, .. } => {
                            eprintln!("M0 wl move {id} {:.0} {:.0}", 2. * x, 2. * y)
                        }
                        Up { id, .. } => eprintln!("M0 wl up {id}"),
                        _ => {}
                    }
                }
                match &event {
                    wayland_client::protocol::wl_touch::Event::Down { x, y, .. } => {
                        s.feedback(s.hit_at(((*x * 2.) as i32, (*y * 2.) as i32)))
                    }
                    wayland_client::protocol::wl_touch::Event::Cancel
                    | wayland_client::protocol::wl_touch::Event::Up { .. } => s.feedback(None),
                    _ => {}
                }
                let mut tap = std::mem::take(&mut s.tap);
                let action = tap.event(event, |x, y| s.hit_at(((x * 2.) as i32, (y * 2.) as i32)));
                s.tap = tap;
                if let Some(n) = action {
                    #[cfg(feature = "touch-test")]
                    if !s.private_input() {
                        eprintln!("TAP {} {n}", stringify!($state));
                    }
                    s.$click(n);
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use wayland_client::protocol::wl_touch::Event;
    #[test]
    fn nine_points_at_four_rotations() {
        for turn in 0..4 {
            let l = Layout::new(7, turn, 0);
            for u in [0., 0.5, 1.] {
                for v in [0., 0.5, 1.] {
                    let raw = match turn {
                        0 => [u, v],
                        1 => [1. - v, u],
                        2 => [1. - u, 1. - v],
                        _ => [v, 1. - u],
                    };
                    let (x, y) = l.local(raw);
                    assert!((x - u * f64::from(l.width)).abs() <= 0.5);
                    assert!((y - v * f64::from(l.height)).abs() <= 0.5);
                }
            }
        }
    }
    #[test]
    fn calibration_precedes_rotation_and_origin() {
        let l = Layout::new(9, 1, 120);
        assert_eq!(
            l.map([0., 1.], [-1., 0., 1., 0., 1., 0.], [10., 5.]),
            (709.5, -5.)
        );
        assert_eq!(l.viewport_height, 240);
        assert_eq!(l.safe, [16, 40, 16, 0]);
        assert_eq!(Layout::new(10, 1, 12).safe[3], 28);
    }
    #[test]
    fn controls_inside_safe_area() {
        for turn in 0..4 {
            let l = Layout::new(1, turn, 0);
            let (x, b) = l.controls();
            assert!(x - 328 >= l.safe[0] * 2 && x + 328 <= (l.width - l.safe[2]) * 2);
            let (_, top) = l.counter();
            assert!(top - 8 >= l.safe[1] * 2 && top + 264 <= b);
            assert!(b <= (l.viewport_height - l.safe[3]) * 2);
        }
    }
    #[test]
    fn cancelled_contacts_cannot_activate() {
        let mut tap = Tap::default();
        tap.contacts.insert(2);
        tap.candidate = Some((2, 10., 10., 0));
        tap.event(Event::Cancel, |_, _| Some(0));
        assert_eq!(
            tap.event(
                Event::Up {
                    serial: 2,
                    time: 10,
                    id: 2
                },
                |_, _| Some(0)
            ),
            None
        );
    }
}
