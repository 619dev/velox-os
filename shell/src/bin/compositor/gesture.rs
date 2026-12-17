//! One recognizer per seat. Time comes from the compositor's monotonic clock.
use super::Layout;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Back,
    Home,
    Recent,
    Panel,
    Context,
    Buttons,
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Zone {
    Bottom,
    Top,
    Left,
    Right,
    Control,
    Content,
    Button(Action),
}

type Point = (f64, f64);

pub fn button(l: Layout, (x, y): Point) -> Option<Action> {
    if y < f64::from(l.height - 48) {
        return None;
    }
    if [l.width / 3, 2 * l.width / 3]
        .into_iter()
        .any(|edge| (x - f64::from(edge)).abs() < 4.)
    {
        return None;
    }
    match (x * 3. / f64::from(l.width)) as i32 {
        0 => Some(Action::Back),
        1 => Some(Action::Home),
        2 => Some(Action::Recent),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Phase {
    Candidate,
    Client,
    System,
    Cancelled,
    Finished,
}

#[derive(Debug)]
pub struct Gesture {
    zone: Zone,
    start: Point,
    anchor: Point,
    since: u32,
    armed: bool,
    pub phase: Phase,
    pub progress: f64,
}

fn distance(a: Point, b: Point) -> f64 {
    (a.0 - b.0).hypot(a.1 - b.1)
}

impl Gesture {
    pub fn start(l: Layout, p: Point, time: u32, buttons: bool, control: bool) -> Self {
        let (x, y) = p;
        let zone = if let Some(action) = button(l, p).filter(|_| buttons) {
            Zone::Button(action)
        } else if buttons {
            Zone::Content
        } else if y >= f64::from(l.height - 24) {
            Zone::Bottom
        } else if y <= f64::from(l.safe[1]) {
            Zone::Top
        } else if x <= 16. {
            Zone::Left
        } else if x >= f64::from(l.width - 16) {
            Zone::Right
        } else {
            Zone::Content
        };
        let zone = if zone == Zone::Content && control {
            Zone::Control
        } else {
            zone
        };
        let phase = match zone {
            Zone::Content => Phase::Client,
            Zone::Button(_) => Phase::System,
            _ => Phase::Candidate,
        };
        Self {
            zone,
            start: p,
            anchor: p,
            since: time,
            armed: false,
            phase,
            progress: 0.,
        }
    }
    pub fn multiple(&mut self) {
        self.phase = if self.owns() {
            Phase::Cancelled
        } else {
            Phase::Client
        };
        self.progress = 0.;
    }
    pub fn owns(&self) -> bool {
        matches!(
            self.phase,
            Phase::System | Phase::Cancelled | Phase::Finished
        )
    }
    pub fn update(&mut self, p: Point, time: u32, release: bool) -> Option<Action> {
        if !matches!(self.phase, Phase::Candidate | Phase::System) {
            return None;
        }
        let dx = p.0 - self.start.0;
        let dy = p.1 - self.start.1;
        let action = match self.zone {
            Zone::Button(action) => {
                if distance(p, self.start) > 8. {
                    self.phase = Phase::Cancelled;
                    return None;
                }
                release.then_some(action)
            }
            Zone::Control => {
                if distance(p, self.start) > 8. {
                    self.phase = Phase::Client;
                    return None;
                }
                (time.wrapping_sub(self.since) >= 500).then_some(Action::Context)
            }
            Zone::Content => None,
            zone => {
                let ratio = match zone {
                    Zone::Bottom => -dy / 64.,
                    Zone::Top => dy / 48.,
                    Zone::Left if dx > 1.5 * dy.abs() => dx / 48.,
                    Zone::Right if -dx > 1.5 * dy.abs() => -dx / 48.,
                    _ => 0.,
                };
                self.progress = ratio.clamp(0., 1.);
                if ratio < 1. {
                    self.armed = false;
                    if release && self.owns() {
                        self.phase = Phase::Cancelled;
                    }
                    return None;
                }
                self.phase = Phase::System;
                if zone == Zone::Bottom {
                    if !self.armed || distance(p, self.anchor) > 8. {
                        self.anchor = p;
                        self.since = time;
                        self.armed = true;
                    }
                    if time.wrapping_sub(self.since) >= 300 {
                        Some(Action::Recent)
                    } else {
                        release.then_some(Action::Home)
                    }
                } else if release {
                    Some(if zone == Zone::Top {
                        Action::Panel
                    } else {
                        Action::Back
                    })
                } else {
                    None
                }
            }
        };
        if action.is_some() {
            self.phase = Phase::Finished;
        }
        action
    }
    pub fn indicator(&self) -> Option<(Action, f64)> {
        if self.progress < 0.1 || self.phase == Phase::Finished {
            return None;
        }
        Some((
            match self.zone {
                Zone::Bottom => Action::Home,
                Zone::Top => Action::Panel,
                Zone::Left | Zone::Right => Action::Back,
                _ => return None,
            },
            self.progress,
        ))
    }
}

#[cfg(any(test, feature = "touch-test"))]
pub fn verify() {
    use Action::*;
    let l = Layout::default();
    let h = f64::from(l.height);
    let w = f64::from(l.width);
    let top = f64::from(l.safe[1]);
    let start = |p| Gesture::start(l, p, 0, false, false);
    let swipe = |p, q| start(p).update(q, 10, true);
    for _ in 0..10 {
        for d in [-1., 0., 1.] {
            let inside = d <= 0.;
            let reached = d >= 0.;
            let bottom = (100., h - 24.);
            assert_eq!(
                swipe((100., h - 24. - d), (100., h - 120.)),
                inside.then_some(Home)
            );
            assert_eq!(swipe(bottom, (100., h - 88. - d)), reached.then_some(Home));
            assert_eq!(
                swipe((100., top + d), (100., top + 80.)),
                inside.then_some(Panel)
            );
            assert_eq!(
                swipe((100., top), (100., top + 48. + d)),
                reached.then_some(Panel)
            );
            for (edge, sign) in [(0., 1.), (w, -1.)] {
                let p = (edge + sign * 16., 120.);
                assert_eq!(
                    swipe((p.0 + sign * d, 120.), (p.0 + sign * 64., 120.)),
                    inside.then_some(Back)
                );
                assert_eq!(
                    swipe(p, (p.0 + sign * (48. + d), 120.)),
                    reached.then_some(Back)
                );
                assert_eq!(
                    swipe(p, (p.0 + sign * 60., 160. + d)),
                    (d < 0.).then_some(Back)
                );
            }
            for (drift, delay, ok) in [(8. + d, 300, inside), (8., (300. + d) as u32, reached)] {
                let mut g = start(bottom);
                assert_eq!(g.update((100., h - 100.), 10, false), None);
                let q = (100. + drift, h - 100.);
                assert_eq!(g.update(q, 10 + delay, false), ok.then_some(Recent));
                assert_eq!(g.update(q, 10 + delay, true), (!ok).then_some(Home));
                let mut c = Gesture::start(l, (100., 120.), 0, false, true);
                assert_eq!(
                    c.update((100. + drift, 120.), 200 + delay, true),
                    ok.then_some(Context)
                );
            }
        }
        assert_eq!(swipe((1., h - 1.), (150., h - 70.)), Some(Home));
        assert_eq!(swipe((1., 1.), (150., 60.)), Some(Panel));
        for taken in [false, true] {
            let mut g = start((1., 120.));
            if taken {
                g.update((90., 120.), 10, false);
            }
            g.multiple();
            assert_eq!(g.owns(), taken);
            assert_eq!(g.update((90., 120.), 20, true), None);
        }
        let mut g = start((1., 120.));
        g.update((90., 120.), 10, false);
        assert_eq!(g.update((1., 120.), 20, true), None);
        assert!(g.owns());
    }
    eprintln!("M2 matrix PASS rounds=10");
}

#[test]
fn navigation_boundaries() {
    verify();
}
