use super::*;
use gesture::{Action, button};

#[derive(Default)]
pub struct Navigation {
    pub unlocked: bool,
    pub rotation: bool,
    pub reduce: bool,
    pub locking: bool,
    pub launcher: bool,
    pub icon: [i32; 4],
    pub hidden: bool,
    pub overlay: Option<Action>,
    pub buttons: bool,
    pub indicator: Option<(Action, f64)>,
    pub pointer: Option<Action>,
    pub pending: Option<(u32, Instant)>,
    pub transition: Option<(Instant, Duration)>,
}

impl State {
    pub fn notify(&self, app: bool, action: u32, serial: u32) {
        for channel in self.channels.iter().filter(|c| c.is_alive()) {
            if channel.client().and_then(|c| {
                c.get_data::<Peer>()
                    .filter(|p| !p.ime && (!p.application || p.slot == self.lease.slot))
                    .map(|p| p.application)
            }) == Some(app)
            {
                channel.navigate(action, serial);
            }
        }
    }
    pub fn back_result(&mut self, serial: u32) {
        self.check_navigation();
        if self.nav.pending.is_some_and(|(id, _)| id == serial) {
            self.nav.pending = None;
            self.navigate(Action::Home);
        }
    }
    pub fn check_navigation(&mut self) {
        if self
            .nav
            .pending
            .is_some_and(|(_, t)| t.elapsed() >= Duration::from_millis(300))
        {
            eprintln!("M2 back timeout unresponsive");
            self.navigate(Action::Home);
        }
        if let Some((t, duration)) = self.nav.transition {
            self.dirty = true;
            if t.elapsed() >= duration {
                self.nav.transition = None;
            }
        }
    }
    pub fn navigate(&mut self, action: Action) {
        use Action::*;
        if !self.nav.unlocked {
            return;
        }
        if action == Back && self.nav.overlay.is_none() && self.active().is_some_and(is_app) {
            if self.nav.pending.is_none() {
                let serial = SERIAL_COUNTER.next_serial().into();
                self.nav.pending = Some((serial, Instant::now()));
                self.notify(true, 0, serial);
                eprintln!("M2 back request {serial}");
            }
            return;
        }
        self.nav.pending = None;
        match action {
            Buttons => {
                self.notify(false, 8, 0);
                return;
            }
            Home => {
                self.cancel_switch();
                self.nav.overlay = None;
                self.lease.resume = false;
                self.nav.hidden = true;
                self.notify(false, 1, 0);
            }
            Back => {
                self.nav.overlay = None;
                self.notify(false, 0, 0);
            }
            Resume => {
                if velox_session::managed() && self.nav.hidden && self.top.is_some() {
                    self.lease.resume = true;
                    return;
                }
                if self.window.is_none() {
                    return;
                }
                self.nav.hidden = false;
                self.nav.overlay = None;
                self.notify(false, 1, 0);
            }
            Recent | Panel | Context => {
                self.nav.overlay = Some(action);
                self.notify(
                    false,
                    match action {
                        Recent => 2,
                        Panel => 3,
                        _ => 4,
                    },
                    0,
                );
            }
        }
        let duration = if self.nav.reduce {
            80
        } else if matches!(action, Home | Resume) {
            240
        } else {
            160
        };
        self.nav.transition = Some((Instant::now(), Duration::from_millis(duration)));
        self.dirty = true;
        self.barrier = true;
        eprintln!(
            "M2 action={action:?} buttons={} app={}",
            self.nav.buttons,
            self.active().is_some_and(is_app)
        );
    }
    pub fn pointer_action(&mut self, xy: [f64; 2], pressed: bool) -> bool {
        let hit = button(self.layout, xy.into()).filter(|_| self.nav.buttons && self.nav.unlocked);
        if pressed {
            self.nav.pointer = hit;
            return hit.is_some();
        }
        if let Some(action) = self.nav.pointer.take() {
            if hit == Some(action) {
                self.navigate(action);
            }
            return true;
        }
        false
    }
    pub fn contextual(&self, (x, y): (f64, f64)) -> bool {
        if self.nav.overlay.is_some() || !self.nav.launcher && !self.active().is_some_and(is_app) {
            return false;
        }
        let (x, y) = (x * 2., y * 2.);
        if self.active().is_some_and(is_app) {
            let (cx, top) = self.layout.counter();
            (x - f64::from(cx)).abs() < 296. && (0.0..112.).contains(&(y - f64::from(top)))
        } else {
            let [l, t, w, h] = self.nav.icon;
            (f64::from(l)..f64::from(l + w)).contains(&x)
                && (f64::from(t)..f64::from(t + h)).contains(&y)
        }
    }
}
