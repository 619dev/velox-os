use super::*;
use std::collections::BTreeMap;
use velox_session::{multi, task};

#[derive(Default)]
pub(super) struct Switcher {
    parked: BTreeMap<u32, (ToplevelSurface, lifecycle::Lease)>,
    pending: Option<(Instant, u32, bool)>,
    pub target: Option<u32>,
    started: Option<Instant>,
    cards: Vec<(usize, u32)>,
    trim: u64,
    pub dark: bool,
    pub font: u32,
    sampled: Option<Instant>,
    conserve: bool,
    images: BTreeMap<u32, (u64, Vec<u8>)>,
}
impl State {
    pub fn select(&mut self, slot: u32, dark: bool) {
        if !multi()
            || !self.nav.unlocked
            || self.nav.locking
            || slot > if velox_session::web() { 3 } else { 2 }
        {
            return;
        }
        let replaced = self.switcher.pending.is_some() || self.switcher.started.is_some();
        self.switcher.pending = Some((Instant::now(), slot, dark));
        self.lease.resume = false;
        self.nav.hidden = true;
        self.nav.pending = None;
        self.dirty = true;
        self.barrier = true;
        eprintln!("M6 select slot={slot} replaced={replaced}");
    }
    pub fn cancel_switch(&mut self) {
        self.switcher.pending = None;
        if let Some(slot) = self.switcher.target.take() {
            self.close_slot(slot);
        }
        self.switcher.started = None;
    }
    fn close_slot(&mut self, id: u32) {
        if let Ok(r) = task(&format!("status {id}")) {
            let parts: Vec<_> = r.split_ascii_whitespace().collect();
            if let ["OK", _, epoch, seq, ..] = parts.as_slice() {
                let _ = task(&format!("close {id} {epoch} {seq}"));
            }
        }
        self.switcher.parked.remove(&id);
        self.switcher.images.remove(&id);
        if self.lease.slot == id {
            self.window = None;
            self.top = None;
            self.lease = Default::default();
            self.nav.hidden = true;
        }
    }
    pub fn command(&mut self, code: u32) {
        if !multi() || !self.nav.unlocked || self.nav.locking {
            return;
        }
        match code {
            100..=103 => self.select(code % 10, self.switcher.dark),
            110..=113 if self.nav.overlay == Some(gesture::Action::Recent) => {
                let id = code % 10;
                if self.switcher.cards.iter().any(|(_, slot)| *slot == id) {
                    self.close_slot(id);
                    self.notify(false, 2, 0);
                    self.dirty = true;
                }
            }
            200 | 201 => {
                self.switcher.dark = code == 201;
                self.switcher.cards.clear();
            }
            202..=204 => self.switcher.font = code - 202,
            210..=225 => self
                .switcher
                .cards
                .push((((code - 210) / 4) as usize, (code - 210) % 4)),
            _ => {}
        }
    }
    pub fn switch(&mut self) {
        if !multi() {
            return;
        }
        if !self.nav.unlocked || self.nav.locking {
            self.switcher = Default::default();
            self.lease = Default::default();
            self.top = None;
            self.window = None;
            return;
        }
        self.switcher
            .parked
            .retain(|_, (t, _)| t.wl_surface().is_alive());
        let live = self.top.as_ref().map(|_| self.lease.slot);
        let switcher = &mut self.switcher;
        switcher
            .images
            .retain(|id, _| Some(*id) == live || switcher.parked.contains_key(id));
        switcher.check_memory();
        if self
            .switcher
            .started
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(10))
        {
            self.cancel_switch();
            self.navigate(gesture::Action::Home);
            return;
        }
        let Some((at, slot, dark)) = self.switcher.pending else {
            return;
        };
        if at.elapsed() < Duration::from_millis(110) || self.lease.front && self.top.is_some() {
            return;
        }
        self.switcher.pending = None;
        if let Some(id) = self.switcher.target.take() {
            self.close_slot(id);
        }
        if let Some(top) = self.top.take() {
            self.switcher
                .parked
                .insert(self.lease.slot, (top, std::mem::take(&mut self.lease)));
        }
        self.window = None;
        self.switcher.started = Some(Instant::now());
        self.nav.overlay = None;
        self.nav.hidden = true;
        self.notify(false, 1, 0);
        let theme = if dark { "dark" } else { "light" };
        let response = task(&format!("launch {slot} {theme}")).unwrap_or_default();
        match response.as_str() {
            "OK STARTED" => {
                self.switcher.target = Some(slot);
                self.switcher.images.remove(&slot);
            }
            "ERR BUSY" if self.switcher.parked.contains_key(&slot) => {
                let (top, mut lease) = self.switcher.parked.remove(&slot).unwrap();
                lease.resume = true;
                self.top = Some(top);
                self.lease = lease;
            }
            _ => {
                self.switcher.started = None;
                let action = if response == "ERR PRESSURE" { 40 } else { 41 };
                self.notify(false, action, 0);
            }
        }
        self.dirty = true;
        self.barrier = true;
    }
    pub fn frame_ready(&mut self) {
        if multi() && self.switcher.started.take().is_some() {
            self.switcher.target = None;
            if self.lease.slot == 3 {
                self.notify(true, 32 + self.switcher.font, 0);
            }
            eprintln!(
                "M6 foreground slot={} epoch={}",
                self.lease.slot, self.lease.epoch
            );
        }
    }
}
impl Switcher {
    pub fn replacing(&self) -> bool {
        self.pending.is_some()
    }
    // Give the compositor a margin of four 32 MiB load steps before the
    // supervisor starts removing frozen instances. No synchronous IPC.
    fn check_memory(&mut self) {
        if self
            .sampled
            .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
        {
            return;
        }
        self.sampled = Some(Instant::now());
        let available = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
            s.lines()
                .find(|r| r.starts_with("MemAvailable:"))?
                .split_whitespace()
                .nth(1)?
                .parse::<usize>()
                .ok()
        });
        if available.is_none_or(|k| k < 1408 * 1024) {
            self.conserve = true;
            self.images.clear();
        } else if available.is_some_and(|k| k >= 1536 * 1024) {
            self.conserve = false;
        }
    }
    #[cfg(feature = "touch-test")]
    pub fn trim(&mut self) {
        self.images.clear();
    }

    // Only the central app content is eligible. Exclude the status strip, seat
    // cursor, navigation area and every frame from the text editor.
    pub fn present(
        &mut self,
        bytes: &[u8],
        layout: Layout,
        nav: &Navigation,
        app: Option<(u32, u64)>,
    ) -> Option<Vec<u8>> {
        if !multi() {
            return None;
        }
        if nav.locking || !nav.unlocked {
            self.images.clear();
            return None;
        }
        let (width, height) = layout.size();
        let w = width as usize;
        if let Some((id, epoch)) = app {
            if matches!(id, 1 | 2)
                && !self.conserve
                && nav.overlay.is_none()
                && nav.transition.is_none()
                && nav.indicator.is_none()
            {
                let mut pixels = Vec::with_capacity(112 * 168 * 4);
                for y in 0..168 {
                    for x in 0..112 {
                        let offset = 4
                            * ((180 + y * (height as usize - 360) / 168) * w
                                + 48
                                + x * (w - 96) / 112);
                        pixels.extend_from_slice(&bytes[offset..offset + 4]);
                    }
                }
                self.images.insert(id, (epoch, pixels));
                eprintln!("M6 preview slot={id} epoch={epoch}");
            }
            return None;
        }
        if nav.overlay != Some(gesture::Action::Recent) || self.cards.is_empty() {
            return None;
        }
        let list = task("list").ok()?;
        let mut rows = list.split_whitespace();
        if rows.next() != Some("OK") {
            return None;
        }
        let trim = rows.next()?.parse().ok()?;
        if self.trim != trim {
            self.trim = trim;
            self.images.clear();
        }
        let mut frame = bytes.to_vec();
        for (i, id) in &self.cards {
            let Some((epoch, pixels)) = self.images.get(id) else {
                continue;
            };
            if !rows.clone().any(|r| {
                r.starts_with(&format!("{id}:{epoch}:"))
                    && !r.ends_with("Reclaimed")
                    && !r.ends_with("Failed")
            }) {
                continue;
            }
            let (left, top) = if layout.wide() {
                (
                    48 + i * ((w - 48) / self.cards.len().max(3)),
                    244.min(height as usize - 426),
                )
            } else {
                (
                    48,
                    if self.cards.len() > 3 {
                        194 + i * 220
                    } else {
                        294 + i * 252
                    },
                )
            };
            for y in 0..168 {
                let pos = 4 * ((top + y) * w + left);
                frame[pos..pos + 448].copy_from_slice(&pixels[y * 448..(y + 1) * 448]);
            }
        }
        Some(frame)
    }
}
