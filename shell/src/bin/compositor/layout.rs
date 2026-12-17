use super::*;
use velox_shell::mobile::server::velox_layout_v1::{Request, VeloxLayoutV1};
use wayland_server::{DataInit, Dispatch, DisplayHandle, GlobalDispatch, New};

pub(super) fn publish(channel: &VeloxLayoutV1, l: Layout) {
    let [left, top, right, bottom] = l.safe;
    channel.configure(
        l.revision,
        l.turn,
        l.width,
        l.height,
        l.scale,
        left,
        top,
        right,
        bottom,
        l.viewport_height,
        l.keyboard,
    );
}
impl GlobalDispatch<VeloxLayoutV1, ()> for State {
    fn bind(
        s: &mut Self,
        _: &DisplayHandle,
        _: &Client,
        new: New<VeloxLayoutV1>,
        _: &(),
        init: &mut DataInit<'_, Self>,
    ) {
        let channel = init.init(new, ());
        publish(&channel, s.layout);
        s.channels.push(channel);
    }
}
impl Dispatch<VeloxLayoutV1, ()> for State {
    fn request(
        s: &mut Self,
        c: &Client,
        _: &VeloxLayoutV1,
        r: Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        let Some(peer) = c.get_data::<Peer>() else {
            return;
        };
        if peer.ime {
            return;
        }
        match r {
            Request::InputKey { key, before } if peer.application => s.input_key(c, key, before),
            Request::Ack { revision } => peer.ack.store(revision, Ordering::Release),
            // Locked repaints (including press feedback) must not cancel the
            // unlock contact. Cancel only when crossing the lock boundary.
            Request::LockBarrier if !peer.application && (s.nav.unlocked || s.nav.locking) => {
                s.barrier = true;
                s.nav = Navigation::default();
            }
            Request::DesktopState { locked, launcher } if !peer.application => {
                s.nav.unlocked = locked == 0;
                s.nav.launcher = launcher != 0;
            }
            Request::Icon { x, y, w, h } if !peer.application => s.nav.icon = [x, y, w, h],
            Request::Preferences {
                buttons,
                rotation,
                reduce,
            } if !peer.application => {
                if s.nav.buttons != (buttons != 0) {
                    s.nav.buttons = buttons != 0;
                    eprintln!("M2 action=Buttons buttons={}", s.nav.buttons);
                }
                s.nav.rotation = rotation != 0;
                s.nav.reduce = reduce != 0;
            }
            Request::Resume if !peer.application => s.navigate(Action::Resume),
            Request::Handled { serial }
                if peer.application
                    && s.active().and_then(Resource::client).as_ref() == Some(c)
                    && s.nav.pending.is_some_and(|(id, _)| id == serial) =>
            {
                s.nav.pending = None;
            }
            Request::BackResult { serial }
                if peer.application
                    && s.window.as_ref().and_then(|w| w.client()).as_ref() == Some(c) =>
            {
                s.back_result(serial)
            }
            Request::SystemAction { action } if !peer.application => match action {
                0 => s.navigate(Action::Back),
                1 => s.navigate(Action::Home),
                2 => s.navigate(Action::Recent),
                3 => s.navigate(Action::Buttons),
                4 => s.navigate(Action::Context),
                5 => s.navigate(Action::Panel),
                _ => s.command(action),
            },
            _ => {}
        }
    }
}
impl State {
    pub fn rotate(&mut self) {
        self.input.focus(None);
        self.layout = Layout::new(
            self.layout.revision.wrapping_add(1).max(1),
            (self.layout.turn + 1) % 4,
            0,
        );
        self.channels.retain(|c| c.is_alive());
        for c in &self.channels {
            publish(c, self.layout);
        }
        if let Some(top) = &self.top {
            top.with_pending_state(|st| {
                st.size = Some((self.layout.width, self.layout.height).into())
            });
            top.send_configure();
        }
        self.surface = None;
        self.window = None;
        self.dirty = true;
        eprintln!(
            "M1 rotate rev={} turn={}",
            self.layout.revision, self.layout.turn
        );
    }
}
pub fn present(out: &mut kms::Output, bytes: &[u8], layout: Layout) -> Result<()> {
    if layout.turn == 0 {
        return out.present(bytes);
    }
    let mut data = vec![0; bytes.len()];
    let (w, h) = (WIDTH as usize, HEIGHT as usize);
    for (i, pixel) in data.chunks_exact_mut(4).enumerate() {
        let (x, y) = (i % w, i / w);
        let src = match layout.turn {
            1 => (w - 1 - x) * h + y,
            2 => w * h - 1 - i,
            _ => x * h + h - 1 - y,
        } * 4;
        pixel.copy_from_slice(&bytes[src..src + 4]);
    }
    out.present(&data)
}
