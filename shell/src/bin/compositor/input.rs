//! Single-seat text-input-v3 / input-method-v2 bridge. No surrounding text leaves the editor.
use super::*;
use std::{
    collections::VecDeque,
    os::fd::OwnedFd,
    process::{Child, Command, Stdio},
};
use wayland_protocols::wp::text_input::zv3::server::{
    zwp_text_input_manager_v3 as tm, zwp_text_input_v3 as ti,
};
use wayland_protocols_misc::zwp_input_method_v2::server::{
    zwp_input_method_manager_v2 as mm, zwp_input_method_v2 as im,
};
use wayland_server::{DataInit, Dispatch, DisplayHandle, GlobalDispatch, New};
type Text = ti::ZwpTextInputV3;
type Method = im::ZwpInputMethodV2;
type TextManager = tm::ZwpTextInputManagerV3;
type MethodManager = mm::ZwpInputMethodManagerV2;
#[derive(Default)]
pub struct Bridge {
    texts: Vec<(Text, u32)>,
    text: Option<Text>,
    focus: Option<WlSurface>,
    method: Option<Method>,
    enabled: bool,
    pending: Option<bool>,
    client_seq: u32,
    ime_seq: u32,
    queue: VecDeque<(u32, u32)>,
    preedit: Option<String>,
    commit: Option<String>,
    delete: u32,
    child: Option<Child>,
    retry: Option<Instant>,
}
impl Bridge {
    pub fn supervise(&mut self, dh: &mut DisplayHandle) -> Result<()> {
        if let Some(c) = &mut self.child {
            if c.try_wait()?.is_none() {
                return Ok(());
            }
            self.child = None;
            self.method = None;
            self.ime_seq = 0;
            self.reset();
            if let (Some(t), Some(f)) = (&self.text, &self.focus) {
                t.leave(f);
            }
            eprintln!("IME revoked");
        }
        if self.retry.is_some_and(|d| Instant::now() < d) {
            return Ok(());
        }
        self.retry = Some(Instant::now() + Duration::from_millis(500));
        let (a, b) = UnixStream::pair()?;
        let exe = "/usr/lib/velox/ime";
        if !std::path::Path::new(exe).is_file() {
            return Ok(());
        }
        let child = Command::new(exe)
            .stdin(Stdio::from(OwnedFd::from(b)))
            .stdout(Stdio::null())
            .spawn()?;
        self.child = Some(child);
        dh.insert_client(
            a,
            Arc::new(Peer {
                ime: true,
                ..Default::default()
            }),
        )?;
        Ok(())
    }
    #[cfg(feature = "touch-test")]
    pub fn interrupt(&mut self) {
        if let Some(c) = &mut self.child {
            let _ = c.kill();
        }
    }
    fn clear(&mut self) {
        self.queue.clear();
        self.preedit = None;
        self.commit = None;
        self.delete = 0;
    }
    fn reset(&mut self) {
        if let Some(m) = self.method.as_ref().filter(|_| self.enabled) {
            m.deactivate();
            m.done();
            self.ime_seq = self.ime_seq.wrapping_add(1);
        }
        self.enabled = false;
        self.pending = None;
        self.clear();
    }
    pub fn focus(&mut self, next: Option<WlSurface>) {
        let next = next.filter(|s| {
            is_app(s)
                && s.client()
                    .and_then(|c| c.get_data::<Peer>().map(|p| p.slot))
                    .is_some_and(|id| id == 0 || id == 3 && velox_session::web())
        });
        if self.focus == next {
            return;
        }
        self.reset();
        if let Some(t) = self.text.as_ref().filter(|_| self.method.is_some()) {
            if let Some(f) = self.focus.take().filter(|f| f.is_alive()) {
                t.leave(&f);
            }
        }
        self.text = None;
        self.texts.retain(|(t, _)| t.is_alive());
        if let Some(f) = &next {
            if let Some((t, seq)) = self.texts.iter().find(|(t, _)| t.client() == f.client()) {
                self.text = Some(t.clone());
                self.client_seq = *seq;
                if self.method.is_some() {
                    t.enter(f);
                }
            }
        }
        self.focus = next;
    }
}
impl State {
    fn owner(&self) -> bool {
        self.input.focus.is_some()
            && self.input.focus.as_ref() == self.active()
            && self.input.text.as_ref().and_then(Resource::client)
                == self.active().and_then(Resource::client)
    }
    pub fn input_key(&mut self, c: &Client, key: u32, before: u32) {
        if !self.owner()
            || self.active().and_then(Resource::client).as_ref() != Some(c)
            || !self.input.enabled
        {
            return;
        }
        let b = &mut self.input;
        if let Some(m) = &b.method {
            if b.queue.len() >= 128 {
                return;
            }
            for ch in self
                .channels
                .iter()
                .filter(|ch| ch.is_alive() && ch.client() == m.client())
            {
                ch.navigate(key, before);
            }
            m.done();
            b.ime_seq = b.ime_seq.wrapping_add(1);
            b.queue.push_back((b.ime_seq, b.client_seq));
        }
    }
}
macro_rules! manager {
    ($name:ty,$flag:ident) => {
        impl GlobalDispatch<$name, ()> for State {
            fn can_view(c: Client, _: &()) -> bool {
                c.get_data::<Peer>().is_some_and(|p| p.$flag)
            }
            fn bind(
                _: &mut Self,
                _: &DisplayHandle,
                _: &Client,
                r: New<$name>,
                _: &(),
                init: &mut DataInit<'_, Self>,
            ) {
                init.init(r, ());
            }
        }
    };
}
manager!(TextManager, application);
manager!(MethodManager, ime);
pub fn register(d: &DisplayHandle) {
    d.create_global::<State, TextManager, _>(1, ());
    d.create_global::<State, MethodManager, _>(1, ());
}
impl Dispatch<TextManager, ()> for State {
    fn request(
        s: &mut Self,
        _: &Client,
        _: &TextManager,
        r: tm::Request,
        _: &(),
        _: &DisplayHandle,
        i: &mut DataInit<'_, Self>,
    ) {
        if let tm::Request::GetTextInput { id, .. } = r {
            let t = i.init(id, ());
            let b = &mut s.input;
            b.texts.retain(|(text, _)| text.is_alive());
            if b.texts.iter().any(|(text, _)| text.client() == t.client()) {
                return;
            }
            b.texts.push((t.clone(), 0));
            let Some(f) = b.focus.as_ref().filter(|f| f.client() == t.client()) else {
                return;
            };
            if b.method.is_some() {
                t.enter(f);
            }
            b.client_seq = 0;
            s.input.text = Some(t);
        }
    }
}
impl Dispatch<MethodManager, ()> for State {
    fn request(
        s: &mut Self,
        _: &Client,
        _: &MethodManager,
        r: mm::Request,
        _: &(),
        _: &DisplayHandle,
        i: &mut DataInit<'_, Self>,
    ) {
        if let mm::Request::GetInputMethod { input_method, .. } = r {
            let m = i.init(input_method, ());
            if s.input.method.is_some() {
                m.unavailable();
                return;
            }
            s.input.method = Some(m);
            if let (Some(t), Some(f)) = (&s.input.text, &s.input.focus) {
                t.enter(f);
            }
            eprintln!("IME trusted ready");
        }
    }
}
impl Dispatch<Text, ()> for State {
    fn request(
        s: &mut Self,
        _: &Client,
        t: &Text,
        r: ti::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        // Commits after leave still advance that client's serial, never another client's.
        if matches!(r, ti::Request::Commit) {
            if let Some((_, seq)) = s.input.texts.iter_mut().find(|(text, _)| text == t) {
                *seq = seq.wrapping_add(1);
            }
        }
        if s.input.text.as_ref() != Some(t) {
            return;
        }
        let owner = s.owner();
        let b = &mut s.input;
        match r {
            ti::Request::Enable if owner => b.pending = Some(true),
            ti::Request::Disable => b.pending = Some(false),
            ti::Request::Commit => {
                b.client_seq = b.client_seq.wrapping_add(1);
                if let Some(active) = b.pending.take() {
                    b.reset();
                    if active && owner {
                        if let Some(m) = &b.method {
                            b.enabled = true;
                            m.activate();
                            m.done();
                            b.ime_seq = b.ime_seq.wrapping_add(1);
                        }
                    }
                }
            }
            ti::Request::Destroy => {
                b.reset();
                b.text = None;
            }
            _ => {}
        }
    }
}
impl Dispatch<Method, ()> for State {
    fn request(
        s: &mut Self,
        _: &Client,
        m: &Method,
        r: im::Request,
        _: &(),
        _: &DisplayHandle,
        _: &mut DataInit<'_, Self>,
    ) {
        if s.input.method.as_ref() != Some(m) || !s.owner() || !s.input.enabled {
            return;
        }
        let b = &mut s.input;
        match r {
            im::Request::SetPreeditString { text, .. } => b.preedit = Some(text),
            im::Request::CommitString { text } => b.commit = Some(text),
            im::Request::DeleteSurroundingText {
                before_length,
                after_length: 0,
            } => b.delete = before_length,
            im::Request::Commit { serial } => {
                let pre = b.preedit.take();
                let body = b.commit.take();
                let del = std::mem::take(&mut b.delete);
                if b.queue.front().map(|v| v.0) != Some(serial) {
                    eprintln!("IME stale rejected");
                    return;
                }
                let (_, seq) = b.queue.pop_front().unwrap();
                let t = b.text.as_ref().unwrap();
                if del > 0 {
                    t.delete_surrounding_text(del, 0);
                }
                if let Some(value) = body {
                    t.commit_string(Some(value));
                }
                if let Some(value) = pre {
                    let n = value.len() as i32;
                    t.preedit_string(Some(value), n, n);
                }
                t.done(seq);
            }
            _ => {}
        }
    }
}
