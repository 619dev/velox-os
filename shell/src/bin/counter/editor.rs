use super::{draft::*, *};
use std::path::Path;
use velox_shell::pinyin::*;
use wayland_protocols::wp::text_input::zv3::client::{
    zwp_text_input_manager_v3 as tm, zwp_text_input_v3 as ti,
};
pub type Manager = tm::ZwpTextInputManagerV3;
delegate_noop!(Counter: ignore Manager);
pub const SELECT: u32 = 300;
pub const LEFT: u32 = 301;
pub const RIGHT: u32 = 302;
pub const NUM: u32 = 303;
pub const HIDE: u32 = 304;
pub const SAVE: u32 = 305;
pub const EXIT: u32 = 306;
pub const FIELD: u32 = 310;
pub const OPEN: u32 = 320;
#[derive(Default)]
pub struct Editor {
    pub web: bool,
    pub installed: bool,
    pub developer: bool,
    pub manager: Option<Manager>,
    pub seat: Option<wl_seat::WlSeat>,
    pub text: Option<ti::ZwpTextInputV3>,
    pub draft: Draft,
    secret: Field,
    pub password: bool,
    pub open: bool,
    pub shown: bool,
    entered: bool,
    pub seq: u32,
    pub pre: String,
    preview: Option<String>,
    body: Option<String>,
    del: u32,
    pub english: bool,
    pub numbers: bool,
    pub status: &'static str,
    pub extending: bool,
    pub font: Vec<u8>,
    #[cfg(feature = "touch-test")]
    pub test: super::exercise::Suite,
}
impl Editor {
    pub fn focused(&self) -> bool {
        self.entered
    }
    pub fn field(&self) -> &Field {
        if self.password {
            &self.secret
        } else {
            &self.draft.fields[self.draft.current]
        }
    }
    fn current(&mut self) -> &mut Field {
        if self.password {
            &mut self.secret
        } else {
            &mut self.draft.fields[self.draft.current]
        }
    }
    fn clear(&mut self) {
        self.pre.clear();
        self.preview = None;
        self.body = None;
        self.del = 0;
    }
    pub fn hide(&mut self) {
        self.clear();
        self.shown = false;
        self.english = false;
        self.numbers = false;
        self.extending = false;
        if let Some(t) = self.text.as_ref().filter(|_| self.entered) {
            t.disable();
            t.commit();
            self.seq = self.seq.wrapping_add(1);
        }
    }
    fn enable(&mut self, layout: Layout) {
        if !self.entered {
            return;
        }
        self.shown = true;
        if self.password {
            return;
        }
        if let Some(t) = &self.text {
            t.enable();
            t.set_content_type(ti::ContentHint::None, ti::ContentPurpose::Normal);
            let (x, y) = self.caret(layout);
            t.set_cursor_rectangle(x / 2, y / 2, 2, 20);
            t.commit();
            self.seq = self.seq.wrapping_add(1);
        }
    }
    pub fn start(&mut self, l: Layout) {
        if self.font.is_empty() {
            self.font = std::fs::read("/usr/lib/velox/wqy.ttc").unwrap_or_default();
        }
        self.open = true;
        self.password = false;
        self.enable(l);
    }
    pub fn back(&mut self) {
        if self.shown {
            self.hide();
        } else {
            self.open = false;
            self.secret = Field::default();
        }
    }
    fn apply(&mut self, s: &str, del: u32) {
        let accepted = if self.installed {
            self.current().replace_until(s, del, 32768)
        } else {
            self.current().replace(s, del)
        };
        if !accepted {
            self.status = "Edit rejected";
        } else if !self.password {
            self.status = "Unsaved";
        }
        self.extending = false;
    }
    pub fn key(&mut self, k: u32, l: Layout, ch: &LayoutProxy) {
        match k {
            FIELD..=312 => {
                self.hide();
                self.secret = Field::default();
                self.password = k == 312;
                if !self.password {
                    self.draft.current = (k - FIELD) as usize;
                }
                self.enable(l);
            }
            SAVE => {
                let path = Path::new(ROOT);
                #[cfg(feature = "touch-test")]
                let path = if self.test.fail {
                    Path::new("/usr/lib/velox/unwritable")
                } else {
                    path
                };
                self.status = if self.draft.save(path).is_ok() {
                    "Saved"
                } else {
                    "Save failed"
                };
                eprintln!(
                    "Draft saved={} rev={}",
                    self.status == "Saved",
                    self.draft.revision
                );
            }
            EXIT => {
                self.hide();
                self.open = false;
                self.secret = Field::default();
            }
            HIDE => self.hide(),
            OPEN => self.enable(l),
            SELECT if self.pre.is_empty() => {
                let f = self.current();
                f.anchor = 0;
                f.cursor = f.body.len();
                self.extending = false;
            }
            LEFT | RIGHT if self.pre.is_empty() => {
                let select = self.extending;
                self.current().step(k == RIGHT, select);
            }
            NUM => {
                self.numbers = !self.numbers;
            }
            _ if self.shown && self.password => {
                if k == BACK {
                    self.apply("", self.field().before());
                } else if (32..127).contains(&k) {
                    self.apply(&(k as u8 as char).to_string(), 0);
                }
            }
            _ if self.shown => {
                if k == MODE {
                    self.english = !self.english;
                }
                ch.input_key(k, self.field().before());
            }
            _ => {}
        }
    }
}
impl Counter {
    pub fn edit(&mut self, k: u32) {
        if self.web.is_some() {
            self.count = 0;
            match k {
                321 => {
                    let f = self.editor.field();
                    self.clip = f.body[f.range()].to_string();
                    eprintln!("W1 copy nonempty={}", !self.clip.is_empty());
                    return;
                }
                322 => {
                    if !self.clip.is_empty() {
                        self.editor.apply(&self.clip, 0);
                        self.dirty = true;
                        eprintln!("W1 paste");
                    }
                    return;
                }
                SAVE | FIELD..=312 => return,
                _ => {}
            }
        }
        if let Some(ch) = &self.channel {
            self.editor.key(k, self.layout, ch);
        }
        self.dirty = true;
    }
    pub fn hardware(&mut self, k: u32) {
        let v = match k {
            1 => {
                self.editor.back();
                self.dirty = true;
                return;
            }
            15 => FIELD + (1 - self.editor.draft.current as u32),
            28 => ENTER,
            14 => BACK,
            57 => 32,
            105 => LEFT,
            106 => RIGHT,
            111 => CANCEL,
            2..=4 if !self.editor.pre.is_empty() => FIRST + k - 2,
            2..=11 => 48 + (k - 1) % 10,
            16..=25 => b"qwertyuiop"[(k - 16) as usize].into(),
            30..=38 => b"asdfghjkl"[(k - 30) as usize].into(),
            44..=50 => b"zxcvbnm"[(k - 44) as usize].into(),
            39 => EMOJI,
            58 => MODE,
            102 => SELECT,
            107 => SAVE,
            42 => {
                self.editor.extending = !self.editor.extending;
                return;
            }
            #[cfg(feature = "touch-test")]
            67 => {
                self.exercise();
                return;
            }
            #[cfg(feature = "touch-test")]
            110 => {
                let d = &self.editor;
                let a = &d.draft.fields[0];
                assert!(
                    a.body == "你好🙂\n"
                        && a.anchor == 0
                        && a.cursor == 11
                        && d.draft.fields[1].body.is_empty()
                        && d.pre.is_empty()
                        && d.secret.body.is_empty()
                );
                eprintln!("Draft exact PASS");
                return;
            }
            #[cfg(feature = "touch-test")]
            104 | 109 if std::env::var_os("VELOX_SLOT").is_some() => {
                if k == 109 {
                    self.editor
                        .draft
                        .save(std::path::Path::new(super::draft::ROOT))
                        .unwrap();
                    eprintln!("T2 fault=committed");
                } else {
                    eprintln!("T2 fault=unsaved");
                }
                std::process::exit(71)
            }
            #[cfg(feature = "touch-test")]
            70 => {
                self.editor.test.fail = !self.editor.test.fail;
                return;
            }
            _ => return,
        };
        self.edit(v);
    }
}
impl Dispatch<ti::ZwpTextInputV3, ()> for Counter {
    fn event(
        s: &mut Self,
        _: &ti::ZwpTextInputV3,
        e: ti::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let d = &mut s.editor;
        match e {
            ti::Event::Enter { surface } => {
                d.entered = s.surface.as_ref() == Some(&surface);
                if d.open && d.entered && !s.installed {
                    d.enable(s.layout);
                }
            }
            ti::Event::Leave { .. } => {
                s.ack_due = None;
                d.entered = false;
                d.hide();
                d.secret = Field::default();
                eprintln!("Draft revoked");
            }
            ti::Event::PreeditString { text, .. } => d.preview = text,
            ti::Event::CommitString { text } => d.body = text,
            ti::Event::DeleteSurroundingText {
                before_length,
                after_length: 0,
            } => d.del = before_length,
            ti::Event::Done { serial } => {
                if serial == d.seq && d.entered && d.shown && !d.password {
                    if let Some(p) = d.preview.take() {
                        d.pre = p;
                    }
                    let del = std::mem::take(&mut d.del);
                    if let Some(body) = d.body.take() {
                        d.apply(&body, 0);
                    } else if del != 0 {
                        d.apply("", del);
                    }
                    #[cfg(feature = "touch-test")]
                    {
                        eprintln!(
                            "Draft batch active={} field={}",
                            !d.pre.is_empty(),
                            d.draft.current
                        );
                        s.advance();
                    }
                } else {
                    d.preview = None;
                    d.body = None;
                    d.del = 0;
                }
            }
            _ => {}
        }
        s.dirty = true;
    }
}
