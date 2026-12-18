use super::{editor::*, *};
use tiny_skia::{PathBuilder, Transform};
use unicode_segmentation::UnicodeSegmentation;
use velox_shell::pinyin::*;
#[derive(Default)]
struct Outline(PathBuilder);
impl ttf_parser::OutlineBuilder for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.move_to(x, y)
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.line_to(x, y)
    }
    fn quad_to(&mut self, x: f32, y: f32, u: f32, v: f32) {
        self.0.quad_to(x, y, u, v)
    }
    fn curve_to(&mut self, x: f32, y: f32, u: f32, v: f32, a: f32, b: f32) {
        self.0.cubic_to(x, y, u, v, a, b)
    }
    fn close(&mut self) {
        self.0.close()
    }
}
fn glyph(p: &mut Pixmap, face: &ttf_parser::Face, c: char, x: i32, y: i32, ink: u32) {
    if c == '🙂' {
        circle(p, x as f32, (y - 10) as f32, 17., 0xffc642);
        for dx in [-6, 6] {
            circle(p, (x + dx) as f32, (y - 14) as f32, 2., 0x172032);
        }
        stroke(
            p,
            &[
                ((x - 7) as f32, (y - 6) as f32),
                (x as f32, (y - 2) as f32),
                ((x + 7) as f32, (y - 6) as f32),
            ],
            2.,
            0x172032,
        );
        return;
    }
    if let Some(id) = face.glyph_index(c) {
        let mut o = Outline::default();
        face.outline_glyph(id, &mut o);
        let scale = 34. / face.units_per_em() as f32;
        let left = x as f32 - f32::from(face.glyph_hor_advance(id).unwrap_or(0)) * scale / 2.;
        if let Some(path) = o
            .0
            .finish()
            .and_then(|p| p.transform(Transform::from_row(scale, 0., 0., -scale, left, y as f32)))
        {
            fill(p, &path, ink)
        }
    }
}
struct Key {
    code: u32,
    label: String,
    x: i32,
    y: i32,
    w: i32,
}
impl Editor {
    fn cells(&self, l: Layout) -> Vec<(usize, i32, i32, char)> {
        let (w, _) = l.size();
        let mut x = 48;
        let mut y = 242;
        let mut cells = vec![];
        for (n, g) in self
            .field()
            .body
            .grapheme_indices(true)
            .chain(std::iter::once((self.field().body.len(), "")))
        {
            if x > w - 48 {
                x = 48;
                y += 48;
            }
            cells.push((
                n,
                x,
                y,
                if self.password {
                    '•'
                } else {
                    g.chars().next().unwrap_or(' ')
                },
            ));
            if g == "\n" {
                x = 48;
                y += 48;
            } else {
                x += 40;
            }
        }
        let limit = if self.shown {
            if l.wide() { 260 } else { 518 }
        } else {
            l.size().1 - 206
        };
        let cursor = cells.iter().find(|c| c.0 == self.field().cursor).unwrap().2;
        let offset = ((cursor - limit + 47).max(0) / 48) * 48;
        cells.retain_mut(|c| {
            c.2 -= offset;
            c.2 >= 242 && c.2 <= limit
        });
        cells
    }
    pub fn caret(&self, l: Layout) -> (i32, i32) {
        let (_, x, y, _) = self
            .cells(l)
            .into_iter()
            .find(|c| c.0 == self.field().cursor)
            .unwrap();
        (x - 20, y - 32)
    }
    fn keys(&self, l: Layout) -> Vec<Key> {
        let (w, h) = l.size();
        let mut keys = vec![];
        let mut add = |code, label: &str, x, y, width| {
            keys.push(Key {
                code,
                label: label.to_owned(),
                x,
                y,
                w: width,
            })
        };
        for (i, (code, label)) in if self.web {
            [
                (321, "Copy"),
                (322, "Paste"),
                (EMOJI, "🙂"),
                (SELECT, "All"),
                (HIDE, "Hide"),
                (EXIT, "Exit"),
            ]
        } else {
            [
                (FIELD, "A"),
                (FIELD + 1, "B"),
                (FIELD + 2, "PIN"),
                (SELECT, "All"),
                (SAVE, "Save"),
                (EXIT, "Exit"),
            ]
        }
        .into_iter()
        .enumerate()
        {
            if self.installed && !self.shown && i < 5 {
                continue;
            }
            add(code, label, 32 + 112 * i as i32, 88, 96);
        }
        if !self.shown {
            add(OPEN, "Keyboard", 32, h - 202, w - 64);
            return keys;
        }
        let cols = if l.wide() { 12 } else { 6 };
        let pitch = (w - 48) / cols;
        let y = h - 96 - 112 * (36 / cols);
        let chars = if self.numbers {
            "1234567890.,!?+-/:;@#%&*()"
        } else {
            "qwertyuiopasdfghjklzxcvbnm"
        };
        let mut row: Vec<_> = chars.chars().map(|c| (c as u32, c.to_string())).collect();
        for (code, label) in [
            (
                MODE,
                if self.english || self.password {
                    "EN"
                } else {
                    "ZH"
                },
            ),
            (NUM, if self.numbers { "ABC" } else { "123" }),
            (BACK, "Del"),
            (LEFT, "←"),
            (RIGHT, "→"),
            (32, "Space"),
            (EMOJI, "🙂"),
            (CANCEL, "Clear"),
            (ENTER, "Enter"),
            (HIDE, "Hide"),
        ] {
            row.push((code, label.into()));
        }
        for (i, (code, label)) in row.into_iter().enumerate() {
            let i = i as i32;
            add(
                code,
                &label,
                32 + i % cols * pitch,
                y + i / cols * 112,
                pitch - 16,
            );
        }
        if !self.pre.is_empty() {
            let (cx, cy) = self.caret(l);
            let x = if l.wide() { 724 } else { cx.clamp(24, w - 672) };
            let y = if l.wide() {
                88
            } else if self.web {
                l.size().1 - 868
            } else {
                cy + 60
            };
            for (i, word) in words(&self.pre).iter().enumerate() {
                add(FIRST + i as u32, word, x + 216 * i as i32, y, 200);
            }
        }
        keys
    }
    pub fn hit(&self, l: Layout, (x, y): (i32, i32)) -> Option<usize> {
        self.keys(l)
            .into_iter()
            .find(|k| (k.x..k.x + k.w).contains(&x) && (k.y..k.y + 96).contains(&y))
            .map(|k| k.code as usize)
    }
    pub fn draw(&self, l: Layout, font: &Font, dark: bool) -> Vec<u8> {
        let (w, h) = l.size();
        let (bg, paper, ink, accent, on) = if dark {
            (0x101418, 0x1b222a, 0xf2f5f8, 0x8fc5ff, 0x092644)
        } else {
            (0xe6f1fa, 0xffffff, 0x15202b, 0x005bb8, 0xffffff)
        };
        let mut p = Pixmap::new(w as u32, h as u32).unwrap();
        p.fill(color(bg));
        let face = ttf_parser::Face::parse(&self.font, 0).ok();
        let active = if self.password {
            FIELD + 2
        } else {
            FIELD + self.draft.current as u32
        };
        let (cx, cy) = self.caret(l);
        let ceiling = if self.shown {
            if l.wide() { 288 } else { 652 }
        } else {
            h - 210
        };
        panel(
            &mut p,
            20.,
            196.,
            (w - 40) as f32,
            (ceiling - 196) as f32,
            18.,
            paper,
        );
        for (n, x, y, c) in self.cells(l) {
            let selected = self.field().range().contains(&n);
            if selected {
                panel(
                    &mut p,
                    (x - 20) as f32,
                    (y - 34) as f32,
                    40.,
                    44.,
                    4.,
                    accent,
                );
            }
            let fg = if selected { on } else { ink };
            if c != '\n' && c != ' ' {
                if let Some(f) = &face {
                    glyph(&mut p, f, c, x, y, fg);
                } else {
                    text(&mut p, font, &c.to_string(), x, y, 30., fg);
                }
            }
        }
        panel(&mut p, cx as f32, cy as f32, 4., 40., 1., accent);
        let msg = if self.pre.is_empty() {
            self.status
        } else {
            &self.pre
        };
        text(
            &mut p,
            font,
            msg,
            w / 2,
            if l.wide() { 278 } else { 636 },
            22.,
            accent,
        );
        for key in self.keys(l) {
            let selected =
                key.code == active || (FIRST..=261).contains(&key.code) || key.code == ENTER;
            let fg = if selected { on } else { ink };
            panel(
                &mut p,
                key.x as f32,
                key.y as f32,
                key.w as f32,
                96.,
                22.,
                if selected { accent } else { paper },
            );
            let x = key.x + key.w / 2;
            if let Some(face) = face
                .as_ref()
                .filter(|_| key.code == EMOJI || (FIRST..=261).contains(&key.code))
            {
                let n = key.label.chars().count() as i32;
                for (i, c) in key.label.chars().enumerate() {
                    glyph(
                        &mut p,
                        face,
                        c,
                        x + (2 * i as i32 + 1 - n) * 19,
                        key.y + 60,
                        fg,
                    );
                }
            } else {
                text(
                    &mut p,
                    font,
                    &key.label,
                    x,
                    key.y + 58,
                    if key.label.len() > 2 { 24. } else { 32. },
                    fg,
                );
            }
        }
        if self.installed && !self.shown {
            text(
                &mut p,
                font,
                if self.developer {
                    "DEV · Local app"
                } else {
                    "Local app"
                },
                218,
                148,
                30.,
                accent,
            );
        }
        let mut bytes = p.take();
        for px in bytes.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        bytes
    }
}
