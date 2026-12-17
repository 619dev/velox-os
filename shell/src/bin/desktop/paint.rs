use super::{Desktop, Page};
use fontdue::{Font, FontSettings};
use tiny_skia::*;
use velox_shell::Result;

pub struct Canvas {
    regular: Font,
    bold: Font,
    wallpaper: Option<(bool, Pixmap)>,
}
use velox_shell::ui::*;
fn landscape(night: bool) -> Pixmap {
    let mut p = Pixmap::new(720, 1440).unwrap();
    let palette = if night {
        [
            0x0b1935, 0x294779, 0x946d91, 0x665d86, 0x3b4874, 0x253661, 0x162847, 0x0b172e,
        ]
    } else {
        [
            0xb4dafa, 0xffefda, 0xffbd8d, 0xe9a28a, 0xbc8792, 0x776e90, 0x364c70, 0x142642,
        ]
    };
    let paint = Paint {
        shader: LinearGradient::new(
            Point::from_xy(0., 0.),
            Point::from_xy(0., 1030.),
            vec![
                GradientStop::new(0., color(palette[0])),
                GradientStop::new(0.53, color(palette[1])),
                GradientStop::new(0.82, color(palette[2])),
                GradientStop::new(1., color(palette[4])),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        )
        .unwrap(),
        ..Default::default()
    };
    p.fill_rect(
        Rect::from_xywh(0., 0., 720., 1440.).unwrap(),
        &paint,
        Transform::identity(),
        None,
    );
    if night {
        for i in 1..84 {
            circle(
                &mut p,
                ((i * 223) % 719) as f32,
                ((i * i * 19) % 598) as f32,
                if i % 5 == 0 { 2. } else { 1. },
                0xb3c7ea,
            )
        }
    }
    circle(
        &mut p,
        476.,
        678.,
        95.,
        if night { 0xdcecff } else { 0xfff8d6 },
    );
    // Ridgelines are built from peaks plus deterministic small-scale rock detail.
    for (k, peaks) in [
        [690, 616, 661, 552, 604, 689, 742, 682, 620, 692],
        [704, 736, 677, 715, 761, 826, 806, 726, 689, 644],
        [790, 815, 844, 797, 868, 901, 850, 827, 766, 743],
        [833, 879, 917, 952, 995, 976, 903, 895, 849, 807],
        [961, 1008, 1049, 1070, 1048, 1027, 993, 1017, 963, 894],
    ]
    .iter()
    .enumerate()
    {
        let mut ridge = PathBuilder::new();
        ridge.move_to(0., 1440.);
        for x in 0..720 {
            let i = x / 80;
            let y = peaks[i] as f32 + (peaks[i + 1] - peaks[i]) as f32 * (x % 80) as f32 / 80.;
            let f = x as f32 + 53. * k as f32;
            let h = y + 7. * (f / 13.).sin() + 3. * (f / 4.).sin() + 2. * (f / 1.4).sin();
            ridge.line_to(x as f32, h);
            if k >= 3 && x % 6 == 0 {
                let size = (((x * 37) % 47) + 10) as f32 * if k == 3 { 0.4 } else { 1. };
                for j in 0..3 {
                    let tip = h - size * (1. - j as f32 * 0.25);
                    let half = size * (0.11 + 0.035 * j as f32);
                    let mut tree = PathBuilder::new();
                    tree.move_to(x as f32, tip);
                    tree.line_to(x as f32 - half, tip + size * 0.62);
                    tree.line_to(x as f32 + half, tip + size * 0.62);
                    tree.close();
                    fill(&mut p, &tree.finish().unwrap(), palette[k + 3]);
                }
            }
        }
        ridge.line_to(720., 1440.);
        ridge.close();
        fill(&mut p, &ridge.finish().unwrap(), palette[k + 3]);
    }
    p
}

impl Canvas {
    pub fn new() -> Result<Self> {
        let font = |name: &str| -> Result<Font> {
            let bytes = std::fs::read(format!(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans{name}.ttf"
            ))?;
            Ok(Font::from_bytes(bytes, FontSettings::default())?)
        };
        Ok(Self {
            regular: font("")?,
            bold: font("-Bold")?,
            wallpaper: None,
        })
    }
    fn wide(&mut self, d: &Desktop, now: u64) -> Vec<u8> {
        let (w, h) = d.layout.size();
        let (cx, b) = d.layout.controls();
        let (fg, bg, accent, on) = if d.night {
            (0xf2f5f8, 0x1b222a, 0x8fc5ff, 0x092644)
        } else {
            (0x15202b, 0xffffff, 0x005bb8, 0xffffff)
        };
        let mut p = Pixmap::new(w as u32, h as u32).unwrap();
        p.fill(color(if d.night { 0x101418 } else { 0xe6f1fa }));
        text(&mut p, &self.bold, "Velox", 110, 57, 28., fg);
        text(&mut p, &self.regular, "Offline", w - 110, 57, 28., fg);
        text(
            &mut p,
            &self.regular,
            &format!("{:02}:{:02}", now / 60 % 24, now % 60),
            360,
            368,
            148.,
            fg,
        );
        text(&mut p, &self.bold, "UTC", 360, 450, 30., fg);
        if d.page == Page::Home {
            text(&mut p, &self.regular, d.notice, cx, b - 260, 28., fg);
            panel(
                &mut p,
                (cx - 328) as f32,
                (b - 208) as f32,
                656.,
                200.,
                40.,
                bg,
            );
            for (i, label) in ["Counter", "Theme", "System", "Lock"].iter().enumerate() {
                let x = cx - 246 + i as i32 * 164;
                if d.focus == Some(i) {
                    panel(
                        &mut p,
                        (x - 63) as f32,
                        (b - 197) as f32,
                        126.,
                        126.,
                        38.,
                        fg,
                    );
                }
                panel(
                    &mut p,
                    (x - 51) as f32,
                    (b - 185) as f32,
                    102.,
                    102.,
                    28.,
                    accent,
                );
                text(
                    &mut p,
                    &self.bold,
                    ["+", "◐", "i", "L"][i],
                    x,
                    b - 117,
                    48.,
                    on,
                );
                text(&mut p, &self.regular, label, x, b - 40, 28., fg);
            }
        } else {
            let lock = d.page == Page::Locked;
            text(
                &mut p,
                &self.bold,
                if lock { "Velox" } else { "Velox OS" },
                cx,
                242,
                52.,
                fg,
            );
            text(
                &mut p,
                &self.regular,
                if lock {
                    "Locked"
                } else {
                    "ARM64   /   1440 × 720"
                },
                cx,
                320,
                32.,
                fg,
            );
            panel(
                &mut p,
                (cx - 256) as f32,
                (b - 144) as f32,
                512.,
                104.,
                24.,
                accent,
            );
            text(
                &mut p,
                &self.bold,
                if lock { "Unlock" } else { "Back" },
                cx,
                b - 80,
                32.,
                on,
            );
        }
        panel(
            &mut p,
            (w / 2 - 76) as f32,
            (h - 50) as f32,
            152.,
            9.,
            4.,
            fg,
        );
        let mut data = p.take();
        for px in data.chunks_exact_mut(4) {
            px.swap(0, 2)
        }
        data
    }
    fn overlay(&self, d: &Desktop) -> Vec<u8> {
        let (w, h) = d.layout.size();
        let mut p = Pixmap::new(w as u32, h as u32).unwrap();
        let (bg, surface, ink, accent, on) = if d.night {
            (0x101418, 0x1b222a, 0xf2f5f8, 0x8fc5ff, 0x092644)
        } else {
            (0xe6f1fa, 0xffffff, 0x15202b, 0x005bb8, 0xffffff)
        };
        p.fill(color(bg));
        let (title, subtitle) = match d.overlay {
            3 => ("Controls", "No new notifications"),
            4 => ("Counter", "Navigation options"),
            _ => ("Recent apps", "No recent tasks to show"),
        };
        panel(
            &mut p,
            (w / 2 - 328) as f32,
            (h / 2 - 280) as f32,
            656.,
            560.,
            40.,
            surface,
        );
        text(&mut p, &self.bold, title, w / 2, h / 2 - 177, 48., ink);
        text(
            &mut p,
            &self.regular,
            subtitle,
            w / 2,
            h / 2 - 118,
            30.,
            ink,
        );
        for (i, (id, label)) in d.items().iter().enumerate() {
            let y = d.row(h, i);
            let selected = d.focus.unwrap_or(0) == i || d.pressed == Some(*id);
            panel(
                &mut p,
                (w / 2 - 288) as f32,
                y as f32,
                576.,
                96.,
                24.,
                if selected { accent } else { bg },
            );
            text(
                &mut p,
                &self.bold,
                label,
                w / 2,
                y + 59,
                30.,
                if selected { on } else { accent },
            );
        }
        let mut bytes = p.take();
        for px in bytes.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        bytes
    }
    pub fn draw(&mut self, d: &Desktop, now: u64) -> Vec<u8> {
        if d.overlay != 0 {
            return self.overlay(d);
        }
        if d.layout.wide() {
            return self.wide(d, now);
        }
        if self.wallpaper.as_ref().map(|v| v.0) != Some(d.night) {
            self.wallpaper = Some((d.night, landscape(d.night)));
        }
        let mut p = self.wallpaper.as_ref().unwrap().1.clone();
        let (fg, bg, accent, on) = if d.night {
            (0xf2f5f8, 0x1b222a, 0x8fc5ff, 0x092644)
        } else {
            (0x15202b, 0xffffff, 0x005bb8, 0xffffff)
        };
        stroke(&mut p, &[(35., 38.), (48., 60.), (63., 34.)], 7., fg);
        text(&mut p, &self.bold, "Velox", 119, 57, 28., fg);
        text(&mut p, &self.regular, "Offline", 622, 57, 28., fg);
        let clock = format!("{:02}:{:02}", now / 60 % 24, now % 60);
        text(&mut p, &self.regular, &clock, 360, 315, 158., fg);
        let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(now / 1440 % 7) as usize];
        text(
            &mut p,
            &self.bold,
            &format!("{weekday}   /   UTC"),
            360,
            388,
            30.,
            fg,
        );
        if d.page == Page::Home {
            if !d.notice.is_empty() {
                text(&mut p, &self.regular, d.notice, 360, 1120, 28., 0xffffff)
            }
            panel(&mut p, 32., 1152., 656., 200., 40., bg);
            for (i, (label, c)) in [
                (
                    if d.m4 {
                        "Counter"
                    } else if d.probe {
                        "Stop"
                    } else {
                        "Probe"
                    },
                    accent,
                ),
                ("Theme", 0x7554b5),
                ("System", 0x11776c),
                ("Lock", 0x384f68),
            ]
            .into_iter()
            .enumerate()
            {
                let x = 114. + 164. * i as f32;
                if d.focus == Some(i) {
                    panel(&mut p, x - 63., 1163., 126., 126., 39., accent);
                    panel(&mut p, x - 59., 1167., 118., 118., 35., bg);
                }
                panel(&mut p, x - 51., 1175., 102., 102., 27., c);
                let ink = if i == 0 { on } else { 0xffffff };
                match i {
                    0 if d.m4 => {
                        stroke(&mut p, &[(x - 24., 1226.), (x + 24., 1226.)], 8., ink);
                        stroke(&mut p, &[(x, 1202.), (x, 1250.)], 8., ink);
                    }
                    0 => stroke(
                        &mut p,
                        &[
                            (x - 30., 1227.),
                            (x - 17., 1227.),
                            (x - 6., 1202.),
                            (x + 6., 1250.),
                            (x + 17., 1227.),
                            (x + 30., 1227.),
                        ],
                        6.,
                        ink,
                    ),
                    1 => {
                        circle(&mut p, x, 1226., 26., ink);
                        circle(&mut p, x + 13., 1216., 23., c);
                    }
                    2 => {
                        circle(&mut p, x, 1226., 29., ink);
                        circle(&mut p, x, 1226., 23., c);
                        circle(&mut p, x, 1215., 3.5, ink);
                        stroke(&mut p, &[(x, 1226.), (x, 1238.)], 6., ink);
                    }
                    _ => {
                        panel(&mut p, x - 16., 1197., 32., 35., 15., ink);
                        panel(&mut p, x - 10., 1204., 20., 25., 10., c);
                        panel(&mut p, x - 24., 1220., 48., 33., 7., ink);
                    }
                }
                text(&mut p, &self.regular, label, x as i32, 1320, 28., fg);
            }
        } else {
            if d.page == Page::System {
                panel(&mut p, 32., 740., 656., 612., 40., bg);
                text(&mut p, &self.bold, "Velox OS", 360, 860, 56., fg);
                for (i, t) in [
                    if std::fs::read_to_string("/etc/velox-release")
                        .is_ok_and(|v| v.contains("0.1 M6"))
                    {
                        "0.1   /   M6"
                    } else if std::path::Path::new("/usr/lib/velox/check-faults").exists() {
                        "0.1   /   M5"
                    } else if d.m4 {
                        "0.1   /   M4"
                    } else {
                        "0.1   /   M3"
                    },
                    "Linux ARM64",
                    "Smithay   ·   Pixman",
                    "720 × 1440",
                ]
                .iter()
                .enumerate()
                {
                    text(&mut p, &self.regular, t, 360, 940 + i as i32 * 63, 32., fg);
                }
            }
            if d.focus.is_some() {
                panel(&mut p, 96., 1208., 528., 120., 32., 0xffffff);
            }
            panel(&mut p, 104., 1216., 512., 104., 24., accent);
            text(
                &mut p,
                &self.bold,
                if d.page == Page::Locked {
                    "Unlock"
                } else {
                    "Back"
                },
                360,
                1280,
                32.,
                on,
            );
        }
        panel(&mut p, 284., 1390., 152., 9., 4., 0xffffff);
        let mut data = p.take();
        for px in data.chunks_exact_mut(4) {
            px.swap(0, 2)
        }
        data
    }
}
