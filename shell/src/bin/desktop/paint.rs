use super::{Desktop, Page};
use fontdue::{Font, FontSettings};
use tiny_skia::*;
use velox_shell::Result;

type CameraKey = (
    i32,
    i32,
    bool,
    u8,
    Option<usize>,
    Option<usize>,
    Option<(u8, bool, &'static str)>,
);
pub struct Canvas {
    camera_background: Option<(CameraKey, Vec<u8>)>,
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

// The opaque wallpaper fills the viewport. At the reference resolution
// quarter-turns double the width and halve the height. Sample pixel centres
// without filtering and avoid a full-screen alpha blend on every repaint.
fn wallpaper_frame(src: &Pixmap, w: i32, h: i32) -> Pixmap {
    let (w, h) = (w as u32, h as u32);
    if src.width() == w && src.height() == h {
        return src.clone();
    }
    let mut dst = Pixmap::new(w, h).unwrap();
    if w == 2 * src.width() && src.height() == 2 * h {
        let stride = w as usize;
        for (row, pair) in dst
            .pixels_mut()
            .chunks_exact_mut(stride)
            .zip(src.pixels().chunks_exact(stride))
        {
            for (out, pixel) in row.chunks_exact_mut(2).zip(&pair[stride / 2..]) {
                out.fill(*pixel);
            }
        }
    } else {
        dst.draw_pixmap(
            0,
            0,
            src.as_ref(),
            &PixmapPaint::default(),
            Transform::from_scale(
                w as f32 / src.width() as f32,
                h as f32 / src.height() as f32,
            ),
            None,
        );
    }
    dst
}

#[test]
fn wallpaper_matches_nearest_sampler() {
    let mut src = Pixmap::new(12, 24).unwrap();
    for (i, pixel) in src.data_mut().chunks_exact_mut(4).enumerate() {
        pixel.copy_from_slice(&[i as u8, (i / 12) as u8, 17, 255]);
    }
    for (w, h) in [(12, 24), (24, 12), (16, 16)] {
        let mut expected = Pixmap::new(w, h).unwrap();
        expected.draw_pixmap(
            0,
            0,
            src.as_ref(),
            &PixmapPaint::default(),
            Transform::from_scale(w as f32 / 12., h as f32 / 24.),
            None,
        );
        assert_eq!(
            wallpaper_frame(&src, w as i32, h as i32).data(),
            expected.data()
        );
    }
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
            camera_background: None,
        })
    }
    pub fn draw(&mut self, d: &Desktop, now: u64) -> Vec<u8> {
        let (w, h) = d.layout.size();
        if matches!(d.overlay, 12 | 13) {
            return self.capture_view(d, w, h);
        }
        let night = d.settings.night;
        let (bg, surface, ink, accent, on) = if night {
            (0x101418, 0x1b222a, 0xf2f5f8, 0x8fc5ff, 0x092644)
        } else {
            (0xe6f1fa, 0xffffff, 0x15202b, 0x005bb8, 0xffffff)
        };
        let scale = 1. + f32::from(d.settings.font) * 0.5;
        let home = d.overlay == 0 && d.page == Page::Home;
        let locked = d.page == Page::Locked;
        let mut p = if home || locked {
            if self.wallpaper.as_ref().map(|v| v.0) != Some(night) {
                self.wallpaper = Some((night, landscape(night)));
            }
            wallpaper_frame(&self.wallpaper.as_ref().unwrap().1, w, h)
        } else {
            let mut p = Pixmap::new(w as u32, h as u32).unwrap();
            p.fill(color(bg));
            p
        };
        let clock = format!("{:02}:{:02}", now / 60 % 24, now % 60);
        panel(&mut p, 0., 0., w as f32, 80., 0., surface);
        text(&mut p, &self.bold, &clock, 114, 53, 26. * scale, ink);
        text(
            &mut p,
            &self.regular,
            if d.packages.dev() {
                "DEV · Offline"
            } else if w < 980 && scale > 1. {
                "Net / BAT N/A"
            } else {
                "Network N/A    Battery N/A"
            },
            w - if w < 980 && scale > 1. {
                210
            } else {
                220 + (100. * (scale - 1.)) as i32
            },
            52,
            22. * scale,
            ink,
        );
        let items = d.items();
        let top = items[0].y;
        if home && items[0].h > 150 {
            panel(
                &mut p,
                16.,
                (top - 12) as f32,
                (w - 32) as f32,
                224.,
                38.,
                surface,
            );
        }
        if home || locked {
            let cy = if w > h { 198 } else { 322 };
            panel(
                &mut p,
                (w / 2 - 250) as f32,
                (cy - 92) as f32,
                500.,
                184.,
                48.,
                surface,
            );
            text(&mut p, &self.regular, &clock, w / 2, cy + 13, 96., ink);
            text(
                &mut p,
                &self.bold,
                d.title(),
                w / 2,
                cy + 67,
                24. * scale,
                accent,
            );
        } else {
            text(
                &mut p,
                &self.bold,
                if d.notice == "Save failed" {
                    d.notice
                } else {
                    d.title()
                },
                w / 2,
                152,
                32. * scale,
                ink,
            );
            let lines: &[&str] = match d.overlay {
                2 if d.cards.is_empty() => &["No recent apps"],
                4 => &["Counter · Built in"],
                5 if d.cleared => &["No alerts"],
                5 => &[
                    "Counter · 2 tests",
                    "Saved · Updated",
                    "System · 1 test",
                    "Shell ready",
                ],
                6 => &["Camera N/A", "Mic N/A", "Lock hides alerts"],
                7 if d.packages.enabled => &["Velox OS 0.3 dev", "Linux ARM64", "Smithay · Pixman"],
                7 => &["Velox OS 0.2 dev", "Linux ARM64", "Smithay · Pixman"],
                _ => &[],
            };
            for (i, line) in lines.iter().enumerate() {
                let cols = if w > h && lines.len() > 2 { 2 } else { 1 };
                let x = w / cols * (i as i32 % cols) + w / cols / 2;
                let y = 184 + i as i32 / cols * 82;
                panel(
                    &mut p,
                    (x - w / cols / 2 + 32) as f32,
                    y as f32,
                    (w / cols - 64) as f32,
                    76.,
                    22.,
                    surface,
                );
                let heading = d.overlay == 5 && !d.cleared && i % 2 == 0;
                text(
                    &mut p,
                    &self.regular,
                    line,
                    x,
                    y + 53,
                    26. * scale,
                    if heading { accent } else { ink },
                );
            }
        }
        if !d.notice.is_empty() && home {
            panel(
                &mut p,
                32.,
                (top - 90) as f32,
                (w - 64) as f32,
                76.,
                24.,
                surface,
            );
            text(
                &mut p,
                &self.bold,
                d.notice,
                w / 2,
                top - 36,
                24. * scale,
                ink,
            );
        }
        if d.overlay >= 8 {
            let lines = d.packages.lines(d.overlay);
            let cols = if w > h { 2 } else { 1 };
            let gap = ((top - 180) / ((lines.len() as i32 + cols - 1) / cols).max(1)).clamp(28, 72);
            for (i, line) in lines.iter().enumerate() {
                let size = (25. * scale)
                    .min((w / cols - 70) as f32 / (line.chars().count().max(1) as f32 * 0.66))
                    .min(gap as f32 * 0.8);
                text(
                    &mut p,
                    &self.regular,
                    line,
                    w / cols * (i as i32 % cols) + w / cols / 2,
                    177 + gap * (i as i32 / cols + 1) - 8,
                    size,
                    ink,
                );
            }
        }
        for (index, item) in items.iter().enumerate() {
            let super::shell::Item {
                id,
                x,
                y,
                w: width,
                h: height,
                label,
            } = *item;
            let label = if home && id == 29 {
                d.packages.app()["name"].as_str().unwrap_or(label)
            } else {
                label
            };
            let selected = d.focus == Some(index)
                || d.pressed == Some(id)
                || d.feedback.is_some_and(|(n, _)| n == id);
            let disabled = id == 16 && d.cleared || home && id == 0 && d.busy.is_some();
            let (fill, fg) = if disabled {
                (0x475569, 0xffffff)
            } else if selected || locked {
                (accent, on)
            } else {
                (surface, ink)
            };
            panel(
                &mut p,
                x as f32,
                y as f32,
                width as f32,
                height as f32,
                30.,
                fill,
            );
            let cx = x + width / 2;
            if d.overlay == 2 && (100..=113).contains(&id) {
                if id >= 110 {
                    text(&mut p, &self.bold, "×", cx, y + 126, 44., fg);
                    continue;
                }
                let state = d
                    .cards
                    .iter()
                    .find(|c| c.id == id - 100)
                    .map(|c| c.phase.as_str())
                    .unwrap_or("");
                let status = match state {
                    "Reclaimed" => "Reopen",
                    "Frozen" => "Frozen",
                    "Failed" => "Retry",
                    "Starting" | "Thawing" => "Opening",
                    _ => "Running",
                };
                panel(
                    &mut p,
                    (x + 16) as f32,
                    (y + 26) as f32,
                    112.,
                    168.,
                    22.,
                    accent,
                );
                text(
                    &mut p,
                    &self.bold,
                    ["D", "+", "≡", "W"][id - 100],
                    x + 72,
                    y + 128,
                    50.,
                    on,
                );
                let mid = cx + 62;
                text(
                    &mut p,
                    &self.bold,
                    label,
                    mid,
                    y + 98,
                    30. * scale.min(1.4),
                    fg,
                );
                text(
                    &mut p,
                    &self.regular,
                    status,
                    mid,
                    y + 148,
                    24. * scale.min(1.4),
                    fg,
                );
                continue;
            }
            if height > 150 {
                let icon = [
                    0x005bb8, 0x644798, 0x11776c, 0x934433, 0x475569, 0x644798, 0x11776c, 0x005bb8,
                ][index];
                panel(
                    &mut p,
                    (cx - 46) as f32,
                    (y + 18) as f32,
                    92.,
                    92.,
                    28.,
                    icon,
                );
                text(
                    &mut p,
                    &self.bold,
                    if id == 42 {
                        "C"
                    } else if velox_session::multi() {
                        ["+", "D", "≡", "⚙", "L", "◐", "A", "W"][index]
                    } else {
                        ["+", "◐", "⚙", "L"][index]
                    },
                    cx,
                    y + 80,
                    50.,
                    0xffffff,
                );
            }
            if id == 29 && home && height > 150 {
                if let Some(icon) = &d.packages.icon {
                    p.draw_pixmap(
                        0,
                        0,
                        icon.as_ref(),
                        &PixmapPaint::default(),
                        Transform::from_row(
                            92. / 512.,
                            0.,
                            0.,
                            92. / 512.,
                            (cx - 46) as f32,
                            (y + 18) as f32,
                        ),
                        None,
                    );
                }
            }
            if !home && !locked && width >= 500 && scale <= 1.5 {
                let glyph = match id {
                    10 => "◐",
                    11 => "≡",
                    12 => "↻",
                    13 => "≈",
                    14 => "T",
                    15 => "•",
                    18 => "◇",
                    19 | 4 => "i",
                    0 => "×",
                    _ => "›",
                };
                text(
                    &mut p,
                    &self.bold,
                    glyph,
                    x + 56,
                    y + 66,
                    38.,
                    if selected { fg } else { accent },
                );
            }
            let size = if home { 22. } else { 26. } * scale;
            text(
                &mut p,
                &self.regular,
                label,
                cx,
                if height > 150 {
                    y + 165
                } else {
                    y + 52 + (size * 0.35) as i32
                },
                size,
                fg,
            );
        }
        panel(
            &mut p,
            (w / 2 - 70) as f32,
            (h - 40) as f32,
            140.,
            10.,
            5.,
            if home || locked { 0xffffff } else { ink },
        );
        let mut bytes = p.take();
        for px in bytes.chunks_exact_mut(4) {
            px.swap(0, 2);
        }
        bytes
    }
}

#[cfg(feature = "touch-test")]
impl Canvas {
    pub fn verify(&self) {
        let mut n = 0;
        for (a, b) in [(320, 640), (360, 720), (360, 800), (390, 844), (430, 932)] {
            for (width, height) in [(a, b), (b, a)] {
                for night in [false, true] {
                    for font in 0..=2 {
                        let mut d = Desktop {
                            layout: velox_shell::mobile::Layout {
                                width,
                                height,
                                viewport_height: height,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        d.settings.night = night;
                        d.settings.font = font;
                        for enabled in [false, true] {
                            d.settings.rotation = enabled;
                            d.settings.reduce = enabled;
                            d.settings.buttons = enabled;
                            d.cleared = enabled;
                            d.retry = enabled;
                            for (page, overlay) in [
                                (Page::Locked, 0),
                                (Page::Home, 0),
                                (Page::System, 0),
                                (Page::Home, 2),
                                (Page::Home, 3),
                                (Page::Home, 4),
                                (Page::Home, 5),
                                (Page::System, 6),
                                (Page::System, 7),
                            ] {
                                d.page = page;
                                d.overlay = overlay;
                                let items = d.items();
                                for (i, it) in items.iter().enumerate() {
                                    assert!(
                                        it.w >= 96
                                            && it.h >= 96
                                            && it.x >= 32
                                            && it.x + it.w <= 2 * width - 32
                                            && it.y >= 176
                                            && it.y + it.h <= 2 * height - 80
                                    );
                                    assert_eq!(
                                        d.hit_at((it.x + it.w / 2, it.y + it.h / 2)),
                                        Some(it.id)
                                    );
                                    for other in &items[..i] {
                                        assert!(
                                            it.x >= other.x + other.w + 16
                                                || it.y >= other.y + other.h + 16
                                        );
                                    }
                                    let size = if page == Page::Home && overlay == 0 {
                                        22.
                                    } else {
                                        26.
                                    } * (1. + f32::from(font) * 0.5);
                                    let pixels: f32 = it
                                        .label
                                        .chars()
                                        .map(|c| self.regular.metrics(c, size).advance_width)
                                        .sum();
                                    assert!(
                                        pixels <= it.w as f32 - 8.,
                                        "{} {pixels} {}",
                                        it.label,
                                        it.w
                                    );
                                }
                                n += 1;
                            }
                        }
                    }
                }
            }
        }
        eprintln!("Shell matrix PASS layouts={n}");
    }
}

impl Canvas {
    fn capture_view(&mut self, d: &Desktop, w: i32, h: i32) -> Vec<u8> {
        let key = (
            w,
            h,
            d.settings.night,
            d.settings.font,
            d.focus,
            d.pressed,
            d.camera.as_ref().map(|c| (c.angle, c.review, c.source)),
        );
        if self.camera_background.as_ref().map(|c| c.0) != Some(key) {
            self.camera_background = Some((key, self.camera_chrome(d, w, h)));
        }
        // Cache only controls, never the captured image.
        let mut b = self.camera_background.as_ref().unwrap().1.clone();
        if let Some(c) = &d.camera {
            if c.pixels.len() == 230404 {
                let (pw, ph) = if c.angle % 2 == 0 {
                    (320, 240)
                } else {
                    (240, 320)
                };
                let (w, h) = (w as usize, h as usize);
                let scale = (w.saturating_sub(64) / pw)
                    .min(h.saturating_sub(390) / ph)
                    .min(2);
                if scale > 0 {
                    let (dx, dy) = ((w - pw * scale) / 2, 96 + (h - 390 - ph * scale) / 2);
                    for (y, row) in c.pixels[4..].chunks_exact(pw * 3).enumerate() {
                        let i = ((y * scale + dy) * w + dx) * 4;
                        for (out, rgb) in b[i..i + pw * scale * 4]
                            .chunks_exact_mut(scale * 4)
                            .zip(row.chunks_exact(3))
                        {
                            let pixel = [rgb[2], rgb[1], rgb[0], 255];
                            out[..4].copy_from_slice(&pixel);
                            if scale == 2 {
                                out[4..].copy_from_slice(&pixel)
                            }
                        }
                        if scale == 2 {
                            b.copy_within(i..i + pw * 8, i + w * 4)
                        }
                    }
                } else if w >= 160 && h >= 480 {
                    let fw = (w - 64).min((h - 390) * pw / ph);
                    let fh = fw * ph / pw;
                    for y in 0..fh {
                        for x in 0..fw {
                            let i = 4 + 3 * ((y * ph / fh) * pw + x * pw / fw);
                            let j = 4 * ((96 + y) * w + (w - fw) / 2 + x);
                            b[j..j + 4].copy_from_slice(&[
                                c.pixels[i + 2],
                                c.pixels[i + 1],
                                c.pixels[i],
                                255,
                            ]);
                        }
                    }
                }
            }
        }
        b
    }
    fn camera_chrome(&self, d: &Desktop, w: i32, h: i32) -> Vec<u8> {
        let mut p = Pixmap::new(w as _, h as _).unwrap();
        let (bg, ink, card, accent, on) = if d.settings.night {
            (0x101418, 0xf2f5f8, 0x1b222a, 0x8fc5ff, 0x092644)
        } else {
            (0xe6f1fa, 0x15202b, 0xffffff, 0x005bb8, 0xffffff)
        };
        let scale = 1. + 0.5 * d.settings.font as f32;
        p.fill(color(bg));
        panel(&mut p, 0., 0., w as f32, 88., 0., card);
        text(
            &mut p,
            &self.bold,
            "Camera",
            128,
            56,
            27. * scale.min(1.7),
            ink,
        );
        if let Some(c) = &d.camera {
            let status = if c.review { "Review" } else { "In use" };
            if !c.review {
                circle(&mut p, (w - 210) as _, 44., 12., 0x008860)
            }
            text(
                &mut p,
                &self.bold,
                status,
                w - 110,
                55,
                25. * scale.min(1.6),
                ink,
            );
            text(
                &mut p,
                &self.regular,
                &format!(
                    "{}  ·  640 × 480  ·  {}°",
                    c.source,
                    u16::from(c.angle) * 90
                ),
                w / 2,
                h - 246,
                22. * scale.min(1.6),
                ink,
            );
        } else {
            text(
                &mut p,
                &self.bold,
                "Use the camera?",
                w / 2,
                h / 2 - 92,
                36. * scale.min(1.7),
                ink,
            );
            text(
                &mut p,
                &self.regular,
                "Velox Camera",
                w / 2,
                h / 2 - 18,
                28. * scale,
                accent,
            );
            text(
                &mut p,
                &self.regular,
                "Review before saving.",
                w / 2,
                h / 2 + 50,
                26. * scale,
                ink,
            );
        }
        for (i, item) in d.items().iter().enumerate() {
            let main = matches!(item.id, 43 | 44 | 46);
            if d.focus == Some(i) {
                panel(
                    &mut p,
                    (item.x - 5) as _,
                    (item.y - 5) as _,
                    (item.w + 10) as _,
                    122.,
                    33.,
                    ink,
                )
            }
            panel(
                &mut p,
                item.x as _,
                item.y as _,
                item.w as _,
                112.,
                28.,
                if d.pressed == Some(item.id) {
                    0x476786
                } else if main {
                    accent
                } else {
                    card
                },
            );
            text(
                &mut p,
                &self.bold,
                item.label,
                item.x + item.w / 2,
                item.y + 66,
                (25. * scale).min(item.w as f32 / (0.68 * item.label.len() as f32)),
                if main { on } else { ink },
            );
        }
        panel(&mut p, (w / 2 - 70) as _, (h - 40) as _, 140., 10., 5., ink);
        let mut b = p.take();
        for px in b.chunks_exact_mut(4) {
            px.swap(0, 2)
        }
        b
    }
}
