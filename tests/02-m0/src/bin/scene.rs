#![forbid(unsafe_code)]
use ab_glyph::{Font as _, FontArc, ScaleFont};
use fontdue::{Font, FontSettings};
use std::{hint::black_box, time::Instant};
use tiny_skia::{Paint, Pixmap, Rect, Transform};

fn pss() -> u64 {
    std::fs::read_to_string("/proc/self/smaps_rollup")
        .unwrap()
        .lines()
        .find(|s| s.starts_with("Pss:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
fn rows(scene: &str, frame: usize) -> Vec<(i32, String)> {
    match scene {
        "lock" => vec![(220, "09:41".into()), (580, "解锁 Unlock".into())],
        "list" => (0..12)
            .map(|i| (36 + i * 56, format!("项目 Item {}", i + frame as i32)))
            .collect(),
        "editor" => vec![
            (32, "草稿 Draft".into()),
            (116, "今天去公园 Velox".into()),
            (400, "拼音 pin yin".into()),
            (500, "公园 公元".into()),
        ],
        _ => panic!(),
    }
}
fn run(scene: &str, name: &str, start: Instant, mut draw: impl FnMut(usize)) {
    let mut frames = vec![];
    draw(0);
    let first = start.elapsed().as_micros();
    for n in 1..=30 {
        let tick = Instant::now();
        draw(n);
        frames.push(tick.elapsed().as_micros());
    }
    frames.sort();
    println!(
        "M0 scene={scene} ui={name} first_us={first} pss_kib={} p50_us={} p95_us={} max_us={}",
        pss(),
        (frames[14] + frames[15]) / 2,
        frames[28],
        frames[29]
    );
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let (name, scene) = (&args[1], &args[2]);
    let start = Instant::now();
    let data = std::fs::read(&args[3]).unwrap();
    if name == "egui" {
        let ctx = egui::Context::default();
        let mut defs = egui::FontDefinitions::empty();
        defs.font_data
            .insert("wqy".into(), egui::FontData::from_owned(data).into());
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            defs.families.insert(family, vec!["wqy".into()]);
        }
        ctx.set_fonts(defs);
        ctx.enable_accesskit();
        ctx.set_pixels_per_point(2.);
        let mut draft = "今天去公园 Velox".to_owned();
        run(scene, name, start, |n| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(360., 720.),
                )),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    for (y, s) in rows(scene, n) {
                        let id = egui::FontId::proportional(16.);
                        assert!(ui.fonts(|f| f.has_glyphs(&id, &s)));
                        let rect = egui::Rect::from_min_size(
                            egui::pos2(16., y as f32),
                            egui::vec2(328., 48.),
                        );
                        if scene == "editor" && y == 116 {
                            ui.put(rect, egui::TextEdit::singleline(&mut draft));
                        } else {
                            let _ =
                                ui.put(rect, egui::Button::new(egui::RichText::new(s).size(16.)));
                        }
                    }
                });
            });
            assert!(out.platform_output.accesskit_update.is_some());
            let mesh = ctx.tessellate(out.shapes, out.pixels_per_point);
            assert!(!mesh.is_empty());
            black_box(mesh);
        });
    } else {
        let (full, lazy) = match name.as_str() {
            "tiny" => (
                Some(Font::from_bytes(data, FontSettings::default()).unwrap()),
                None,
            ),
            "lazy" => (None, Some(FontArc::try_from_vec(data).unwrap())),
            _ => panic!(),
        };
        let mut p = Pixmap::new(720, 1440).unwrap();
        let mut paint = Paint::default();
        paint.set_color_rgba8(27, 34, 42, 255);
        run(scene, name, start, |n| {
            p.fill(tiny_skia::Color::BLACK);
            for (y, s) in rows(scene, n) {
                p.fill_rect(
                    Rect::from_xywh(32., (y * 2) as f32, 656., 96.).unwrap(),
                    &paint,
                    Transform::identity(),
                    None,
                );
                let mut left = 60;
                for ch in s.chars() {
                    if let Some(face) = &lazy {
                        let font = face
                            .as_scaled(face.height_unscaled() * 32. / face.units_per_em().unwrap());
                        let glyph = font.scaled_glyph(ch);
                        assert_ne!(glyph.id.0, 0);
                        let advance = font.h_advance(glyph.id);
                        if let Some(outline) = face.outline_glyph(glyph) {
                            let bounds = outline.px_bounds();
                            outline.draw(|x, row, alpha| {
                                let x = left + bounds.min.x as i32 + x as i32;
                                let row = 2 * y + 60 + bounds.min.y as i32 + row as i32;
                                let at = ((row * 720 + x) * 4) as usize;
                                p.data_mut()[at..at + 3].fill((alpha * 255.) as u8);
                            });
                        }
                        left += advance as i32;
                        continue;
                    }
                    let font = full.as_ref().unwrap();
                    assert_ne!(font.lookup_glyph_index(ch), 0);
                    let (m, alpha) = font.rasterize(ch, 32.);
                    for (i, v) in alpha.into_iter().enumerate() {
                        let x = left + m.xmin + (i % m.width) as i32;
                        let row = 2 * y + 60 - m.ymin - m.height as i32 + (i / m.width) as i32;
                        let at = ((row * 720 + x) * 4) as usize;
                        if v != 0 {
                            p.data_mut()[at..at + 3].fill(v);
                        }
                    }
                    left += m.advance_width as i32;
                }
            }
            black_box(p.data());
        });
    }
}
