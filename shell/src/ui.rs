use fontdue::Font;
use tiny_skia::*;
pub fn color(c: u32) -> Color {
    Color::from_rgba8((c >> 16) as u8, (c >> 8) as u8, c as u8, 255)
}
pub fn fill(p: &mut Pixmap, path: &Path, c: u32) {
    let mut ink = Paint::default();
    ink.set_color(color(c));
    p.fill_path(path, &ink, FillRule::Winding, Transform::identity(), None);
}
pub fn circle(p: &mut Pixmap, x: f32, y: f32, r: f32, c: u32) {
    if let Some(path) = PathBuilder::from_circle(x, y, r) {
        fill(p, &path, c)
    }
}
pub fn panel(p: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, r: f32, c: u32) {
    let mut b = PathBuilder::new();
    b.move_to(x + r, y);
    b.line_to(x + w - r, y);
    b.quad_to(x + w, y, x + w, y + r);
    b.line_to(x + w, y + h - r);
    b.quad_to(x + w, y + h, x + w - r, y + h);
    b.line_to(x + r, y + h);
    b.quad_to(x, y + h, x, y + h - r);
    b.line_to(x, y + r);
    b.quad_to(x, y, x + r, y);
    b.close();
    fill(p, &b.finish().unwrap(), c);
}
pub fn stroke(p: &mut Pixmap, pts: &[(f32, f32)], w: f32, c: u32) {
    let mut b = PathBuilder::new();
    b.move_to(pts[0].0, pts[0].1);
    for &(x, y) in &pts[1..] {
        b.line_to(x, y);
    }
    let mut ink = Paint::default();
    ink.set_color(color(c));
    p.stroke_path(
        &b.finish().unwrap(),
        &ink,
        &Stroke {
            width: w,
            line_cap: LineCap::Round,
            line_join: LineJoin::Round,
            ..Default::default()
        },
        Transform::identity(),
        None,
    );
}
pub fn text(p: &mut Pixmap, font: &Font, label: &str, x: i32, baseline: i32, size: f32, c: u32) {
    let width: f32 = label
        .chars()
        .map(|ch| font.metrics(ch, size).advance_width)
        .sum();
    let mut left = x as f32 - width / 2.;
    for ch in label.chars() {
        let (m, mask) = font.rasterize(ch, size);
        for (i, a) in mask.into_iter().enumerate() {
            let xx = left.round() as i32 + m.xmin + (i % m.width) as i32;
            let yy = baseline - m.ymin - m.height as i32 + (i / m.width) as i32;
            if !(0..p.width() as i32).contains(&xx) || !(0..p.height() as i32).contains(&yy) {
                continue;
            }
            let n = ((yy * p.width() as i32 + xx) * 4) as usize;
            for (dst, shift) in p.data_mut()[n..n + 3].iter_mut().zip([16, 8, 0]) {
                *dst = ((u32::from(*dst) * (255 - u32::from(a))
                    + ((c >> shift) & 255) * u32::from(a))
                    / 255) as u8;
            }
        }
        left += m.advance_width;
    }
}
