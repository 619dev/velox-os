// SPDX-License-Identifier: AGPL-3.0-only
//! Logical shell coordinates are shared by rendering, gestures and clients.
use velox_shell::{HEIGHT, WIDTH};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Scanout {
    Native,
    Waffle,
}

impl Scanout {
    pub fn size(self) -> (u32, u32) {
        match self {
            Self::Native => (WIDTH as u32, HEIGHT as u32),
            Self::Waffle => (1440, 3168),
        }
    }

    pub fn touch(self, [x, y]: [f64; 2]) -> [f64; 2] {
        match self {
            Self::Native => [x, y],
            Self::Waffle => [x, (y * 3167. - 144.) / 2879.],
        }
    }

    pub fn copy(self, src: &[u8], dest: &mut [u8], pitch: usize) -> Result<(), &'static str> {
        let stride = WIDTH as usize * 4;
        let (w, h) = self.size();
        if src.len() != stride * HEIGHT as usize
            || pitch < w as usize * 4
            || pitch.checked_mul(h as usize).is_none_or(|n| n > dest.len())
        {
            return Err("bad scanout geometry");
        }
        if self == Self::Native {
            for (row, pixels) in dest.chunks_exact_mut(pitch).zip(src.chunks_exact(stride)) {
                row[..stride].copy_from_slice(pixels);
            }
            return Ok(());
        }
        // Integer 2x scaling avoids distorting the shell on the taller panel.
        let (top, rest) = dest.split_at_mut(144 * pitch);
        top.fill(0);
        let (content, bottom) = rest.split_at_mut(2880 * pitch);
        bottom[..144 * pitch].fill(0);
        for (pair, pixels) in content
            .chunks_exact_mut(2 * pitch)
            .zip(src.chunks_exact(stride))
        {
            let (first, second) = pair.split_at_mut(pitch);
            for (out, pixel) in first.chunks_exact_mut(8).zip(pixels.chunks_exact(4)) {
                out[..4].copy_from_slice(pixel);
                out[4..].copy_from_slice(pixel);
            }
            second[..2 * stride].copy_from_slice(&first[..2 * stride]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waffle_pixels_and_touch_share_edges() {
        let pitch = 1440 * 4 + 32;
        let mut screen = vec![42; pitch * 3168];
        let mut src = vec![1; 720 * 1440 * 4];
        src[..4].fill(7);
        Scanout::Waffle.copy(&src, &mut screen, pitch).unwrap();
        for y in [144, 145] {
            assert_eq!(&screen[y * pitch..y * pitch + 8], &[7; 8]);
            assert_eq!(screen[y * pitch + 8], 1);
        }
        for y in [0, 143, 3024, 3167] {
            assert_eq!(screen[y * pitch], 0);
            assert!(!(0.0..=1.0).contains(&Scanout::Waffle.touch([0., y as f64 / 3167.])[1]));
        }
        assert_eq!(Scanout::Waffle.touch([0., 144. / 3167.]), [0., 0.]);
        assert_eq!(Scanout::Waffle.touch([1., 3023. / 3167.]), [1., 1.]);
        assert_eq!(screen[3023 * pitch + 5759], 1);
        assert!(Scanout::Waffle.copy(&src, &mut screen, 5759).is_err());
        assert!(Scanout::Waffle.copy(&src, &mut screen, usize::MAX).is_err());
    }
}
