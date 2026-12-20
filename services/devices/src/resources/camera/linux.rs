//! Linux LP64 single-plane capture. The ioctl constants include the UAPI structure sizes.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};
const LEN: usize = 640 * 480 * 2;
const VIDEO: u32 = 1;
const MMAP: u32 = 1;
const QUERY: u64 = 0xc0585609;
const QUEUE: u64 = 0xc058560f;
const DEQUEUE: u64 = 0xc0585611;

// All structures here are integer UAPI records, aligned for 64-bit fields.
#[repr(align(8))]
struct Record<const N: usize>([u32; N]);
impl<const N: usize> Record<N> {
    fn call(&mut self, f: &File, op: u64) -> io::Result<()> {
        assert_eq!(((op >> 16) & 0x3fff) as usize, N * 4);
        // SAFETY: the request size is checked and all pointers remain live for ioctl.
        if unsafe { libc::ioctl(f.as_raw_fd(), op, self.0.as_mut_ptr()) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
struct Map(*mut libc::c_void, usize);
impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: exclusive mapping returned from mmap, no borrow survives dequeue.
        unsafe {
            libc::munmap(self.0, self.1);
        }
    }
}
pub struct Device {
    f: File,
    maps: Vec<Map>,
    pub source: String,
}
impl Drop for Device {
    fn drop(&mut self) {
        let _ = Record([VIDEO]).call(&self.f, 0x40045613);
    }
}
fn buffer(i: u32) -> Record<22> {
    let mut b = Record([0; 22]);
    b.0[0] = i;
    b.0[1] = VIDEO;
    b.0[15] = MMAP;
    b
}
impl Device {
    pub fn open() -> io::Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(NODE)?;
        let mut cap = Record([0; 26]);
        cap.call(&f, 0x80685600)?;
        let flags = if cap.0[21] & 0x80000000 != 0 {
            cap.0[22]
        } else {
            cap.0[21]
        };
        if flags & 0x04000001 != 0x04000001 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let source = if cap.0[0] == u32::from_le_bytes(*b"vivi") {
            "Vivid"
        } else {
            "V4L2"
        };
        let mut fmt = Record([0; 52]);
        fmt.0[0] = VIDEO;
        fmt.0[2..5].copy_from_slice(&[640, 480, u32::from_le_bytes(*b"YUYV")]);
        fmt.call(&f, 0xc0d05605)?;
        if fmt.0[2..5] != [640, 480, u32::from_le_bytes(*b"YUYV")]
            || fmt.0[6] != 1280
            || fmt.0[7] != LEN as u32
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut rate = Record([0; 51]);
        rate.0[0] = VIDEO;
        rate.0[3] = 1;
        rate.0[4] = 15;
        let _ = rate.call(&f, 0xc0cc5616);
        let mut req = Record([2, VIDEO, MMAP, 0, 0]);
        req.call(&f, 0xc0145608)?;
        if req.0[0] != 2 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut maps = Vec::new();
        for i in 0..2 {
            let mut b = buffer(i);
            b.call(&f, QUERY)?;
            let n = b.0[18] as usize;
            if !(LEN..=LEN + 65536).contains(&n) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // SAFETY: query returned this buffer offset and length for the live capture fd.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    n,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    f.as_raw_fd(),
                    b.0[16] as _,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            maps.push(Map(p, n));
            buffer(i).call(&f, QUEUE)?;
        }
        Record([VIDEO]).call(&f, 0x40045612)?;
        Ok(Self {
            f,
            maps,
            source: source.into(),
        })
    }
    pub fn frame(&self, angle: u32, small: bool) -> Outcome<(u32, Vec<u8>)> {
        let mut b = buffer(0);
        if let Err(e) = b.call(&self.f, DEQUEUE) {
            return Err(if e.kind() == io::ErrorKind::WouldBlock {
                "Pending"
            } else {
                "Disconnected"
            });
        }
        let i = b.0[0] as usize;
        if i >= 2 || b.0[2] as usize != LEN || b.0[3] & 64 != 0 {
            return Err("Disconnected");
        }
        // SAFETY: this buffer is dequeued, its mapped size and bytesused were checked.
        let src = unsafe { std::slice::from_raw_parts(self.maps[i].0.cast::<u8>(), LEN) };
        let rgb = convert(
            src,
            angle,
            small,
            (self.source == "Vivid").then_some(b.0[14]),
        );
        buffer(i as u32)
            .call(&self.f, QUEUE)
            .map_err(|_| "Disconnected")?;
        Ok((b.0[14], rgb))
    }
}
pub fn convert(src: &[u8], angle: u32, small: bool, mark: Option<u32>) -> Vec<u8> {
    let step = if small { 2 } else { 1 };
    let (w, h) = (640 / step, 480 / step);
    let mut rgb = vec![0; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let i = (y * step * 640 + x * step) * 2;
            let c = 298 * (src[i] as i32 - 16);
            let u = src[(i & !3) + 1] as i32 - 128;
            let v = src[(i & !3) + 3] as i32 - 128;
            let j = 3 * match angle {
                1 => x * h + h - 1 - y,
                2 => w * h - 1 - y * w - x,
                3 => (w - 1 - x) * h + y,
                _ => y * w + x,
            };
            // Orientation fiducial and binary driver sequence, only on the virtual test card.
            if let Some(seq) = mark {
                if y * step < 16 && x * step < 272 {
                    let n = x * step / 16;
                    let value = if n == 0 || seq & (1 << (n - 1)) != 0 {
                        255
                    } else {
                        0
                    };
                    rgb[j..j + 3].fill(value);
                    continue;
                }
            }
            for (k, value) in [c + 409 * v, c - 100 * u - 208 * v, c + 516 * u]
                .into_iter()
                .enumerate()
            {
                rgb[j + k] = ((value + 128) >> 8).clamp(0, 255) as u8
            }
        }
    }
    rgb
}
