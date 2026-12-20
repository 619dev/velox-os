//! Single foreground session. Only the authenticated proxy may move focus.
use super::{
    data,
    hal::{Outcome, Token},
    OwnedFd,
};
use std::{ffi::c_void, ptr};

const NODE: &str = "/dev/snd/pcmC0D0p";
pub fn present() -> bool {
    std::path::Path::new(NODE).exists()
}

// Linux libasound ABI. The handle stays on the service thread.
#[link(name = "libasound.so.2", kind = "dylib", modifiers = "+verbatim")]
extern "C" {
    fn snd_pcm_open(p: *mut *mut c_void, name: *const libc::c_char, stream: i32, mode: i32) -> i32;
    fn snd_pcm_set_params(
        p: *mut c_void,
        fmt: i32,
        access: i32,
        ch: u32,
        rate: u32,
        resample: i32,
        latency: u32,
    ) -> i32;
    fn snd_pcm_writei(p: *mut c_void, b: *const c_void, n: libc::c_ulong) -> libc::c_long;
    fn snd_pcm_prepare(p: *mut c_void) -> i32;
    fn snd_pcm_delay(p: *mut c_void, delay: *mut libc::c_long) -> i32;
    fn snd_pcm_nonblock(p: *mut c_void, mode: i32) -> i32;
    fn snd_pcm_drain(p: *mut c_void) -> i32;
    fn snd_pcm_drop(p: *mut c_void) -> i32;
    fn snd_pcm_close(p: *mut c_void) -> i32;
}
struct Pcm(*mut c_void);
impl Drop for Pcm {
    fn drop(&mut self) {
        // SAFETY: unique open handle, never used after close.
        unsafe {
            snd_pcm_drop(self.0);
            snd_pcm_close(self.0);
        }
    }
}
impl Pcm {
    fn open() -> Outcome<Self> {
        let mut p = ptr::null_mut();
        // SAFETY: valid out pointer and static NUL-terminated playback endpoint, nonblocking.
        let rc = unsafe { snd_pcm_open(&mut p, c"hw:0,0".as_ptr(), 0, 1) };
        if rc < 0 {
            eprintln!("pcm open {rc}");
            return Err("Unavailable");
        }
        let pcm = Self(p);
        // SAFETY: live handle, S16_LE interleaved stereo. No software resampling.
        let rc = unsafe { snd_pcm_set_params(p, 2, 3, 2, 48000, 0, 200000) };
        if rc < 0 {
            eprintln!("pcm setup {rc}");
            return Err("Unsupported");
        }
        Ok(pcm)
    }
    fn write(&self, b: &[[i16; 2]]) -> i64 {
        // SAFETY: b holds exactly b.len() complete stereo frames for this synchronous call.
        unsafe { snd_pcm_writei(self.0, b.as_ptr().cast(), b.len() as _) }
    }
}

fn decode(b: &[u8]) -> Outcome<Vec<[i16; 2]>> {
    if !(46..=192044).contains(&b.len()) {
        return Err("Invalid");
    }
    let word = |i| u16::from_le_bytes([b[i], b[i + 1]]);
    let num = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
    let ch = word(22) as usize;
    if &b[..4] != b"RIFF"
        || num(4) != b.len() - 8
        || &b[8..16] != b"WAVEfmt "
        || num(16) != 16
        || word(20) != 1
        || !matches!(ch, 1 | 2)
        || num(24) != 48000
        || num(28) != 96000 * ch
        || word(32) as usize != 2 * ch
        || word(34) != 16
        || &b[36..40] != b"data"
        || num(40) != b.len() - 44
        || num(40) % (2 * ch) != 0
        || num(40) > 96000 * ch
    {
        return Err("Invalid");
    }
    Ok((44..b.len())
        .step_by(ch * 2)
        .map(|i| [word(i) as i16, word(i + 2 * (ch - 1)) as i16])
        .collect())
}

#[derive(Default)]
pub struct Player {
    focus: Option<(String, Token)>,
    seq: u64,
    pcm: Option<Pcm>,
    samples: Vec<[i16; 2]>,
    cursor: usize,
    total: u64,
    left: u64,
    volume: u32,
    frames: u64,
    xruns: u32,
    paused: bool,
    silence: usize,
}
impl Player {
    pub fn clear(&mut self) {
        self.pcm = None;
        self.focus = None;
        self.samples = Vec::new();
        self.paused = false;
        self.left = 0;
        self.silence = 0;
    }
    pub fn gone(&mut self, name: &str) {
        if self.focus.as_ref().is_some_and(|x| x.0 == name) {
            self.clear()
        }
    }
    pub fn focus(&mut self, name: &str, e: u64, g: u64) -> Outcome<Token> {
        self.clear();
        self.seq = self.seq.checked_add(1).ok_or("Limit")?;
        let t = (e, g, self.seq);
        self.focus = Some((name.into(), t));
        self.volume = 25;
        self.frames = 0;
        self.xruns = 0;
        Ok(t)
    }
    pub fn check(&self, name: &str, t: Token) -> Outcome<()> {
        if self.focus.as_ref().is_some_and(|x| x.0 == name && x.1 == t) {
            Ok(())
        } else {
            Err("Stale")
        }
    }
    pub fn play(&mut self, fd: OwnedFd, size: u32, n: u32) -> Outcome<()> {
        if self.pcm.is_some() || self.paused {
            return Err("Busy");
        }
        if !(46..=192044).contains(&size) || !(1..=3600).contains(&n) {
            return Err("Invalid");
        }
        let samples = decode(&data::read(fd, size)?)?;
        self.pcm = Some(Pcm::open()?);
        self.left = samples.len() as u64 * n as u64;
        self.total = self.left;
        self.samples = samples;
        self.cursor = 0;
        Ok(())
    }
    pub fn control(&mut self, op: &str, value: u32) -> Outcome<()> {
        match op {
            "Volume" if value <= 80 => self.volume = value,
            "Pause" if self.pcm.is_some() => {
                let mut delay = 0;
                // SAFETY: live PCM and writable frame count. Restore queued frames on resume.
                if unsafe { snd_pcm_delay(self.pcm.as_ref().unwrap().0, &mut delay) } >= 0 {
                    let back = (delay.max(0) as u64).min(self.total - self.left);
                    self.left += back;
                    self.frames -= back;
                    self.cursor = ((self.total - self.left) % self.samples.len() as u64) as usize;
                }
                self.pcm = None;
                self.paused = true;
            }
            "Resume" if self.paused => {
                self.pcm = Some(Pcm::open()?);
                self.paused = false;
            }
            "Stop" | "Revoke" => self.clear(),
            _ => return Err("Invalid"),
        }
        Ok(())
    }
    pub fn status(&self) -> (u64, u32, u32, bool, bool) {
        (
            self.frames,
            self.xruns,
            self.volume,
            self.paused,
            self.pcm.is_some(),
        )
    }
    pub fn running(&self) -> bool {
        self.pcm.is_some()
    }
    pub fn pump(&mut self) {
        let Some(p) = &self.pcm else { return };
        if self.left == 0 {
            // SAFETY: only the final hardware buffer remains (target 200 ms).
            // A stalled driver is bounded by the service watchdog.
            let rc = unsafe {
                if snd_pcm_nonblock(p.0, 0) < 0 {
                    -1
                } else {
                    snd_pcm_drain(p.0)
                }
            };
            if rc < 0 {
                self.clear();
                return;
            }
            self.pcm = None;
            self.samples = Vec::new();
            return;
        }
        let mut block = [[0i16; 2]; 2400];
        let quiet = self.silence > 0;
        let n = if quiet {
            self.silence
        } else {
            (self.left as usize).min(block.len())
        };
        if !quiet {
            for (i, out) in block[..n].iter_mut().enumerate() {
                *out = self.samples[(self.cursor + i) % self.samples.len()]
                    .map(|s| (i32::from(s) * self.volume as i32 / 100) as i16);
            }
        }
        let rc = p.write(&block[..n]);
        if rc == -i64::from(libc::EAGAIN) {
            return;
        }
        if rc == -i64::from(libc::EPIPE) {
            self.xruns += 1;
            // SAFETY: prepare the same PCM after an underrun, then insert 10 ms of silence.
            if unsafe { snd_pcm_prepare(p.0) } == 0 {
                self.silence = 480;
                return;
            }
        }
        if rc < 0 {
            eprintln!("pcm write {rc}");
            self.clear();
            return;
        }
        if quiet {
            self.silence -= rc as usize;
            return;
        }
        self.cursor = (self.cursor + rc as usize) % self.samples.len();
        self.left -= rc as u64;
        self.frames += rc as u64;
    }
}
