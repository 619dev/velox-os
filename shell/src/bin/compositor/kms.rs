use super::scanout::Scanout;
use smithay::{
    backend::drm::DrmDeviceFd,
    reexports::drm::{
        buffer::{Buffer, DrmFourcc},
        control::{Device, Mode, connector, crtc, dumbbuffer::DumbBuffer, framebuffer},
    },
};
use std::{fs::OpenOptions, os::fd::OwnedFd};
use velox_shell::Result;

pub struct Output {
    card: DrmDeviceFd,
    connector: connector::Handle,
    crtc: crtc::Handle,
    mode: Mode,
    buffers: [(DumbBuffer, framebuffer::Handle); 2],
    next: usize,
    pub scanout: Scanout,
}

impl Output {
    pub fn open() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/dri/card0")?;
        let card = DrmDeviceFd::new(OwnedFd::from(file).into());
        let res = card.resource_handles()?;
        let connected = res
            .connectors()
            .iter()
            .filter_map(|c| card.get_connector(*c, true).ok())
            .filter(|c| c.state() == connector::State::Connected)
            .collect::<Vec<_>>();
        let mut active = connected.iter().filter_map(|output| {
            if output.interface() != connector::Interface::DSI {
                return None;
            }
            let crtc = card.get_encoder(output.current_encoder()?).ok()?.crtc()?;
            let mode = card.get_crtc(crtc).ok()?.mode()?;
            (mode.size() == (1440, 3168)).then_some((output, mode, crtc, Scanout::Waffle))
        });
        let (output, mode, crtc, scanout) = if let Some(panel) = active.next() {
            if active.next().is_some() {
                return Err("ambiguous active panel".into());
            }
            panel
        } else {
            let (output, mode) = connected
                .iter()
                .find_map(|output| {
                    output
                        .modes()
                        .iter()
                        .find(|m| m.size() == (720, 1440))
                        .map(|m| (output, *m))
                })
                .ok_or("missing supported portrait mode")?;
            (
                output,
                mode,
                *res.crtcs().first().ok_or("no crtc")?,
                Scanout::Native,
            )
        };
        let allocate = || -> Result<_> {
            let buf = card.create_dumb_buffer(scanout.size(), DrmFourcc::Xrgb8888, 32)?;
            let fb = card.add_framebuffer(&buf, 24, 32)?;
            Ok((buf, fb))
        };
        let buffers = [allocate()?, allocate()?];
        Ok(Self {
            card,
            connector: output.handle(),
            crtc,
            mode,
            buffers,
            next: 0,
            scanout,
        })
    }

    pub fn present(&mut self, pixels: &[u8]) -> Result<()> {
        let (buf, fb) = &mut self.buffers[self.next];
        let pitch = buf.pitch() as usize;
        {
            let mut map = self.card.map_dumb_buffer(buf)?;
            self.scanout.copy(pixels, map.as_mut(), pitch)?;
        }
        self.card.set_crtc(
            self.crtc,
            Some(*fb),
            (0, 0),
            &[self.connector],
            Some(self.mode),
        )?;
        self.next ^= 1;
        Ok(())
    }
}
