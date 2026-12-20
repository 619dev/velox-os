use crate::Result;
use std::{io::Write, os::fd::AsFd};
use wayland_client::{
    Dispatch, QueueHandle,
    protocol::{wl_buffer, wl_shm, wl_shm_pool, wl_surface},
};

/// Submit one immutable full-screen frame. Each client releases its buffer on wl_buffer.release.
pub fn submit<
    D: Dispatch<wl_shm_pool::WlShmPool, ()> + Dispatch<wl_buffer::WlBuffer, ()> + 'static,
>(
    shm: &Option<wl_shm::WlShm>,
    surface: &Option<wl_surface::WlSurface>,
    handle: &QueueHandle<D>,
    layout: crate::mobile::Layout,
    pixels: &[u8],
) -> Result<()> {
    let (width, height) = layout.size();
    if pixels.len() != (width * height * 4) as usize {
        return Err("invalid XRGB frame size".into());
    }
    // Keep trusted surfaces, including camera preview, off filesystem-backed temp files.
    let mut file = std::fs::File::from(rustix::fs::memfd_create(
        "velox-frame",
        rustix::fs::MemfdFlags::CLOEXEC,
    )?);
    file.write_all(pixels)?;
    let shm = shm.as_ref().ok_or("no wl_shm")?;
    let surface = surface.as_ref().ok_or("no wl_surface")?;
    let pool = shm.create_pool(file.as_fd(), pixels.len() as i32, handle, ());
    let buf = pool.create_buffer(
        0,
        width,
        height,
        width * 4,
        wl_shm::Format::Xrgb8888,
        handle,
        (),
    );
    pool.destroy();
    surface.set_buffer_scale(layout.scale);
    surface.attach(Some(&buf), 0, 0);
    surface.damage(0, 0, layout.width, layout.height);
    surface.commit();
    Ok(())
}
