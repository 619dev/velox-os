use crate::{HEIGHT, Result, WIDTH};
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
    pixels: &[u8],
) -> Result<()> {
    if pixels.len() != (WIDTH * HEIGHT * 4) as usize {
        return Err("invalid XRGB frame size".into());
    }
    let mut file = tempfile::tempfile()?;
    file.write_all(pixels)?;
    let shm = shm.as_ref().ok_or("no wl_shm")?;
    let surface = surface.as_ref().ok_or("no wl_surface")?;
    let pool = shm.create_pool(file.as_fd(), pixels.len() as i32, handle, ());
    let buf = pool.create_buffer(
        0,
        WIDTH,
        HEIGHT,
        WIDTH * 4,
        wl_shm::Format::Xrgb8888,
        handle,
        (),
    );
    pool.destroy();
    surface.attach(Some(&buf), 0, 0);
    surface.damage(0, 0, WIDTH, HEIGHT);
    surface.commit();
    Ok(())
}
