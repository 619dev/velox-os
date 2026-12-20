//! Never map a caller's file. Check immutable size before a bounded positioned read.
use super::hal::Outcome;
use std::{
    fs::File,
    io::Write,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::FileExt,
    },
};
use zbus::zvariant::OwnedFd as BusFd;
const SEALS: i32 = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;

pub fn seal(bytes: &[u8]) -> std::io::Result<BusFd> {
    // SAFETY: static C string, transfer the newly created descriptor exactly once.
    let fd = unsafe {
        libc::memfd_create(
            c"velox-object".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(bytes)?;
    // SAFETY: fd is live and F_ADD_SEALS takes an integer bitmask.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(OwnedFd::from(f).into())
}
pub fn read(fd: BusFd, size: u32) -> Outcome<Vec<u8>> {
    let f = File::from(OwnedFd::from(fd));
    // SAFETY: f owns this descriptor for the duration of the query.
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GET_SEALS) };
    if flags < 0
        || flags & SEALS != SEALS
        || f.metadata().map_err(|_| "Invalid")?.len() != u64::from(size)
    {
        return Err("Invalid");
    }
    let mut buf = vec![0; size as usize];
    f.read_exact_at(&mut buf, 0).map_err(|_| "Invalid")?;
    Ok(buf)
}
