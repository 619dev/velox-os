use super::{Ordering, STOP};
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
pub fn install() -> std::io::Result<()> {
    // Linux SIGTERM, installed before spawning threads. The process-lifetime
    // handler only stores to a lock-free atomic, without unwinding or allocation.
    if unsafe { libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t) }
        == libc::SIG_ERR
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
