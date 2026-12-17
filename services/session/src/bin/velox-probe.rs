//! Unprivileged, headless worker for the M2 development image.
#![forbid(unsafe_code)]
use std::io::{self, Write};

fn main() -> io::Result<()> {
    let notify = std::env::var_os("NOTIFY_SOCKET").ok_or(io::ErrorKind::NotFound)?;
    let supervisor = std::os::unix::net::UnixDatagram::unbound()?;
    supervisor.connect(notify)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Ok(frame) = velox_session::line(&mut input) {
        if frame != "ping" {
            break;
        }
        writeln!(output, "pong {}", std::process::id())?;
        output.flush()?;
        supervisor.send(b"WATCHDOG=1")?;
    }
    Ok(())
}
