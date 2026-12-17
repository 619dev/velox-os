#![forbid(unsafe_code)]
use input::{
    Event, Libinput, LibinputInterface,
    event::touch::{TouchEvent, TouchEventPosition, TouchEventSlot},
};
use std::{
    os::fd::OwnedFd,
    path::Path,
    time::{Duration, Instant},
};
struct Reader;
impl LibinputInterface for Reader {
    fn open_restricted(&mut self, path: &Path, flags: i32) -> Result<OwnedFd, i32> {
        use rustix::fs::{Mode, OFlags, open};
        open(path, OFlags::from_bits_retain(flags as u32), Mode::empty())
            .map_err(|e| e.raw_os_error())
    }
    fn close_restricted(&mut self, fd: OwnedFd) {
        drop(fd);
    }
}
fn main() {
    let mut context = Libinput::new_from_path(Reader);
    let path = std::env::args().nth(1).unwrap();
    let start = Instant::now();
    let device = context.path_add_device(&path).expect("libinput device");
    eprintln!(
        "M0 libinput ready device={} init_us={}",
        device.name(),
        start.elapsed().as_micros()
    );
    let mut ups = 0;
    while start.elapsed() < Duration::from_secs(120) {
        context.dispatch().unwrap();
        for e in &mut context {
            if let Event::Touch(ev) = e {
                match ev {
                    TouchEvent::Down(d) => eprintln!(
                        "M0 li down {} {:.0} {:.0}",
                        d.seat_slot(),
                        d.x_transformed(720),
                        d.y_transformed(1440)
                    ),
                    TouchEvent::Motion(d) => eprintln!(
                        "M0 li move {} {:.0} {:.0}",
                        d.seat_slot(),
                        d.x_transformed(720),
                        d.y_transformed(1440)
                    ),
                    TouchEvent::Up(d) => {
                        eprintln!("M0 li up {}", d.seat_slot());
                        ups += 1;
                    }
                    _ => {}
                }
            }
        }
        if ups >= 2 {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("no multi-touch");
}
