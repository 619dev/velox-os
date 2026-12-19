// Linux uapi/linux/uhid.h packed CREATE2, INPUT2 and GET_REPORT_REPLY.
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    thread,
    time::Duration,
};
fn main() {
    let level = std::env::args().nth(1).unwrap().parse::<u8>().unwrap();
    assert!(level <= 100);
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/uhid")
        .unwrap();
    let desc = [
        5, 1, 9, 5, 161, 1, 133, 1, 9, 48, 21, 0, 37, 127, 117, 8, 149, 1, 129, 2, 133, 2, 5, 6, 9,
        32, 21, 0, 37, 100, 117, 8, 149, 1, 129, 2, 192,
    ];
    let mut msg = vec![0; 280];
    msg[0] = 11;
    msg[4..13].copy_from_slice(b"Velox Pad");
    msg[260] = desc.len() as u8;
    msg[262] = 3;
    msg[264] = 237;
    msg[265] = 254;
    msg[268] = 3;
    msg[269] = 4;
    msg[272] = 1;
    msg.extend(desc);
    f.write_all(&msg).unwrap();
    let mut w = f.try_clone().unwrap();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(100));
        w.write_all(&[12, 0, 0, 0, 2, 0, 2, level]).unwrap();
    });
    let mut buf = [0; 4400];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n >= 9 && buf[0] == 9 {
            let mut r = [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2, level];
            r[4..8].copy_from_slice(&buf[4..8]);
            f.write_all(&r).unwrap();
        }
    }
}
