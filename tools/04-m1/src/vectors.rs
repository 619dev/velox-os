use super::*;
use std::{
    os::unix::net::UnixStream,
    sync::{Arc, Mutex},
};
fn send(s: &mut State, k: &str, b: Vec<u8>) -> Vec<u8> {
    let (sock, _) = UnixStream::pair().unwrap();
    s.handle(
        k,
        60001,
        transport::Route::Unix(Arc::new(Mutex::new(sock))),
        b,
    )
    .into_iter()
    .map(|(_, b)| b[3])
    .collect()
}
#[test]
fn vectors() {
    for line in include_str!("../vectors.txt").lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let p: Vec<u32> = fields[1..14].iter().map(|v| v.parse().unwrap()).collect();
        let mut s = State::new(1);
        assert_eq!(send(&mut s, "a", packet(32, 0, 1, 0, 1, 1)), [0]);
        let mut b = vec![0x5a; (p[0] as usize).max(32)];
        for i in 0..4 {
            b[i] = p[i + 1] as u8
        }
        for i in 1..8 {
            put(&mut b, i, p[i + 4])
        }
        b.truncate(p[0] as usize);
        let mut codes = send(&mut s, "a", b);
        let action = p[12];
        let mut op = |k: &str, id, cmd| {
            let mut b = packet(32, cmd, id, if k == "a" { 1 } else { 2 }, 1, 1);
            put(&mut b, 6, 2);
            codes.extend(send(&mut s, k, b));
        };
        match action {
            0 => (),
            1 | 2 => {
                op("a", 3, if action == 1 { 4 } else { 5 });
                op("a", 4, 5)
            }
            3 => {
                thread::sleep(Duration::from_millis(3));
                op("a", 3, 5)
            }
            4 => {
                s.gone("a");
                assert_eq!(send(&mut s, "b", packet(32, 0, 1, 0, 1, 1)), [0]);
                codes.extend(send(&mut s, "b", packet(32, 1, 3, 1, 1, 1)))
            }
            5 => {
                op("a", 3, 6);
                op("a", 4, 5)
            }
            6 => {
                assert_eq!(send(&mut s, "b", packet(32, 0, 1, 0, 1, 1)), [0]);
                let mut b = packet(32, 4, 2, 2, 1, 1);
                put(&mut b, 6, 2);
                codes.extend(send(&mut s, "b", b));
                let mut b = packet(32, 4, 3, 1, 1, 1);
                put(&mut b, 6, 2);
                codes.extend(send(&mut s, "a", b));
            }
            _ => panic!(),
        }
        let mut text = codes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        if action == 4 {
            text = format!("disconnect,{text}")
        }
        assert_eq!(text, fields[14], "{}", fields[0]);
        println!("VECTOR {} {}", fields[0], text);
    }
}
