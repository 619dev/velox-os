use super::*;
use std::os::fd::OwnedFd as NativeFd;
#[test]
fn reject_unsealed_and_wrong_length() {
    let f = fs::File::open("/dev/null").unwrap();
    assert!(data::read(NativeFd::from(f).into(), 4).is_err());
    assert!(data::read(data::seal(&[0; 4]).unwrap(), 8).is_err());
}
#[test]
fn vectors() {
    let now = Instant::now();
    for kind in [Kind::Audio, Kind::Network, Kind::Camera] {
        let (name, _, _, fmt, size) = kind.spec();
        let mut count = 0;
        for i in 0..36 {
            let mut hub = Hub::new(kind, 7);
            hub.tick(true, now);
            let r = (1, 7, 2, 1, fmt, size, 1000);
            let mut input = r;
            match i {
                0..=3 => input.0 = i + 2,
                4..=7 => input.1 = i as u64 + 10,
                8..=11 => input.2 = i as u64,
                12 => input.3 = 0,
                13..=16 => input.4 = i,
                17 => input.5 = 0,
                18..=21 => input.5 = size + i,
                22 => input.6 = 0,
                23..=26 => input.6 = 10000 + i,
                _ => (),
            }
            let mut result = hub.begin("a", input, now).map(|_| ());
            if i >= 27 {
                let t = (7, 2, 1);
                result.unwrap();
                result = match i {
                    27 => hub.begin("a", r, now).map(|_| ()),
                    28 => hub.take("b", t, now).map(|_| ()),
                    29 => hub.take("a", t, now + Duration::from_secs(1)).map(|_| ()),
                    30 => {
                        hub.gone("a");
                        hub.take("a", t, now).map(|_| ())
                    }
                    31 => {
                        hub.tick(false, now);
                        hub.take("a", t, now).map(|_| ())
                    }
                    32 => {
                        hub.take("a", t, now).unwrap();
                        hub.take("a", t, now).map(|_| ())
                    }
                    33 => {
                        hub.tick(true, now + Duration::from_secs(2));
                        assert_eq!(hub.active(), 0);
                        Ok(())
                    }
                    34 => {
                        let l = hub.take("a", t, now).unwrap();
                        hub.tick(false, now);
                        assert!(!hub.valid(&l, now));
                        Ok(())
                    }
                    _ => hub.take("a", t, now).map(|_| ()),
                };
            }
            let expected = match i {
                0..=3 | 13..=16 => "Unsupported",
                4..=11 | 28 | 30..=32 => "Stale",
                12 | 17..=26 => "Invalid",
                27 => "Duplicate",
                29 => "Expired",
                _ => "OK",
            };
            assert_eq!(result.err().unwrap_or("OK"), expected, "{i}");
            println!("VECTOR {name} {i} {expected}");
            count += 1;
        }
        assert_eq!(count, 36);
    }
}
