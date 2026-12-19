#[path = "../../services/devices/src/hal.rs"]
mod hal;
#[path = "../../services/devices/src/linux.rs"]
mod linux;
use hal::*;
use linux::Linux;
use std::{fs, path::Path};
fn write(p: &Path, k: &str, v: &str) {
    fs::write(p.join(k), v).unwrap()
}
fn main() {
    let root = Path::new("/run/hal-fixtures");
    let power = root.join("power");
    let bat = power.join("BAT0");
    let ac = power.join("AC");
    let iio = root.join("iio");
    let sensor = iio.join("iio:device0");
    for p in [&bat, &ac, &sensor] {
        fs::create_dir_all(p).unwrap()
    }
    write(&bat, "type", "Battery");
    write(&ac, "type", "Mains");
    let b = Linux::lab(power.clone(), false, false);
    let a = Linux::lab(iio.clone(), true, false);
    for i in 0..40 {
        let cap = ["0", "100", "73", "99", "Unknown", "101", "-1", "x"][i % 8];
        let online = if i % 2 == 0 { "1" } else { "0" };
        let state = ["Not charging", "Charging", "Discharging", "Full", "Unknown"][i / 8];
        write(&bat, "capacity", cap);
        write(&ac, "online", online);
        write(&bat, "status", state);
        let sample = Battery::parse(Some(cap), Some(online), Some(state), 1);
        assert_eq!(b.battery(1), sample);
        if i % 8 >= 5 {
            assert_eq!(sample, Err(Error::Invalid));
            continue;
        }
        let v = sample.unwrap();
        assert_eq!(
            v.percent,
            [Some(0), Some(100), Some(73), Some(99), None][i % 8]
        );
        assert_eq!(v.powered, Some(i % 2 == 0));
        assert_eq!(
            v.charge,
            [
                Charge::Idle,
                Charge::Charging,
                Charge::Discharging,
                Charge::Full,
                Charge::Unknown
            ][i / 8]
        );
        assert_eq!(v.age(1 + 30 * SECOND), Ok((30 * SECOND, false)));
        assert!(v.age(2 + 30 * SECOND).unwrap().1);
        assert_eq!(v.age(0), Err(Error::Invalid));
    }
    write(&bat, "present", "0");
    assert_eq!(b.discover(), Err(Error::Absent));
    println!("HAL battery vectors=40 shared-parser+linux-fixture PASS");
    write(&sensor, "sampling_frequency", "50");
    write(&sensor, "in_accel_scale", "0.001");
    write(&sensor, "in_accel_offset", "1");
    for i in 0..36 {
        let mut raw = [0; 3];
        raw[i % 3] = if i % 6 < 3 { 9807 } else { -9807 };
        for (k, x) in ["x", "y", "z"].iter().zip(raw) {
            write(&sensor, &format!("in_accel_{k}_raw"), &(x - 1).to_string())
        }
        let (x, y, z) = (raw[0], raw[1], raw[2]);
        let (m, w) = [
            ("1,0,0;0,1,0;0,0,1", [x, y, z]),
            ("0,-1,0;1,0,0;0,0,1", [-y, x, z]),
            ("-1,0,0;0,-1,0;0,0,1", [-x, -y, z]),
            ("0,1,0;-1,0,0;0,0,1", [y, -x, z]),
            ("0,0,1;0,1,0;-1,0,0", [z, y, -x]),
            ("1,0,0;0,0,-1;0,1,0", [x, -z, y]),
        ][i / 6];
        write(&sensor, "in_accel_mount_matrix", m);
        let expected = w.map(|v| v as f64 / 1000.);
        let mut h = Hub::default();
        h.change(Some(Controlled(true).discover().unwrap()));
        let id = h.subscribe("a", 1, 0, 50, 0).unwrap();
        h.publish(h.generation, SECOND, expected).unwrap();
        let actual = h.drain("a", id).unwrap().1[0].xyz;
        assert_eq!(expected, actual);
        for (u, v) in a.acceleration().unwrap().iter().zip(actual) {
            assert!((u - v).abs() < 1e-9)
        }
    }
    for bad in ["0", "-1", "inf", "NaN", "invalid", "1e308"] {
        write(&sensor, "in_accel_scale", bad);
        assert_eq!(a.acceleration(), Err(Error::Invalid))
    }
    write(&sensor, "in_accel_scale", "0.001");
    for bad in ["1,2", "1,0,0;1,0,0;0,0,1", "-1,0,0;0,1,0;0,0,1"] {
        write(&sensor, "in_accel_mount_matrix", bad);
        assert_eq!(a.acceleration(), Err(Error::Invalid))
    }
    write(&sensor, "in_accel_mount_matrix", "1,0,0;0,1,0;0,0,1");
    write(&sensor, "sampling_frequency", "25");
    assert_eq!(a.discover().unwrap().rates, vec![10, 25]);
    write(&sensor, "sampling_frequency", "50");
    println!("HAL axes faces=6 mounts=6 vectors=36 invalid=9 PASS");
    let controlled = Controlled(true);
    let parked = root.join("parked");
    for source in [&a as &dyn Backend, &controlled] {
        let mut h = Hub::default();
        let d = source.discover().unwrap();
        assert!(h.change(Some(d.clone())));
        assert!(!h.change(Some(source.discover().unwrap())));
        for n in 1..=30 {
            let g = h.generation;
            let token = h.subscribe("a", 1, 0, 50, 0).unwrap();
            h.publish(g, SECOND, source.acceleration().unwrap())
                .unwrap();
            assert_eq!(h.publish(g, SECOND, [0.; 3]), Err(Error::Invalid));
            assert_eq!(h.publish(g, SECOND + 1, [f64::NAN; 3]), Err(Error::Invalid));
            assert!(matches!(h.drain("b", token), Err(Error::Denied)));
            assert_eq!(h.cancel("b", token), Err(Error::Denied));
            let linux = d.source == Source::Linux;
            let missing = if linux {
                fs::rename(&sensor, &parked).unwrap();
                source.discover()
            } else {
                Controlled(false).discover()
            };
            assert_eq!(missing, Err(Error::Absent));
            assert!(h.change(missing.ok()));
            assert_eq!(
                h.publish(h.generation, SECOND, [0.; 3]),
                Err(Error::Offline)
            );
            if linux {
                fs::rename(&parked, &sensor).unwrap()
            }
            assert!(h.change(Some(source.discover().unwrap())));
            assert!(matches!(h.drain("a", token), Err(Error::Stale)));
            let id = h.subscribe("a", 1, 0, 25, 0).unwrap();
            assert_eq!(h.publish(g, SECOND, [0.; 3]), Err(Error::Stale));
            assert!(h.drain("a", id).unwrap().1.is_empty());
            let before = h.generation;
            h.publish(before, SECOND, source.acceleration().unwrap())
                .unwrap();
            let other = if linux {
                controlled.discover()
            } else {
                a.discover()
            };
            assert!(h.change(Some(other.unwrap())));
            assert!(matches!(h.drain("a", id), Err(Error::Stale)));
            let fresh = h.subscribe("a", 1, 0, 10, 0).unwrap();
            assert_eq!(h.publish(before, SECOND, [0.; 3]), Err(Error::Stale));
            assert!(h.drain("a", fresh).unwrap().1.is_empty());
            assert!(h.change(Some(source.discover().unwrap())));
            assert_eq!(h.generation, 1 + 4 * n);
            println!(
                "HAL cycle source={:?} iteration={n} generation={} old=0",
                d.source, h.generation
            );
        }
        for i in 0..16 {
            h.subscribe("owner", i / 2, 0, 10, 0).unwrap();
            if i == 1 {
                assert_eq!(h.subscribe("owner", 0, 0, 10, 0), Err(Error::Limit))
            }
        }
        assert_eq!(h.subscribe("owner", 10, 0, 10, 0), Err(Error::Limit));
        h.release("owner");
        assert!(!h.active());
    }
    println!("HAL contract PASS")
}
