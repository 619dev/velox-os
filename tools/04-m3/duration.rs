#[path = "../../services/devices/src/hal.rs"]
mod hal;
use hal::*;
use std::{
    thread::sleep,
    time::{Duration, Instant},
};
fn main() {
    let backend = Controlled(true);
    let mut hub = Hub::default();
    hub.change(Some(backend.discover().unwrap()));
    let mut ids = vec![];
    for hz in RATES {
        ids.push((
            hz,
            hub.subscribe("normal", hz, 0, hz, 0).unwrap(),
            hub.subscribe("slow", hz, 0, hz, 0).unwrap(),
        ))
    }
    let mut counts = [0u64; 3];
    let mut seq = [0; 3];
    let mut max_late = 0;
    let start = Instant::now();
    // 100 Hz master clock has exactly representable 10, 25 and 50 Hz deadlines.
    for n in 1..=60000u64 {
        let at = n * 10_000_000;
        sleep(Duration::from_nanos(at).saturating_sub(start.elapsed()));
        max_late = max_late.max(start.elapsed().as_nanos() as u64 - at);
        if hub.due(at) {
            hub.publish(hub.generation, at, backend.acceleration().unwrap())
                .unwrap()
        }
        if n % 10 == 0 {
            for (i, &(_, id, _)) in ids.iter().enumerate() {
                let (lost, q) = hub.drain("normal", id).unwrap();
                assert_eq!(lost, 0);
                for f in q {
                    assert_eq!(f.generation, hub.generation);
                    assert!(f.seq > seq[i]);
                    seq[i] = f.seq;
                    counts[i] += 1;
                    assert_eq!(f.at, counts[i] * SECOND / ids[i].0 as u64);
                    assert_eq!(f.xyz, [0., 0., 9.807]);
                }
            }
        }
        if n % 6000 == 0 {
            println!(
                "HAL minute={} counts={counts:?} elapsed_ms={}",
                n / 6000,
                start.elapsed().as_millis()
            )
        }
    }
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(600));
    for (i, &(rate, id, slow)) in ids.iter().enumerate() {
        let expected = rate as u64 * 600;
        assert_eq!(counts[i], expected);
        assert!(hub.drain("normal", id).unwrap().1.is_empty());
        let (lost, q) = hub.drain("slow", slow).unwrap();
        assert_eq!(q.len(), 64);
        assert_eq!(lost + 64, expected);
        assert_eq!(q.last().unwrap().at, 600 * SECOND);
        assert!(hub.drain("slow", slow).unwrap().1.is_empty());
        println!("HAL rate={rate} expected={expected} delivered={} lost=0 pending=0 overload_delivered=64 overload_lost={lost} overload_pending=0 measured={:.5} max_late_ns={max_late}",counts[i],counts[i] as f64/elapsed.as_secs_f64());
    }
    println!("HAL duration PASS");
}
