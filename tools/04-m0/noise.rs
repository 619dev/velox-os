use std::{
    thread::sleep,
    time::{Duration, Instant},
};

fn report(name: &str, mut ns: Vec<u128>) {
    ns.sort_unstable();
    let n = ns.len();
    println!(
        "M0 {name} ns n={n} min={} p50={} p95={} p99={} max={}",
        ns[0],
        ns[n / 2 - 1],
        ns[n * 95 / 100 - 1],
        ns[n * 99 / 100 - 1],
        ns[n - 1]
    );
}

fn main() {
    sleep(Duration::from_secs(30));
    for _ in 0..3 {
        report(
            "clock",
            (0..10000)
                .map(|_| Instant::now().elapsed().as_nanos())
                .collect(),
        );
        let delay = Duration::from_millis(1);
        report(
            "wake_excess",
            (0..1000)
                .map(|_| {
                    let start = Instant::now();
                    sleep(delay);
                    start.elapsed().saturating_sub(delay).as_nanos()
                })
                .collect(),
        );
    }
}
