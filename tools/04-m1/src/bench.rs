use crate::{
    transport::{Link, Reader},
    wire::*,
};
use std::{fs, sync::mpsc, thread, time::Instant};

pub struct Client {
    pub link: Link,
    pub rx: Reader,
    pub channel: u32,
    pub epoch: u32,
    pub id: u32,
}
impl Client {
    pub fn open(bus: bool, epoch: u32) -> Self {
        let (link, mut rx) = Link::open(bus);
        link.send(&packet(32, 0, 1, 0, 1, epoch));
        let r = rx.read().unwrap();
        assert_eq!(r[3], 0);
        assert_ne!(word(&r, 4), 0);
        Self {
            link,
            rx,
            channel: word(&r, 4),
            epoch,
            id: 1,
        }
    }
    pub fn next(&mut self, n: usize, op: u8) -> Vec<u8> {
        self.id += 1;
        packet(n, op, self.id, self.channel, 1, self.epoch)
    }
    pub fn call(&mut self, b: &[u8], expected: u8) -> Vec<u8> {
        self.link.send(b);
        let r = self.rx.read().unwrap();
        assert_eq!(word(&r, 1), word(b, 1));
        assert_eq!(r[3], expected);
        r
    }
}
fn field(s: &str, name: &str) -> u64 {
    s.lines()
        .find(|l| l.starts_with(name))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
fn stats(pids: &[u32]) -> [u64; 4] {
    let mut sum = [0; 4];
    for p in pids {
        let s = fs::read_to_string(format!("/proc/{p}/stat")).unwrap();
        sum[0] += s
            .split_whitespace()
            .skip(13)
            .take(2)
            .map(|v| v.parse::<u64>().unwrap())
            .sum::<u64>();
        sum[1] += field(
            &fs::read_to_string(format!("/proc/{p}/status")).unwrap(),
            "VmHWM:",
        );
        for t in fs::read_dir(format!("/proc/{p}/task")).unwrap().flatten() {
            if let Ok(s) = fs::read_to_string(t.path().join("status")) {
                sum[2] += field(&s, "voluntary_ctxt_switches:");
                sum[3] += field(&s, "nonvoluntary_ctxt_switches:");
            }
        }
    }
    sum
}
pub fn run(mode: &str, pids: &mut Vec<u32>) {
    pids.push(std::process::id());
    let mut c = Client::open(mode == "bus", 2);
    let smoke = std::env::var_os("SMOKE").is_some();
    for size in [64, 1024, 65536] {
        for width in [1, 8, 32] {
            for batch in 0..=3 {
                let count: usize = if smoke {
                    32
                } else if batch == 0 {
                    100
                } else {
                    1000
                };
                let before = stats(pids);
                let first = c.id + 1;
                let mut b = c.next(size, 1);
                c.id += count as u32 - 1;
                let (tx, rx) = mpsc::sync_channel(width);
                let start = Instant::now();
                let (mut ns, reader_switches) = thread::scope(|scope| {
                    let reader = &mut c.rx;
                    let worker = scope.spawn(move || {
                        for _ in 0..count {
                            let r = reader.read().unwrap();
                            let end = Instant::now();
                            tx.send((r, end)).unwrap();
                        }
                        // Preserve the transient reader's counters before it exits.
                        let s = fs::read_to_string("/proc/thread-self/status").unwrap();
                        [
                            field(&s, "voluntary_ctxt_switches:"),
                            field(&s, "nonvoluntary_ctxt_switches:"),
                        ]
                    });
                    let mut sent = vec![start; count];
                    let mut times = vec![0u128; count];
                    let mut next = 0;
                    for completed in 0..count {
                        while next < count && next < completed + width {
                            put(&mut b, 1, first + next as u32);
                            sent[next] = Instant::now();
                            c.link.send(&b);
                            next += 1;
                        }
                        let (r, end) = rx.recv().unwrap();
                        let j = (word(&r, 1) - first) as usize;
                        assert!(j < next && times[j] == 0);
                        assert_eq!(r.len(), size);
                        assert_eq!(&r[..4], &b[..4]);
                        assert_eq!(&r[8..], &b[8..]);
                        times[j] = end.duration_since(sent[j]).as_nanos().max(1);
                    }
                    (times, worker.join().unwrap())
                });
                let elapsed = start.elapsed().as_micros();
                let after = stats(pids);
                ns.sort_unstable();
                let q = |pct: usize| ns[(count * pct).div_ceil(100) - 1];
                println!(
                    "ROW {mode} {size} {width} {batch} {count} {elapsed} {} {} {} {} {} {} {} {}",
                    q(50),
                    q(95),
                    q(99),
                    ns[count - 1],
                    after[1],
                    after[0] - before[0],
                    after[2].saturating_sub(before[2]) + reader_switches[0],
                    after[3].saturating_sub(before[3]) + reader_switches[1]
                );
                if smoke {
                    return;
                }
            }
        }
    }
}
