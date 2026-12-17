#![forbid(unsafe_code)]
// Root-only guest acceptance driver, installed only by the M5 test overlay.
use std::{
    fs,
    thread::sleep,
    time::{Duration, Instant},
};
use velox_session::task;
fn send(s: &str) -> String {
    task(s).unwrap()
}
fn ok(s: &str) -> String {
    let r = send(s);
    assert!(r.starts_with("OK"), "{s}: {r}");
    r
}
fn status(id: u32) -> Vec<String> {
    ok(&format!("status {id}"))
        .split_whitespace()
        .map(String::from)
        .collect()
}
fn wait(id: u32, phase: &str) -> Vec<String> {
    let start = Instant::now();
    loop {
        if let Ok(r) = task(&format!("status {id}")) {
            let fields: Vec<_> = r.split_whitespace().map(String::from).collect();
            if fields.get(1).is_some_and(|v| v == phase) {
                return fields;
            }
        }
        assert!(start.elapsed().as_secs() < 90, "wait {id} {phase}");
        sleep(Duration::from_millis(70));
    }
}
fn event(id: u32, op: &str) -> String {
    let v = status(id);
    let msg = format!("{op} {id} {} {}", v[2], v[3]);
    ok(&msg);
    msg
}
fn launch(id: u32) {
    assert_eq!(ok(&format!("launch {id}")), "OK STARTED");
    for _ in 0..100 {
        if status(id)[5] != "0" {
            event(id, "frame");
            return;
        }
        sleep(Duration::from_millis(60));
    }
    panic!("fixture {id} not running")
}
fn sample(id: u32) -> (Vec<String>, String, String) {
    let v = wait(id, "Frozen");
    let group = fs::read_to_string(format!("/proc/{}/cgroup", v[4])).unwrap();
    let path = format!(
        "/sys/fs/cgroup{}",
        group.trim().strip_prefix("0::").unwrap()
    );
    assert!(path.ends_with(&format!("/app{id}")));
    let read = |name: &str| fs::read_to_string(format!("{path}/{name}")).unwrap();
    assert!(read("cgroup.events").contains("frozen 1"));
    let procs = read("cgroup.procs");
    assert_eq!(procs.lines().count(), if id == 0 { 1 } else { 2 });
    for pid in procs.lines() {
        let proc = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(proc.contains(&format!("Uid:\t{}\t", 61005 + id)));
        assert!(proc.contains("CapEff:\t0000000000000000"));
    }
    (
        v,
        procs,
        read("cpu.stat").lines().next().unwrap().to_owned(),
    )
}
fn metric(path: &str, key: &str) -> usize {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .find(|s| s.split_whitespace().next() == Some(key))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
fn memory(first: u32, last: u32, load: usize) {
    let mut pss = 0;
    let mut bytes = 0usize;
    for id in first..=last {
        let path = format!("/sys/fs/cgroup/system.slice/velox-tasks.service/app{id}");
        for pid in fs::read_to_string(format!("{path}/cgroup.procs"))
            .unwrap()
            .lines()
        {
            pss += metric(&format!("/proc/{pid}/smaps_rollup"), "Pss:");
        }
        bytes += fs::read_to_string(format!("{path}/memory.current"))
            .unwrap()
            .trim()
            .parse::<usize>()
            .unwrap();
        assert_eq!(metric(&format!("{path}/memory.events"), "oom"), 0);
    }
    let available = metric("/proc/meminfo", "MemAvailable:");
    let psi = fs::read_to_string("/proc/pressure/memory").unwrap();
    println!(
        "T2 mem n={} load={load} pss={pss} bytes={bytes} avail={available} {}",
        last + 1 - first,
        psi.lines().next().unwrap()
    );
    assert!(available >= 256 * 1024);
}
fn load(last: u32) {
    let first = u32::from(last > 0);
    let mut blocks = Vec::new();
    for n in 1..=64 {
        let start = Instant::now();
        if status(first)[1] == "Reclaimed" {
            break;
        }
        blocks.push(vec![1u8; 32 * 1024 * 1024]);
        std::hint::black_box(&blocks);
        memory(first, last, n * 32);
        sleep(Duration::from_secs(1).saturating_sub(start.elapsed()));
    }
    drop(blocks);
}
fn matrix() {
    let oom = metric("/proc/vmstat", "oom_kill");
    for last in [1u32, 3, 5] {
        for round in 1..=3 {
            println!("M6 start n={last} round={round}");
            for i in 1..=last {
                launch(i);
                if i < last {
                    event(i, "hide");
                }
            }
            for i in 1..last {
                wait(i, "Frozen");
            }
            let front = status(last);
            let old = status(1);
            memory(1, last, 0);
            assert!(
                std::process::Command::new("systemd-run")
                    .args([
                        "--wait",
                        "--pipe",
                        "--property=MemoryMax=2176M",
                        "--property=MemorySwapMax=0",
                        "/usr/lib/velox/taskcheck",
                        "load",
                        &last.to_string()
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(metric("/proc/vmstat", "oom_kill"), oom);
            sleep(Duration::from_secs(30));
            assert_eq!(status(last)[1], "Front");
            assert_eq!(status(last)[4], front[4]);
            if last > 1 {
                assert_eq!(status(1)[1], "Reclaimed");
                event(last, "hide");
                for i in 2..last {
                    let prev = wait(i, "Frozen");
                    event(i, "resume");
                    wait(i, "Starting");
                    event(i, "frame");
                    assert_eq!(status(i)[4], prev[4]);
                    event(i, "hide");
                }
                launch(1);
                assert_ne!(status(1)[2], old[2]);
            }
            for i in 1..=last {
                event(i, "close");
                assert!(
                    !std::path::Path::new(&format!(
                        "/sys/fs/cgroup/system.slice/velox-tasks.service/app{i}"
                    ))
                    .exists()
                );
            }
            println!("M6 pressure PASS n={last} round={round}");
        }
    }
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("pressure") {
        assert!(ok("pressure").ends_with(" 0"));
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("matrix") {
        matrix();
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("load") {
        load(std::env::args().nth(2).map_or(0, |v| v.parse().unwrap()));
        return;
    }
    wait(0, "Front");
    memory(0, 0, 0);
    assert_eq!(send("status 99"), "ERR TASK");
    for id in 1..=5 {
        launch(id);
        assert_eq!(send(&format!("launch {id}")), "ERR BUSY");
        if id == 2 || id == 4 {
            memory(0, id, 0);
        }
        let old = event(id, "hide");
        assert_eq!(send(&old), "ERR STALE");
    }
    let before: Vec<_> = (0..=5).map(sample).collect();
    let start = Instant::now();
    sleep(Duration::from_secs(30));
    for id in 0..=5 {
        let after = sample(id);
        assert_eq!(before[id as usize], after);
        println!(
            "T2 stable id={id} seconds={} pids={} beats={} {} delta=0",
            start.elapsed().as_secs(),
            after.1.lines().count(),
            after.0[5],
            after.2
        );
    }
    println!("T2 resume now");
    wait(0, "Front");
    for round in 1..=2 {
        for id in 1..=5 {
            event(id, "resume");
            wait(id, "Starting");
            event(id, "frame");
            event(id, "hide");
            event(id, "resume");
            event(id, "frame");
            event(id, "hide");
        }
        for id in 1..=5 {
            wait(id, "Frozen");
        }
        for id in 1..=5 {
            let v = status(id);
            let result = ok("pressure");
            assert_eq!(result.split_whitespace().last().unwrap(), id.to_string());
            assert_eq!(status(id)[1], "Reclaimed");
            launch(id);
            let new = status(id);
            assert_ne!(new[2], v[2]);
            assert_ne!(new[4], v[4]);
            assert_eq!(send(&format!("hide {id} {} 1", v[2])), "ERR STALE");
            event(id, "hide");
        }
        for id in 1..=5 {
            wait(id, "Frozen");
        }
        println!("T2 round={round} lifecycle=5");
    }
    for id in 1..=5 {
        let close = event(id, "close");
        assert_eq!(ok(&close), "OK");
    }
    for id in 1..=5 {
        launch(id);
        let close = event(id, "close");
        assert_eq!(ok(&close), "OK");
    }
    println!("T2 pressure ready");
    wait(0, "Frozen");
    let oom = metric("/proc/vmstat", "oom_kill");
    assert!(
        std::process::Command::new("systemd-run")
            .args([
                "--wait",
                "--pipe",
                "--property=MemoryMax=2176M",
                "--property=MemorySwapMax=0",
                "/usr/lib/velox/taskcheck",
                "load"
            ])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(metric("/proc/vmstat", "oom_kill"), oom);
    assert_eq!(status(0)[1], "Reclaimed");
    sleep(Duration::from_secs(30));
    assert_eq!(status(0)[1], "Reclaimed");
    println!("T2 pressure released");
    wait(0, "Front");
    println!("T2 cold ready");
    let read = || fs::read("/var/lib/velox-draft/document").unwrap();
    let v1 = read();
    assert_eq!(v1[8..16], 1u64.to_le_bytes());
    assert!(v1.len() > 72);
    for fault in ["unsaved", "committed", "Back", "Thawing"] {
        if matches!(fault, "Back" | "Thawing") {
            fs::write(format!("/run/velox-tasks/fail-{fault}"), []).unwrap();
        }
        let old = status(0);
        println!("T2 armed={fault}");
        wait(0, "Reclaimed");
        let expected = read();
        if fault == "unsaved" {
            assert_eq!(expected, v1)
        } else {
            assert_eq!(expected[8..16], 2u64.to_le_bytes());
        }
        if fault == "committed" {
            assert_ne!(expected[16..], v1[16..]);
        }
        let fresh = wait(0, "Front");
        assert_ne!(fresh[2], old[2]);
        assert_ne!(fresh[4], old[4]);
        assert_eq!(read(), expected);
        println!("T2 recovered={fault} old={} new={}", old[2], fresh[2]);
    }
    println!("T2 final home");
    wait(0, "Back");
    for id in 1..=5 {
        launch(id);
        event(id, "hide");
    }
    for id in 1..=5 {
        wait(id, "Frozen");
    }
    println!("T2 restart populated");
}
