use super::super::camera::client::View;
use super::*;
use std::path::Path;
const LIGHT: &str = "/run/velox-camera/active";
pub fn run(args: &[String]) -> Result<()> {
    let c = View::connect()?;
    let op = args[1].as_str();
    if op == "cam-deny" {
        assert!(c.discover().is_err());
        println!("M54 denied");
        return Ok(());
    }
    let other = View::connect()?;
    let start = Instant::now();
    while !matches!(c.discover(), Ok((_, _, true, false))) {
        if start.elapsed() > Duration::from_secs(12) {
            return Err("camera not available".into());
        }
        thread::sleep(Duration::from_millis(100));
    }
    if op == "cam-pending" {
        let (t, _) = c.open(0, true)?;
        c.frame(t, true)?;
        assert!(c.read(t, 0, 1).is_err());
        println!("{} {} {}", t.0, t.1, t.2);
        thread::sleep(Duration::from_secs(5));
        assert!(c.confirm(t).is_err());
        return Ok(());
    }
    if op == "cam-hold" || op == "cam-recover" {
        let (t, _) = c.open(0, true)?;
        c.frame(t, false)?;
        if op == "cam-recover" {
            let old = (args[2].parse()?, args[3].parse()?, args[4].parse()?);
            assert_ne!((t.0, t.1), (old.0, old.1));
            assert!(c.confirm(old).is_err());
            c.end(t, "Close")?;
            println!("M54 recovered {} {}", t.0, t.1);
        } else {
            println!("{} {} {}", t.0, t.1, t.2);
            while c.frame(t, false).is_ok() {}
        }
        return Ok(());
    }
    if op == "cam-long" {
        let (t, _) = c.open(0, true)?;
        let mut last = None::<u32>;
        let mut count = 0;
        let mut gaps = 0;
        let mut repeats = 0;
        let mut sec = 0;
        let mut frames = 0;
        let mut fps = vec![];
        let start = Instant::now();
        let mut tick = start;
        let mut longest = Duration::ZERO;
        while start.elapsed() < Duration::from_secs(900) {
            let (seq, p) = c.frame(t, false)?;
            let now = Instant::now();
            longest = longest.max(now - tick);
            tick = now;
            assert!(Path::new(LIGHT).exists());
            for bit in 0..16 {
                assert_eq!(p[((bit + 1) * 8 + 4) * 3] > 128, seq & (1 << bit) != 0)
            }
            if let Some(old) = last {
                if seq == old {
                    repeats += 1
                } else {
                    gaps += seq.wrapping_sub(old) - 1
                }
            }
            last = Some(seq);
            frames += 1;
            count += 1;
            while start.elapsed().as_secs() > sec {
                sec += 1;
                fps.push(frames);
                frames = 0;
                if sec % 30 == 0 {
                    println!(
                        "M54 sample {sec} {count} {gaps} {repeats} {}",
                        longest.as_millis()
                    )
                }
            }
        }
        c.end(t, "Close")?;
        for (i, chunk) in fps.chunks(30).enumerate() {
            println!("M54 fps {i} {:?}", chunk)
        }
        fps.sort();
        assert!(fps[450] >= 10);
        assert_eq!(repeats, 0);
        println!(
            "M54 long {count} {gaps} {repeats} {} {}",
            fps[450],
            longest.as_millis()
        );
        return Ok(());
    }
    for a in 0..4 {
        for i in 0..10 {
            let start = Instant::now();
            let (t, source) = c.open(a, true)?;
            assert_eq!(source, "Vivid");
            assert!(Path::new(LIGHT).exists());
            let (s, _) = c.frame(t, false)?;
            let first = start.elapsed();
            assert!(other.open(0, true).is_err() && other.end(t, "Close").is_err());
            let trigger = Instant::now();
            let (n, _) = c.frame(t, true)?;
            let delay = trigger.elapsed();
            assert!(n > s && !Path::new(LIGHT).exists());
            assert!(c.read(t, 0, 1).is_err() && other.confirm(t).is_err());
            c.save(
                t,
                &Path::new("/var/lib/velox-camera").join(format!("a{a}-{i}.jpg")),
            )?;
            assert!(c.confirm(t).is_err());
            println!(
                "M54 shot {a} {i} {n} {} {}",
                first.as_millis(),
                delay.as_millis()
            );
        }
    }
    let mut ids = Vec::new();
    for i in 1..=10 {
        assert!(c.open(0, false).is_err());
        for action in ["Close", "Lock", "Preempt", "Retake"] {
            let (t, _) = c.open(0, true)?;
            c.frame(t, true)?;
            c.end(t, action)?;
            assert!(c.confirm(t).is_err() && c.read(t, 0, 1).is_err());
            if action == "Retake" {
                let (u, _) = c.open(0, true)?;
                c.frame(u, false)?;
                c.end(u, "Close")?
            }
        }
        let (t, _) = c.open(0, true)?;
        c.frame(t, true)?;
        let (id, n) = c.confirm(t)?;
        assert!(
            other.read(id, 0, 1).is_err()
                && c.read(id, 0, 1048577).is_err()
                && c.read(id, n, 1).is_err()
        );
        assert_eq!(c.read(id, 0, 2)?, [255, 216]);
        ids.push(id);
        println!("M54 negative {i}");
    }
    thread::sleep(Duration::from_secs(61));
    for (k, id) in ids.into_iter().enumerate() {
        assert!(c.read(id, 0, 1).is_err());
        println!("M54 expired {k}")
    }
    Ok(())
}
