use super::*;
type Status = (u64, u32, u32, bool, bool);
const NAME: Option<&str> = Some("org.velox.Audio1");
fn focus(c: &Connection, i: Info) -> Result<Token> {
    Ok(c.call_method(NAME, PATH, Some(API), "Focus", &(i.0, i.1))?
        .body()
        .deserialize()?)
}
fn op(c: &Connection, t: Token, m: &str, v: u32) -> Result<Status> {
    Ok(c.call_method(NAME, PATH, Some(API), m, &(t, v))?
        .body()
        .deserialize()?)
}
fn play(c: &Connection, t: Token, b: &[u8], n: u32) -> Result<()> {
    let ok: bool = c
        .call_method(
            NAME,
            PATH,
            Some(API),
            "Play",
            &(t, b.len() as u32, n, data::seal(b)?),
        )?
        .body()
        .deserialize()?;
    assert!(ok);
    Ok(())
}
fn wav(ch: u16, frames: u32, reference: bool) -> Vec<u8> {
    let mut b = b"RIFF....WAVEfmt ".to_vec();
    let bytes = 2 * ch as u32 * frames;
    b[4..8].copy_from_slice(&(36 + bytes).to_le_bytes());
    b.extend(16u32.to_le_bytes());
    b.extend(1u16.to_le_bytes());
    b.extend(ch.to_le_bytes());
    b.extend(48000u32.to_le_bytes());
    b.extend((96000 * ch as u32).to_le_bytes());
    b.extend((ch * 2).to_le_bytes());
    b.extend(16u16.to_le_bytes());
    b.extend(b"data");
    b.extend(bytes.to_le_bytes());
    for i in 0..frames {
        let x = if reference {
            (i as i32 % 30001 - 15000) as i16 * 2
        } else if i % 48 < 24 {
            4096
        } else {
            -4096
        };
        b.extend(x.to_le_bytes());
        if ch == 2 {
            b.extend(
                (if reference {
                    (i / 30001) as i16 * 2000 + 1000
                } else {
                    x
                })
                .to_le_bytes(),
            )
        }
    }
    b
}
pub fn run(c: &Connection, i: Info, args: &[String]) -> Result<()> {
    let action = args[1].as_str();
    let b = wav(1, 4800, false);
    if action == "pcm-return" {
        let old = (args[2].parse()?, args[3].parse()?, args[4].parse()?);
        assert_ne!((old.0, old.1), (i.0, i.1));
        assert!(play(c, old, &b, 1).is_err());
    }
    let t = focus(c, i)?;
    match action {
        "pcm-start" | "pcm-return" => {
            play(c, t, &b, 500)?;
            thread::sleep(Duration::from_millis(100));
            assert!(op(c, t, "Status", 0)?.0 > 0);
            println!("{} {} {}", t.0, t.1, t.2);
            if action == "pcm-start" {
                loop {
                    thread::sleep(Duration::from_secs(1))
                }
            }
        }
        "pcm-qa" => {
            let other = Builder::address(BUS)?.build()?;
            for k in 0..20 {
                let a = wav(1 + k % 2, 4800 + u32::from(k), false);
                let t = focus(c, i)?;
                play(c, t, &a, 2)?;
                println!("M52 valid {k} bytes={}", a.len());
                op(c, t, "Stop", 0)?;
                let t = focus(c, i)?;
                let mut bad = a.clone();
                let at = [
                    0, 4, 8, 12, 16, 20, 22, 24, 28, 32, 34, 36, 40, 7, 19, 21, 23, 27, 31, 35,
                ][k as usize];
                bad[at] ^= 128;
                assert!(play(c, t, &bad, 1).is_err());
                println!("M52 invalid {k} offset={at}");
            }
            let t = focus(c, i)?;
            for bad in [
                &b[..43],
                &b[..b.len() - 1],
                &wav(2, 48001, false)[..],
                &wav(1, 48001, false)[..],
            ] {
                assert!(play(c, t, bad, 1).is_err())
            }
            println!("M52 bounds 4");
            for k in 1..=100 {
                let t = focus(c, i)?;
                play(c, t, &b, 10)?;
                thread::sleep(Duration::from_millis(30));
                assert!(op(c, t, "Status", 0)?.0 > 0);
                op(c, t, "Stop", 0)?;
                assert!(play(c, t, &b, 1).is_err());
                if k % 10 == 0 {
                    println!("M52 stop {k}")
                }
            }
            for k in 1..=20 {
                let t = focus(c, i)?;
                play(c, t, &b, 100)?;
                assert!(op(&other, t, "Stop", 0).is_err());
                let s = op(c, t, "Pause", 0)?;
                assert!(s.3 && !s.4);
                assert!(play(c, t, &b, 1).is_err());
                assert_eq!(op(c, t, "Status", 0)?.0, s.0);
                assert!(op(c, t, "Resume", 0)?.4);
                let u = focus(&other, i)?;
                assert!(play(c, t, &b, 1).is_err());
                play(&other, u, &b, 20)?;
                op(&other, u, "Revoke", 0)?;
                assert!(play(&other, u, &b, 1).is_err());
                println!("M52 focus {k}");
            }
        }
        "pcm-ref" | "pcm-long" => {
            let long = action == "pcm-long";
            let n = if long { args[2].parse::<u32>()? } else { 1 };
            assert!(op(c, t, "Volume", 81).is_err());
            assert_eq!(op(c, t, "Volume", 50)?.2, 50);
            let mut a = wav(2, 48000, !long);
            if !long {
                let mute = wav(1, 48000, false);
                op(c, t, "Volume", 0)?;
                play(c, t, &mute, 1)?;
                while op(c, t, "Status", 0)?.4 {
                    thread::sleep(Duration::from_millis(100))
                }
                op(c, t, "Volume", 50)?;
                a[44..44 + 4800 * 4].fill(0);
                a[44 + 43200 * 4..].fill(0);
            }
            let start = Instant::now();
            play(c, t, &a, n)?;
            let mut next = 60;
            loop {
                thread::sleep(Duration::from_millis(250));
                let s = op(c, t, "Status", 0)?;
                if start.elapsed().as_secs() >= next {
                    println!("M52 progress {next} {} {}", s.0, s.1);
                    next += 60
                }
                if !s.4 {
                    assert_eq!(s.0, 48000 * u64::from(if long { n } else { 2 }));
                    assert_eq!(s.1, 0);
                    println!(
                        "M52 {action} frames={} xruns={} ms={}",
                        s.0,
                        s.1,
                        start.elapsed().as_millis()
                    );
                    break;
                }
            }
        }
        _ => return Err("bad pcm command".into()),
    }
    Ok(())
}
