//! One diagnostic client per test Unix identity. Parent controls the workload via pipes.
use super::*;
use std::io::{BufRead, Write};

type Row = (u64, u64, u64, f64, f64, f64, i32);
struct Client {
    bus: Connection,
    epoch: u32,
    app: u32,
    channel: u32,
    request: u32,
}
impl Client {
    fn open() -> Result<Self> {
        let app = unsafe { libc::getuid() }.checked_sub(60000).ok_or("uid")?;
        if !(21..=29).contains(&app) {
            return Err("not a test account".into());
        }
        let bus = connect()?;
        let (epoch, ready, leases): (u32, bool, u32) = bus
            .call_method(Some(ACC.name), PATH, Some(API), "Describe", &())?
            .body()
            .deserialize()?;
        if !ready {
            return Err("not ready".into());
        }
        let hello: Vec<u8> = bus
            .call_method(
                Some(ACC.name),
                PATH,
                Some(API),
                "Invoke",
                &wire::packet(32, 0, 1, 0, app, epoch),
            )?
            .body()
            .deserialize()?;
        assert_eq!(hello[3], 0);
        let channel = wire::word(&hello, 4);
        println!("open {app} {epoch} {channel} {leases}");
        Ok(Self {
            bus,
            epoch,
            channel,
            app,
            request: 1,
        })
    }
    fn call(&mut self, op: &str, id: u64, invalid: bool) -> zbus::Result<Message> {
        self.request += 1;
        let mut raw = wire::packet(32, 2, self.request, self.channel, self.app, self.epoch);
        if invalid {
            raw[0] = 99;
        }
        self.bus
            .call_method(Some(ACC.name), PATH, Some(API), op, &(raw, id, 10u32))
    }
    fn reject(&mut self, op: &str, id: u64, reason: &str) {
        let error = self.call(op, id, reason == "Unsupported").unwrap_err();
        match error {
            zbus::Error::MethodError(name, _, _) => {
                assert_eq!(name.as_str(), format!("org.velox.{reason}"))
            }
            other => panic!("{other}"),
        }
    }
}
pub fn run() -> Result<()> {
    let mut c = Client::open()?;
    let mut tokens = [0u64; 2];
    let mut last = [0u64; 2];
    let mut generation = 0;
    io::stdout().flush()?;
    for command in io::stdin().lock().lines() {
        let cmd = command?;
        let mut count = 0;
        match cmd.as_str() {
            "add" => {
                for i in 0..2 {
                    assert_eq!(tokens[i], 0);
                    let (id, hz, g): (u64, u32, u64) =
                        c.call("Subscribe", 0, false)?.body().deserialize()?;
                    assert_eq!(hz, 10);
                    assert_ne!(id, 0);
                    if i == 1 {
                        assert_eq!(generation, g)
                    }
                    generation = g;
                    tokens[i] = id;
                    last[i] = 0;
                }
                assert_ne!(tokens[0], tokens[1]);
            }
            "drain" => {
                for i in 0..2 {
                    let (lost, rows): (u64, Vec<Row>) =
                        c.call("Drain", tokens[i], false)?.body().deserialize()?;
                    assert_eq!(lost, 0);
                    assert!(!rows.is_empty() && rows.len() <= 64);
                    for (g, n, _, x, y, z, _) in rows {
                        assert_eq!(generation, g);
                        assert!(n > last[i]);
                        assert_eq!([x, y, z], [0., 0., 9.807]);
                        last[i] = n;
                        count += 1;
                    }
                }
            }
            "drop" => {
                for t in &mut tokens {
                    assert!(c.call("Cancel", *t, false)?.body().deserialize::<bool>()?);
                    c.reject("Drain", *t, "Stale");
                    *t = 0;
                }
            }
            "gone" => {
                for t in &mut tokens {
                    c.reject("Drain", *t, "Stale");
                    *t = 0;
                }
            }
            "old" => c.reject("Drain", tokens[0], "Denied"),
            "limit" => c.reject("Subscribe", 0, "Limit"),
            "version" => c.reject("Subscribe", 0, "Unsupported"),
            _ => c.reject("Drain", cmd.parse()?, "Denied"),
        }
        println!(
            "{} {} {} {} {} {}",
            cmd, c.request, generation, tokens[0], tokens[1], count
        );
        io::stdout().flush()?;
    }
    Ok(())
}
