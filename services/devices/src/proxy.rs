//! One nonprivileged D-Bus client per foreground grant. Only inherited pipes.
use super::*;
use std::io::{BufRead, Write};
struct Client {
    c: Connection,
    name: String,
    epoch: u32,
    ch: u32,
    n: u32,
    phone: Option<u64>,
}
impl Client {
    fn new(d: Device) -> Result<Self> {
        let c = connect()?;
        let bus = DBusProxy::new(&c)?;
        let name = bus.get_name_owner(d.name.try_into()?)?;
        if bus.get_connection_unix_user(name.as_ref().clone().into())? != d.uid {
            return Err("owner".into());
        }
        let call = |op: &str| c.call_method(Some(name.as_str()), PATH, Some(API), op, &());
        let (epoch, _, _): (u32, bool, u32) = call("Describe")?.body().deserialize()?;
        let r: Vec<u8> = c
            .call_method(
                Some(name.as_str()),
                PATH,
                Some(API),
                "Invoke",
                &wire::packet(32, 0, 1, 0, 1, epoch),
            )?
            .body()
            .deserialize()?;
        if r.len() != 32 || r[3] != 0 {
            return Err("hello".into());
        }
        let name = name.to_string();
        Ok(Self {
            c,
            name,
            epoch,
            ch: wire::word(&r, 4),
            n: 1,
            phone: None,
        })
    }
    fn call(&mut self, op: &str, id: u64, hz: u32) -> Result<Message> {
        self.n += 1;
        let msg = self.c.call_method(
            Some(self.name.as_str()),
            PATH,
            Some(API),
            op,
            &(wire::packet(32, 2, self.n, self.ch, 1, self.epoch), id, hz),
        )?;
        eprintln!("V44 bus op={op} epoch={} request={}", self.epoch, self.n);
        Ok(msg)
    }
    fn source(&mut self) -> Result<String> {
        let (v, _, source, status, generation, _): (u32, String, String, String, u64, Vec<u32>) =
            self.call("Capabilities", 0, 0)?.body().deserialize()?;
        #[cfg(feature = "diagnostic")]
        if v == 1 && status == "Ready" && source == "Phone" {
            self.phone = Some(generation);
            return Ok(source);
        }
        let _ = generation;
        if v != 1 || status != "Ready" || !matches!(source.as_str(), "Linux" | "Controlled") {
            return Err("absent".into());
        }
        Ok(source)
    }
}
pub fn run() -> Result<()> {
    let mut battery = Client::new(BAT)?;
    let mut sensor = Client::new(ACC)?;
    let (b, s) = match (battery.source(), sensor.source()) {
        (Ok(b), Ok(s)) => (b, s),
        (Err(e), _) | (_, Err(e)) => {
            if e.to_string() == "absent" {
                println!("UNAVAILABLE")
            } else {
                println!("UNSUPPORTED")
            }
            return Ok(());
        }
    };
    println!(r#"{{"battery":"{b}","sensor":"{s}"}}"#);
    let mut id = 0;
    for line in io::stdin().lock().lines() {
        match line?.as_str() {
            "battery" => {
                let (g, p, on, state, t, age, expired): (u64, i32, i32, String, u64, u64, bool) =
                    battery.call("Battery", 0, 0)?.body().deserialize()?;
                if battery.phone.is_some_and(|n| n != g) {
                    return Err("stale".into());
                }
                if !matches!(
                    state.as_str(),
                    "Charging" | "Discharging" | "Full" | "Idle" | "Unknown"
                ) {
                    return Err("state".into());
                }
                println!(
                    r#"{{"generation":{g},"percent":{p},"powered":{on},"state":"{state}","at":"{t}","age":"{age}","expired":{expired}}}"#
                );
            }
            "cancel" if id != 0 => {
                sensor.call("Cancel", id, 0)?;
                id = 0;
                println!("null")
            }
            "drain" if id != 0 => {
                type Row = (u64, u64, u64, f64, f64, f64, i32);
                let (lost, rows): (u64, Vec<Row>) =
                    sensor.call("Drain", id, 0)?.body().deserialize()?;
                let items=rows.into_iter().map(|(g,n,t,x,y,z,a)|format!(r#"{{"generation":{g},"sequence":{n},"at":"{t}","x":{x},"y":{y},"z":{z},"accuracy":{a}}}"#)).collect::<Vec<_>>().join(",");
                println!(r#"{{"lost":{lost},"frames":[{items}]}}"#);
            }
            rate @ ("10" | "25" | "50") => {
                let (token, hz, g): (u64, u32, u64) = sensor
                    .call("Subscribe", id, rate.parse()?)?
                    .body()
                    .deserialize()?;
                if sensor.phone.is_some_and(|n| n != g) {
                    return Err("stale".into());
                }
                id = token;
                println!(r#"{{"hz":{hz},"generation":{g}}}"#)
            }
            _ => return Err("op".into()),
        }
        io::stdout().flush()?;
    }
    Ok(())
}
