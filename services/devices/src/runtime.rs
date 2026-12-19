use crate::{hal::*, linux::Linux, Device as ServiceId};
use std::time::Instant;
pub struct Runtime {
    pub hub: Hub,
    service: ServiceId,
    origin: Instant,
    checked: Instant,
    pub error: Option<Error>,
}
impl Runtime {
    pub fn new(service: ServiceId) -> Self {
        let mut r = Self {
            service,
            hub: Hub::default(),
            origin: Instant::now(),
            checked: Instant::now(),
            error: None,
        };
        r.refresh();
        r
    }
    pub fn now(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
    fn backend(&self) -> Box<dyn Backend> {
        let sensor = self.service.key == "sensor";
        #[cfg(feature = "diagnostic")]
        {
            use std::path::Path;
            if Path::new("/etc/velox-phone").exists() {
                return Box::new(crate::phone::Phone(self.service.key));
            }
            if Path::new(&format!("/run/missing-{}", self.service.key)).exists() {
                return Box::new(Controlled(false));
            }
            if !Path::new(&format!("/run/linux-{}", self.service.key)).exists() {
                return Box::new(Controlled(true));
            }
            if !sensor && Path::new("/run/uhid-test").exists() {
                return Box::new(Linux::lab("/sys/class/power_supply".into(), false, true));
            }
        }
        Box::new(Linux::new(sensor))
    }
    fn update(&mut self, d: Result<Device>) {
        self.checked = Instant::now();
        self.error = d.as_ref().err().copied();
        if self.hub.change(d.ok()) {
            println!(
                "V43 service={} generation={} source={:?}",
                self.service.key,
                self.hub.generation,
                self.hub.device.as_ref().map(|v| v.source)
            );
        }
    }
    pub fn refresh(&mut self) {
        self.update(self.backend().discover())
    }
    fn read<T>(&mut self, f: impl FnOnce(&dyn Backend) -> Result<T>) -> Result<T> {
        let b = self.backend();
        self.update(b.discover());
        if let Some(e) = self.error {
            return Err(e);
        }
        let generation = self.hub.generation;
        let sample = f(&*b);
        self.refresh();
        if self.hub.generation != generation {
            return Err(Error::Stale);
        }
        if let Err(e) = &sample {
            self.update(Err(*e))
        }
        sample
    }
    pub fn battery(&mut self) -> Result<Battery> {
        let at = self.now();
        self.read(|b| b.battery(at))
    }
    pub fn acceleration(&mut self) -> Result<[f64; 3]> {
        self.read(|b| b.acceleration())
    }
    pub fn tick(&mut self) {
        if self.checked.elapsed().as_millis() >= 250 {
            self.refresh()
        }
        #[cfg(feature = "diagnostic")]
        if self.hub.active()
            && self
                .hub
                .device
                .as_ref()
                .is_some_and(|d| d.source == Source::Phone)
        {
            if let Err(e) = crate::phone::Phone("sensor").pump(&mut self.hub) {
                self.update(Err(e))
            }
            return;
        }
        if self.hub.due(self.now()) {
            let generation = self.hub.generation;
            if let Ok(v) = self.acceleration() {
                let at = self.now();
                if let Err(e) = self.hub.publish(generation, at, v) {
                    if e != Error::Stale {
                        self.update(Err(e))
                    }
                }
            }
        }
    }
}
