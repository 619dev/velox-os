//! Read-only sysfs backend. Never retain an open device across reads.
use crate::hal::*;
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
fn err(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::PermissionDenied => Error::Denied,
        io::ErrorKind::NotFound => Error::Absent,
        _ => Error::Offline,
    }
}
fn attr(p: &Path, key: &str) -> Result<Option<String>> {
    match fs::read_to_string(p.join(key)) {
        Ok(v) => Ok(Some(v.trim().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e)),
    }
}
fn number(s: &str) -> Result<f64> {
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or(Error::Invalid)
}
fn axes(p: &Path) -> Result<[f64; 3]> {
    let mut v = [0.; 3];
    for (i, a) in ["x", "y", "z"].iter().enumerate() {
        let get = |key: &str| -> Result<Option<String>> {
            match attr(p, &format!("in_accel_{a}_{key}"))? {
                Some(s) => Ok(Some(s)),
                None => attr(p, &format!("in_accel_{key}")),
            }
        };
        let raw = attr(p, &format!("in_accel_{a}_raw"))?
            .ok_or(Error::Offline)?
            .parse::<i32>()
            .map_err(|_| Error::Invalid)?;
        let scale = number(&get("scale")?.ok_or(Error::Unsupported)?)?;
        if scale <= 0. {
            return Err(Error::Invalid);
        }
        v[i] = (raw as f64 + number(get("offset")?.as_deref().unwrap_or("0"))?) * scale;
    }
    if let Some(s) = attr(p, "in_accel_mount_matrix")? {
        let m = s
            .split([',', ';'])
            .map(|x| number(x.trim()))
            .collect::<Result<Vec<_>>>()?;
        if m.len() != 9 {
            return Err(Error::Invalid);
        }
        let dot = |i: usize, j: usize| (0..3).map(|k| m[i * 3 + k] * m[j * 3 + k]).sum::<f64>();
        for i in 0..3 {
            for j in 0..=i {
                if (dot(i, j) - if i == j { 1. } else { 0. }).abs() > 1e-4 {
                    return Err(Error::Invalid);
                }
            }
        }
        let det = m[0] * (m[4] * m[8] - m[5] * m[7]) - m[1] * (m[3] * m[8] - m[5] * m[6])
            + m[2] * (m[3] * m[7] - m[4] * m[6]);
        if det < 0. {
            return Err(Error::Invalid);
        }
        v = std::array::from_fn(|i| (0..3).map(|j| m[i * 3 + j] * v[j]).sum());
    }
    if !v.iter().all(|x| x.is_finite()) {
        return Err(Error::Invalid);
    }
    Ok(v)
}
pub struct Linux {
    root: PathBuf,
    sensor: bool,
    peripheral: bool,
}
impl Linux {
    pub fn new(sensor: bool) -> Self {
        Self {
            root: if sensor {
                "/sys/bus/iio/devices"
            } else {
                "/sys/class/power_supply"
            }
            .into(),
            sensor,
            peripheral: false,
        }
    }
    #[cfg(feature = "diagnostic")]
    pub fn lab(root: PathBuf, sensor: bool, peripheral: bool) -> Self {
        Self {
            root,
            sensor,
            peripheral,
        }
    }
    fn paths(&self) -> Result<Vec<PathBuf>> {
        let mut v = fs::read_dir(&self.root)
            .map_err(err)?
            .map(|p| p.map(|e| e.path()).map_err(err))
            .collect::<Result<Vec<_>>>()?;
        v.sort();
        Ok(v)
    }
    fn find(&self) -> Result<PathBuf> {
        let mut found = None;
        for p in self.paths()? {
            let name = p.file_name().unwrap().to_string_lossy();
            if self.sensor {
                if !name.starts_with("iio:device")
                    || !p.join("in_accel_x_raw").try_exists().map_err(err)?
                {
                    continue;
                }
            } else {
                if attr(&p, "type")?.as_deref() != Some("Battery")
                    || attr(&p, "present")?.as_deref() == Some("0")
                {
                    continue;
                }
                if self.peripheral {
                    if !name.starts_with("hid-0003:FEED:0403.") {
                        continue;
                    }
                } else if attr(&p, "scope")?.as_deref() == Some("Device") {
                    continue;
                }
            }
            if found.replace(p).is_some() {
                return Err(Error::Unsupported);
            }
        }
        found.ok_or(Error::Absent)
    }
}
impl Backend for Linux {
    fn discover(&self) -> Result<Device> {
        let p = self.find()?;
        let mut rates = vec![];
        if self.sensor {
            axes(&p)?;
            let hz = attr(&p, "in_accel_sampling_frequency")?.or(attr(&p, "sampling_frequency")?);
            if let Some(s) = hz {
                let max = number(&s)?;
                rates = RATES.into_iter().filter(|&h| h as f64 <= max).collect()
            }
        }
        Ok(Device {
            source: Source::Linux,
            identity: format!(
                "{}:{}",
                p.canonicalize().map_err(err)?.display(),
                p.metadata().map_err(err)?.ino()
            ),
            rates,
        })
    }
    fn battery(&self, at: u64) -> Result<Battery> {
        if self.sensor {
            return Err(Error::Unsupported);
        }
        let p = self.find()?;
        let mut online = None;
        for q in self.paths()? {
            if matches!(
                attr(&q, "type")?.as_deref(),
                Some("Mains" | "USB" | "USB_C" | "USB_PD" | "Wireless")
            ) {
                match attr(&q, "online")?.as_deref() {
                    Some("1") => online = Some("1"),
                    Some("0") if online.is_none() => online = Some("0"),
                    Some("0") | None => (),
                    _ => return Err(Error::Invalid),
                }
            }
        }
        Battery::parse(
            attr(&p, "capacity")?.as_deref(),
            online,
            attr(&p, "status")?.as_deref(),
            at,
        )
    }
    fn acceleration(&self) -> Result<[f64; 3]> {
        if !self.sensor {
            return Err(Error::Unsupported);
        }
        axes(&self.find()?)
    }
}
