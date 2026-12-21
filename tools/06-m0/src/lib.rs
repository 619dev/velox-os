//! In-memory feasibility model. No block device access or bootloader integration.
#![forbid(unsafe_code)]

#[allow(dead_code, unexpected_cfgs)]
#[path = "../../../services/devices/src/hal.rs"]
mod hal;
use ed25519_dalek::{Signature, VerifyingKey};
pub use hal::{Battery, Charge, SECOND};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    kind: String,
    target: String,
    version: u64,
    bytes: u64,
    sha256: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Busy,
    Signature,
    Manifest,
    Target,
    Version,
    Size,
    Content,
    Power,
    Boot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub slot: Slot,
    pub version: u64,
    pub attempt: u8,
    generation: u64,
}

pub struct Health {
    pub data_writable: bool,
    pub services_ready: bool,
    pub shell_visible: bool,
    pub input_ready: bool,
}

struct Trial {
    boot: Boot,
    digest: [u8; 32],
}

pub struct Model {
    system_key: VerifyingKey,
    capacity: u64,
    confirmed: Boot,
    generation: u64,
    trial: Option<Trial>,
    inactive_image: Vec<u8>,
}

mod power;
pub use power::{PowerDecision, power_decision, ready};

impl Model {
    pub fn new(system_key: VerifyingKey, capacity: u64, slot: Slot, version: u64) -> Self {
        Self {
            system_key,
            capacity,
            confirmed: Boot {
                slot,
                version,
                attempt: 0,
                generation: 0,
            },
            generation: 0,
            trial: None,
            inactive_image: Vec::new(),
        }
    }

    /// Verify the digest computed over a bounded, streamed slot image.
    pub fn verify_image(
        &self,
        body: &[u8],
        signature: &Signature,
        length: u64,
        digest: [u8; 32],
        battery: &Battery,
        now: u64,
    ) -> Result<u64, Reject> {
        if body.len() > 4096 {
            return Err(Reject::Manifest);
        }
        self.system_key
            .verify_strict(body, signature)
            .map_err(|_| Reject::Signature)?;
        let manifest: Manifest = serde_json::from_slice(body).map_err(|_| Reject::Manifest)?;
        if manifest.kind != "velox-system-lab-v1" || manifest.target != "qemu-arm64" {
            return Err(Reject::Target);
        }
        if manifest.version <= self.confirmed.version {
            return Err(Reject::Version);
        }
        if length == 0 || manifest.bytes != length || manifest.bytes > self.capacity {
            return Err(Reject::Size);
        }
        if digest != manifest.sha256 {
            return Err(Reject::Content);
        }
        if !ready(battery, now) {
            return Err(Reject::Power);
        }
        Ok(manifest.version)
    }

    pub fn stage(
        &mut self,
        body: &[u8],
        signature: &Signature,
        image: &[u8],
        battery: &Battery,
        now: u64,
    ) -> Result<(), Reject> {
        if self.trial.is_some() {
            return Err(Reject::Busy);
        }
        let digest = Sha256::digest(image).into();
        let version = self.verify_image(body, signature, image.len() as u64, digest, battery, now)?;
        let slot = match self.confirmed.slot {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        };
        self.generation = self.generation.checked_add(1).ok_or(Reject::Boot)?;
        self.inactive_image = image.to_vec();
        self.trial = Some(Trial {
            boot: Boot {
                slot,
                version,
                attempt: 0,
                generation: self.generation,
            },
            digest,
        });
        Ok(())
    }

    /// Count a trial before handing control to it. Recovery never needs external power.
    pub fn next_boot(&mut self) -> Boot {
        let Some(trial) = &mut self.trial else {
            return self.confirmed;
        };
        if trial.boot.attempt >= 2 || Sha256::digest(&self.inactive_image)[..] != trial.digest {
            self.trial = None;
            self.inactive_image.clear();
            return self.confirmed;
        }
        trial.boot.attempt += 1;
        trial.boot
    }

    pub fn confirm(&mut self, boot: Boot, health: Health) -> Result<(), Reject> {
        let trial = self.trial.as_ref().ok_or(Reject::Boot)?;
        if trial.boot != boot
            || boot.attempt == 0
            || !health.data_writable
            || !health.services_ready
            || !health.shell_visible
            || !health.input_ready
            || Sha256::digest(&self.inactive_image)[..] != trial.digest
        {
            return Err(Reject::Boot);
        }
        self.confirmed = Boot { attempt: 0, ..boot };
        self.trial = None;
        self.inactive_image.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests;
