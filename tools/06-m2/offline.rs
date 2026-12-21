//! File-backed M2 lab. Never accepts a device path or a production identity.
#![forbid(unsafe_code)]
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use velox_update_lab::{Battery, Model, Reject, SECOND, Slot};

const CAPACITY: u64 = 65536;
const IMAGE: &[u8] = b"synthetic arm64 system payload v2";
const ORIGINAL: [&str; 3] = ["slot-a", "slot-b", "data"];

fn random() -> [u8; 32] {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}

struct Lab(PathBuf);
impl Drop for Lab {
    fn drop(&mut self) {
        // Only the private directory created below belongs to this test.
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, PartialEq)]
enum Failure {
    Rejected(Reject),
    Io,
    NoSpace,
    Readback,
}
impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::StorageFull {
            Self::NoSpace
        } else {
            Self::Io
        }
    }
}

fn read(path: &Path, max: u64) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(Failure::Rejected(Reject::Size));
    }
    Ok(bytes)
}

impl Lab {
    fn new() -> (Self, SigningKey) {
        let dir = std::env::temp_dir().join(format!(
            "velox-m2-{:x}",
            u128::from_le_bytes(random()[..16].try_into().unwrap())
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let lab = Self(dir);
        for name in ORIGINAL {
            lab.put(name, name.as_bytes());
        }
        let key = SigningKey::from_bytes(&random());
        lab.put("system.pub", key.verifying_key().as_bytes());
        lab.put("image", IMAGE);
        lab.sign(&key, &manifest().to_string());
        (lab, key)
    }
    fn put(&self, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(name), bytes).unwrap();
    }
    fn sign(&self, key: &SigningKey, body: &str) {
        self.put("manifest", body.as_bytes());
        self.put("signature", &key.sign(body.as_bytes()).to_bytes());
    }
    fn unchanged(&self) {
        for name in ORIGINAL {
            assert_eq!(fs::read(self.0.join(name)).unwrap(), name.as_bytes());
        }
    }
    fn stage(&self, capacity: u64, fault: Fault) -> Result<(), Failure> {
        use Failure::Rejected;
        let key_bytes: [u8; 32] = read(&self.0.join("system.pub"), 32)?
            .try_into()
            .map_err(|_| Rejected(Reject::Signature))?;
        let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Rejected(Reject::Signature))?;
        let body = read(&self.0.join("manifest"), 4096)?;
        let signature = Signature::from_slice(&read(&self.0.join("signature"), 64)?)
            .map_err(|_| Rejected(Reject::Signature))?;
        let image = read(&self.0.join("image"), capacity)?;
        let battery = Battery::parse(Some("65"), Some("1"), Some("Charging"), SECOND).unwrap();
        let mut model = Model::new(key, capacity, Slot::A, 1);
        model
            .stage(&body, &signature, &image, &battery, SECOND)
            .map_err(Rejected)?;
        // Compact JSON with lexicographic keys, no trailing newline or duplicate fields.
        let value: Value = serde_json::from_slice(&body).map_err(|_| Rejected(Reject::Manifest))?;
        if value.to_string().as_bytes() != body {
            return Err(Rejected(Reject::Manifest));
        }

        let pending = self.0.join("slot-b.pending");
        let mut file = File::create_new(&pending)?;
        let result = (|| {
            match fault {
                Fault::ShortWrite => {
                    file.write_all(&image[..image.len() / 2])?;
                    return Err(Failure::Io);
                }
                Fault::Corrupt => file.write_all(&vec![0; image.len()])?,
                Fault::None => file.write_all(&image)?,
            }
            file.sync_all()?;
            drop(file);
            if read(&pending, capacity)? != image {
                return Err(Failure::Readback);
            }
            fs::rename(&pending, self.0.join("slot-b"))?;
            Ok(())
        })();
        if result.is_err() {
            fs::remove_file(pending)?;
        }
        result
    }
}

enum Fault {
    None,
    ShortWrite,
    Corrupt,
}

fn manifest() -> Value {
    json!({"kind":"velox-system-lab-v1","target":"qemu-arm64","version":2,
           "bytes": IMAGE.len(),"sha256":Sha256::digest(IMAGE)[..]})
}

#[test]
fn publishes_only_inactive_slot() {
    let (lab, _) = Lab::new();
    lab.stage(CAPACITY, Fault::None).unwrap();
    for name in ["slot-a", "data"] {
        assert_eq!(fs::read(lab.0.join(name)).unwrap(), name.as_bytes());
    }
    assert_eq!(fs::read(lab.0.join("slot-b")).unwrap(), IMAGE);
    assert!(!lab.0.join("slot-b.pending").exists());
}

#[test]
fn app_key_cannot_authorize_system_update() {
    let (lab, _) = Lab::new();
    lab.sign(&SigningKey::from_bytes(&random()), &manifest().to_string());
    assert_eq!(
        lab.stage(CAPACITY, Fault::None),
        Err(Failure::Rejected(Reject::Signature))
    );
    lab.unchanged();
}

#[test]
fn signed_wrong_target_version_type_and_encoding() {
    let (lab, key) = Lab::new();
    for (field, value, reason) in [
        ("kind", json!("vapp"), Reject::Target),
        ("target", json!("other"), Reject::Target),
        ("version", json!(0), Reject::Version),
        ("version", json!(1), Reject::Version),
        ("unknown", json!(true), Reject::Manifest),
    ] {
        let mut doc = manifest();
        doc[field] = value;
        lab.sign(&key, &doc.to_string());
        assert_eq!(
            lab.stage(CAPACITY, Fault::None),
            Err(Failure::Rejected(reason))
        );
        lab.unchanged();
    }
    lab.sign(&key, &format!("{}\n", manifest()));
    assert_eq!(
        lab.stage(CAPACITY, Fault::None),
        Err(Failure::Rejected(Reject::Manifest))
    );
    lab.unchanged();
}

#[test]
fn damage_truncation_and_capacity() {
    let (lab, _) = Lab::new();
    assert_eq!(
        lab.stage(IMAGE.len() as u64 - 1, Fault::None),
        Err(Failure::Rejected(Reject::Size))
    );
    lab.unchanged();
    lab.put("image", &IMAGE[1..]);
    assert_eq!(
        lab.stage(CAPACITY, Fault::None),
        Err(Failure::Rejected(Reject::Size))
    );
    lab.unchanged();
    lab.put("image", &vec![0; IMAGE.len()]);
    assert_eq!(
        lab.stage(CAPACITY, Fault::None),
        Err(Failure::Rejected(Reject::Content))
    );
    lab.unchanged();
}

#[test]
fn incomplete_or_corrupt_writes_preserve_previous_slot() {
    let (lab, _) = Lab::new();
    for (fault, reason) in [
        (Fault::ShortWrite, Failure::Io),
        (Fault::Corrupt, Failure::Readback),
    ] {
        assert_eq!(lab.stage(CAPACITY, fault), Err(reason));
        lab.unchanged();
        assert!(!lab.0.join("slot-b.pending").exists());
    }
    lab.put("slot-b.pending", b"another operation");
    assert_eq!(lab.stage(CAPACITY, Fault::None), Err(Failure::Io));
    assert_eq!(
        fs::read(lab.0.join("slot-b.pending")).unwrap(),
        b"another operation"
    );
    lab.unchanged();
}

#[test]
#[ignore = "requires the dedicated 1536 KiB tmpfs in tools/06-m2/run-linux"]
fn filesystem_exhaustion() {
    let (lab, key) = Lab::new();
    let image = vec![0x5a; 1024 * 1024];
    lab.put("image", &image);
    let mut doc = manifest();
    doc["bytes"] = json!(image.len());
    doc["sha256"] = json!(Sha256::digest(&image)[..]);
    lab.sign(&key, &doc.to_string());
    assert_eq!(
        lab.stage(image.len() as u64, Fault::None),
        Err(Failure::NoSpace)
    );
    lab.unchanged();
    assert!(!lab.0.join("slot-b.pending").exists());
}
