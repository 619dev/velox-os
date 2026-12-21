//! Local fixture producer and verifier. No private key leaves the signing process.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::Read};
use velox_update_lab::{Battery, Model, SECOND, Slot};

const CAPACITY: u64 = 8 << 30;

fn image(path: &str) -> ([u8; 32], u64) {
    let mut input = fs::File::open(path).unwrap().take(CAPACITY + 1);
    let mut hasher = Sha256::new();
    let count = std::io::copy(&mut input, &mut hasher).unwrap();
    assert_eq!(count, CAPACITY);
    (hasher.finalize().into(), count)
}

fn ephemeral() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args[1] == "sign" {
        let (hash, size) = image("incoming.raw");
        let body = json!({"kind":"velox-system-lab-v1", "target":"qemu-arm64",
                          "version":2,"bytes":size,"sha256":hash})
        .to_string();
        let key = ephemeral();
        fs::write("system.pub", key.verifying_key().as_bytes()).unwrap();
        fs::write("manifest", &body).unwrap();
        fs::write("signed", key.sign(body.as_bytes()).to_bytes()).unwrap();
        fs::write("other", ephemeral().sign(body.as_bytes()).to_bytes()).unwrap();
        return;
    }
    assert_eq!(args[1], "verify");
    let key =
        VerifyingKey::from_bytes(&fs::read("system.pub").unwrap().try_into().unwrap()).unwrap();
    let model = Model::new(key, CAPACITY, Slot::A, 1);
    let body = fs::read("manifest").unwrap();
    let sig = Signature::from_slice(&fs::read(&args[2]).unwrap()).unwrap();
    let battery = Battery::parse(Some(&args[3]), Some("1"), Some("Charging"), SECOND).unwrap();
    let (hash, size) = image(&args[4]);
    if let Err(reason) = model.verify_image(&body, &sig, size, hash, &battery, SECOND) {
        println!("{reason:?}");
        std::process::exit(2);
    }
    assert_eq!(
        serde_json::from_slice::<Value>(&body)
            .unwrap()
            .to_string()
            .as_bytes(),
        body
    );
    for byte in hash {
        print!("{byte:02x}");
    }
    println!();
}
